use super::*;
use crate::CheckpointPage;

const ROWS_SPANNING_SEVERAL_PAGES: usize = 9;
const PAGE_QUOTA: usize = 64 * 1024;

async fn exported_pages(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> Vec<CheckpointPage> {
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let offered = source
        .checkpoint_offer(key.public_key(), &credentials, scope)
        .await
        .unwrap()
        .expect("a checkpoint at a seal");
    let checkpoint = offered.id().unwrap();
    target.begin_rebootstrap(offered).await.unwrap();
    let mut pages = Vec::new();
    let mut after = None;
    loop {
        let page = source
            .checkpoint_page(
                key.public_key(),
                &credentials,
                scope,
                checkpoint,
                after,
                PAGE_QUOTA,
            )
            .await
            .unwrap();
        after = page.next;
        pages.push(page);
        if after.is_none() {
            return pages;
        }
    }
}

async fn staged_cursor(replica: &Replica, scope: ResourceScope) -> Option<Commitment> {
    let (_, cursor, _) = replica.rebootstrap_progress(scope).await.unwrap().unwrap();
    cursor
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_staged_batch_commits_all_of_its_pages_or_none_and_its_pages_must_follow_each_other() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    let title = "t".repeat(PAGE_QUOTA / 3);
    for index in 0..ROWS_SPANNING_SEVERAL_PAGES {
        insert(&a, &format!("k{index}"), &title).await;
    }
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let scope = lineage.scope("items");
    let pages = exported_pages(&lineage, &a, &b, &keys[1], scope).await;
    assert!(pages.len() >= 3, "{} pages", pages.len());

    let mut forged = pages[1].clone();
    forged.rows = pages[2].rows.clone();
    assert!(
        b.stage_checkpoint_pages(vec![pages[0].clone(), forged])
            .await
            .is_err()
    );
    assert_eq!(
        staged_cursor(&b, scope).await,
        None,
        "a batch with a forged page stages none of its pages"
    );
    assert!(
        b.stage_checkpoint_pages(vec![pages[0].clone(), pages[2].clone()])
            .await
            .is_err()
    );
    assert_eq!(
        staged_cursor(&b, scope).await,
        None,
        "a batch that skips a page stages none of its pages"
    );

    b.stage_checkpoint_pages(pages[..2].to_vec()).await.unwrap();
    assert_eq!(staged_cursor(&b, scope).await, pages[1].next);
    b.stage_checkpoint_pages(pages[2..].to_vec()).await.unwrap();
    b.finish_rebootstrap(scope).await.unwrap();
    assert_eq!(titles(&b).await, titles(&a).await);
    assert_eq!(titles(&b).await.len(), ROWS_SPANNING_SEVERAL_PAGES);
    b.audit(scope).await.unwrap();
}
