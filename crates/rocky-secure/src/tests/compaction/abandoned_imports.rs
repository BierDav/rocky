use super::pruned_peers::offered;
use super::revoked_signers::node_revocation;
use super::*;

struct Started {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 2],
    source: Replica,
    device: Replica,
    sealed: SignedSeal,
    signed: SignedCheckpoint,
}

impl Started {
    async fn over_rows(knows: &dyn Fn(&SignedSeal, TipStatement) -> Option<TipStatement>) -> Self {
        let started = Self::opened(true, knows).await;
        started
            .device
            .begin_seal_pull(started.signed.clone())
            .await
            .unwrap();
        started
    }
    async fn opened(
        holds_rows: bool,
        knows: &dyn Fn(&SignedSeal, TipStatement) -> Option<TipStatement>,
    ) -> Self {
        let lineage = Lineage::new();
        let dir = Scratch::new().await;
        let keys = [PrivateKey::new(), PrivateKey::new()];
        let source = open(&lineage, &dir, "source", &keys[0]).await;
        let device = open(&lineage, &dir, "device", &keys[1]).await;
        follow_main(&lineage, &source).await;
        insert(&source, "x", "kept").await;
        churn(&source, RIVAL_CHURN, "c").await;
        let rivalled = churn_until_a_seal_has_a_rival(&lineage, &source).await;
        if holds_rows {
            sync(&lineage, &source, &device, &keys[1]).await;
            device
                .follow_bookmark(lineage.domain, "main")
                .await
                .unwrap();
        }
        let sealed = publish_seal(&lineage, &source, rivalled).await;
        source.compact(lineage.domain, 0).await.unwrap();
        let known: Vec<_> = source
            .tip_statements(None, 32)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|statement| knows(&sealed, statement))
            .collect();
        device.receive_tip_statements(&known).await.unwrap();
        let signed = offered(&source, &lineage, &keys[1], lineage.scope("items")).await;
        assert_eq!(signed.statement.seal, Some(sealed.id().unwrap()));
        Self {
            lineage,
            _dir: dir,
            keys,
            source,
            device,
            sealed,
            signed,
        }
    }
    async fn store_a_page(&self) {
        let page = self
            .source
            .checkpoint_page(
                self.keys[1].public_key(),
                &self.lineage.credentials(3, &self.keys[1]),
                self.lineage.scope("items"),
                self.signed.id().unwrap(),
                None,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        self.device.stage_checkpoint_page(page).await.unwrap();
    }
    async fn drops_it(&self) -> bool {
        let scope = self.lineage.scope("items");
        let dropped = self.device.drop_abandoned_imports().await.unwrap();
        let left = self.device.rebootstrap_progress(scope).await.unwrap();
        assert_eq!(dropped.contains(&scope), left.is_none());
        left.is_none()
    }
    async fn behind_the_pruned_changes() -> Self {
        let started = Self::opened(true, &everything).await;
        let scope = started.lineage.scope("items");
        insert(&started.source, "late", "late").await;
        seal(&started.lineage, &started.source).await;
        sync(
            &started.lineage,
            &started.source,
            &started.device,
            &started.keys[1],
        )
        .await;
        let nothing_requires_frames = crate::RetentionPolicy {
            required: std::collections::BTreeSet::new(),
            behind: std::collections::BTreeSet::new(),
            copies: 0,
            window: 0,
        };
        started
            .device
            .set_retention_policy(scope, nothing_requires_frames)
            .await
            .unwrap();
        started
            .device
            .compact(started.lineage.domain, 0)
            .await
            .unwrap();
        let status = started.device.checkpoint_status(scope).await.unwrap();
        assert!(!status.pruned_prefix.is_empty());
        started
            .device
            .begin_seal_pull(started.signed.clone())
            .await
            .unwrap();
        started.store_a_page().await;
        started
    }
    async fn lose_the_line(&self) {
        let (winner, statements) = rival(&self.lineage, &self.sealed);
        self.device
            .receive_tip_statements(&statements)
            .await
            .unwrap();
        assert_eq!(
            self.device.followed_tip().await,
            winner.successor().unwrap().unwrap()
        );
    }
}

fn everything(_: &SignedSeal, statement: TipStatement) -> Option<TipStatement> {
    Some(statement)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_started_import_without_a_page_is_dropped_although_its_seal_is_wanted() {
    let started = Started::over_rows(&everything).await;
    let rows = titles(&started.device).await;
    let sealed = started.sealed.id().unwrap();
    started
        .device
        .want_seal(started.lineage.domain, sealed)
        .await
        .unwrap();
    assert!(started.drops_it().await);
    assert_eq!(titles(&started.device).await, rows);
    assert!(!rows.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_started_import_with_a_page_is_kept_on_the_followed_line_and_ahead_of_it() {
    let on_the_line = Started::over_rows(&everything).await;
    on_the_line.store_a_page().await;
    assert!(!on_the_line.drops_it().await);

    let ahead = Started::over_rows(&|sealed, statement| match &statement {
        TipStatement::Bookmark(moved) if moved.statement.to == sealed.successor().unwrap() => None,
        _ => Some(statement),
    })
    .await;
    assert_eq!(
        ahead.device.followed_tip().await,
        ahead.sealed.statement.tip
    );
    ahead.store_a_page().await;
    assert!(!ahead.drops_it().await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_started_import_with_a_page_is_dropped_on_a_lost_line_unless_its_seal_is_wanted() {
    let started = Started::over_rows(&everything).await;
    started.store_a_page().await;
    started.lose_the_line().await;
    let sealed = started.sealed.id().unwrap();
    started
        .device
        .want_seal(started.lineage.domain, sealed)
        .await
        .unwrap();
    assert!(!started.drops_it().await);

    let unwanted = Started::over_rows(&everything).await;
    unwanted.store_a_page().await;
    unwanted.lose_the_line().await;
    assert!(unwanted.drops_it().await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_import_behind_the_pruned_changes_is_dropped_unless_its_seal_is_wanted() {
    let started = Started::behind_the_pruned_changes().await;
    started
        .device
        .want_seal(started.lineage.domain, started.sealed.id().unwrap())
        .await
        .unwrap();
    assert!(
        !started.drops_it().await,
        "a wanted checkpoint that needs several sessions keeps its pages"
    );

    let unwanted = Started::behind_the_pruned_changes().await;
    assert!(unwanted.drops_it().await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_import_into_an_empty_table_starts_over_once_its_signer_is_lost() {
    let started = Started::opened(false, &everything).await;
    started
        .device
        .begin_rebootstrap(started.signed.clone())
        .await
        .unwrap();
    started.store_a_page().await;
    assert!(!started.drops_it().await);
    let lost = node_revocation(
        &started.lineage,
        &started.keys[0],
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    started.device.learn_revocations(&lost).await.unwrap();
    assert!(started.drops_it().await);
    assert_eq!(
        scalar(
            &started.device,
            "SELECT count(*) FROM secure_checkpoint_rows"
        )
        .await,
        0
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_started_import_under_a_replaced_key_is_dropped() {
    let started = Started::over_rows(&everything).await;
    started.store_a_page().await;
    let scope = started.lineage.scope("items");
    let sealed = started.sealed.id().unwrap();
    started
        .device
        .want_seal(started.lineage.domain, sealed)
        .await
        .unwrap();
    started
        .device
        .install_key_epoch(crate::KeyMaterial::new(scope, 2, [79; 32]))
        .await
        .unwrap();
    assert!(started.drops_it().await);
}

enum MissingKey {
    Within,
    After,
    #[cfg(not(target_family = "wasm"))]
    Neither,
}

async fn staged_with_retained_writes(missing: MissingKey) -> (Scratch, Replica, ResourceScope) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let scope = lineage.scope("items");
    follow_main(&lineage, &a).await;
    for n in 0..8 {
        insert(&a, &n.to_string(), &format!("{n:0>1000}")).await;
    }
    let next = || crate::KeyMaterial::new(scope, 2, [79; 32]);
    if matches!(missing, MissingKey::Within) {
        a.install_key_epoch(next()).await.unwrap();
        b.forget_key(scope).await;
        b.install_key_epoch(next()).await.unwrap();
    }
    seal(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let writes = crate::tests::stored_frames(
        &a,
        "SELECT header,body FROM secure_operations ORDER BY rowid",
    )
    .await;
    if matches!(missing, MissingKey::After) {
        sync(&lineage, &a, &b, &b_key).await;
    }
    a.compact(lineage.domain, 0).await.unwrap();
    let signed = offered(&a, &lineage, &b_key, scope).await;
    let id = signed.id().unwrap();
    b.begin_rebootstrap(signed).await.unwrap();
    let page = a
        .checkpoint_page(
            b_key.public_key(),
            &lineage.credentials(3, &b_key),
            scope,
            id,
            None,
            4096,
        )
        .await
        .unwrap();
    assert!(page.next.is_some());
    b.stage_checkpoint_page(page).await.unwrap();
    if matches!(missing, MissingKey::After) {
        assert!(!b.imports_directly(scope).await);
        a.install_key_epoch(next()).await.unwrap();
        insert(&a, "later", "newer epoch").await;
        sync(&lineage, &a, &b, &b_key).await;
    } else {
        assert!(b.imports_directly(scope).await);
        for result in b.receive_all(writes).await {
            result.unwrap();
        }
    }
    (dir, b, scope)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_direct_import_keeps_pages_when_held_writes_need_an_earlier_key() {
    let (_dir, b, scope) = staged_with_retained_writes(MissingKey::Within).await;
    let before = b.rebootstrap_progress(scope).await.unwrap();
    b.drop_unneeded_import(scope).await.unwrap();
    assert_eq!(b.rebootstrap_progress(scope).await.unwrap(), before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_opening_key_missing_after_the_frontier_does_not_keep_staging() {
    let (_dir, b, scope) = staged_with_retained_writes(MissingKey::After).await;
    b.drop_unneeded_import(scope).await.unwrap();
    assert_eq!(b.rebootstrap_progress(scope).await.unwrap(), None);
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn cancelling_cleanup_after_commit_releases_direct_writes_without_reopening() {
    let (_dir, b, scope) = staged_with_retained_writes(MissingKey::Neither).await;
    let (started, ready) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let passive = {
        let mut inner = b.inner.lock(crate::replica::Class::Background).await;
        let passive = inner.file.passive.clone();
        passive.wait().await;
        passive.pause(crate::replica::Hold::Checkpointing, started, paused);
        passive.schedule_past_every_mark(inner.flusher.clone());
        inner.wal_limits = (0, 0);
        passive
    };
    ready.await.unwrap();
    {
        let cleanup = tokio::task::unconstrained(b.drop_unneeded_import(scope));
        tokio::pin!(cleanup);
        std::future::poll_fn(|context| {
            assert!(cleanup.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }
    resume.send(()).unwrap();
    passive.wait().await;
    assert_eq!(b.rebootstrap_progress(scope).await.unwrap(), None);
    assert!(!b.imports_directly(scope).await);
    b.drop_abandoned_imports().await.unwrap();
    assert_eq!(titles(&b).await.len(), 8);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn cleanup_recognizes_an_ancestor_removed_from_the_finalized_rows() {
    let started = Started::over_rows(&everything).await;
    started.store_a_page().await;
    let domain = started.lineage.domain;
    let first = started.sealed.id().unwrap();
    insert(&started.source, "later", "later").await;
    let second = seal(&started.lineage, &started.source).await.id().unwrap();
    sync(
        &started.lineage,
        &started.source,
        &started.device,
        &started.keys[1],
    )
    .await;
    let device = &started.device;
    device.want_seal(domain, second).await.unwrap();
    assert_eq!(
        device.compact(domain, 0).await.unwrap().compacted,
        Some(second)
    );
    assert!(device.finalized_through(domain, first).await.unwrap());
    assert_eq!(
        scalar(device, "SELECT count(*) FROM secure_finalized").await,
        1
    );
    assert!(started.drops_it().await);
    assert_eq!(titles(device).await, titles(&started.source).await);
}

async fn a_newer_local_write_goes_into_a_base_during_an_import(started: &Started) {
    let device = &started.device;
    let domain = started.lineage.domain;
    started.store_a_page().await;
    device.finalize_path(domain).await.unwrap();
    insert(device, "mine", "new").await;
    seal(&started.lineage, device).await;
    device
        .set_retention_policy(
            started.lineage.scope("items"),
            crate::RetentionPolicy {
                copies: 0,
                window: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(device.compact(domain, 0).await.unwrap().pruned > 0);
    assert!(
        titles(device)
            .await
            .contains(&vec![text("mine"), text("new")])
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_delayed_install_cannot_overwrite_a_newer_pruned_local_write() {
    let started = Started::over_rows(&everything).await;
    let device = &started.device;
    device.let_own_entries_go_with_their_base().await;
    a_newer_local_write_goes_into_a_base_during_an_import(&started).await;
    let before = titles(device).await;
    let refused = device.finish_rebootstrap(started.lineage.scope("items"));
    let refused = refused.await.unwrap_err();
    assert!(refused.to_string().contains("pruned_prefix"), "{refused}");
    assert_eq!(titles(device).await, before);
    assert!(started.drops_it().await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_delayed_install_replays_a_newer_local_write_that_its_author_kept() {
    let started = Started::over_rows(&everything).await;
    let device = &started.device;
    a_newer_local_write_goes_into_a_base_during_an_import(&started).await;
    let before = titles(device).await;
    let installed = device.finish_rebootstrap(started.lineage.scope("items"));
    assert_eq!(installed.await.unwrap().reapplied.len(), 1);
    assert_eq!(titles(device).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_delayed_install_rechecks_approval_and_replays_new_local_writes() {
    let started = Started::over_rows(&everything).await;
    started.store_a_page().await;
    let device = &started.device;
    let items = started.lineage.scope("items");
    let progress = device.rebootstrap_progress(items).await.unwrap();
    let checkpoint = started.signed.id().unwrap();
    for _ in 0..crate::IMPORT_ATTEMPTS {
        device.import_failed(items, checkpoint).await.unwrap();
    }
    assert_eq!(device.rebootstrap_progress(items).await.unwrap(), progress);
    device.finalize_path(started.lineage.domain).await.unwrap();
    insert(device, "mine", "new").await;
    let before = titles(device).await;
    device.set_lists_checkpoints(true).await;
    let refused = device.finish_rebootstrap(items).await.unwrap_err();
    assert!(crate::network::refuses_candidate(&refused), "{refused}");
    assert_eq!(device.rebootstrap_progress(items).await.unwrap(), progress);
    assert_eq!(titles(device).await, before);
    device.set_lists_checkpoints(false).await;
    let report = device.finish_rebootstrap(items).await.unwrap();
    assert_eq!(report.checkpoint, checkpoint);
    assert_eq!(titles(device).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_ordinary_replacement_rechecks_the_followed_seal_before_superseding_writes() {
    let started = Started::opened(true, &everything).await;
    let device = &started.device;
    let domain = started.lineage.domain;
    let items = started.lineage.scope("items");
    device
        .begin_rebootstrap(started.signed.clone())
        .await
        .unwrap();
    started.store_a_page().await;
    assert!(!device.imports_directly(items).await);
    started.lose_the_line().await;
    let retained = "SELECT count(*) FROM secure_operations";
    let before = scalar(device, retained).await;
    assert!(before > 0);
    assert!(device.seal_rebootstraps(domain).await.unwrap().is_empty());
    let refused = device.finish_rebootstrap(items).await.unwrap_err();
    assert!(crate::network::refuses_candidate(&refused), "{refused}");
    assert_eq!(scalar(device, retained).await, before);
    assert!(
        device
            .checkpoint_status(items)
            .await
            .unwrap()
            .pruned_prefix
            .is_empty()
    );
    assert!(device.seal_rebootstraps(domain).await.unwrap().is_empty());
}
