use super::compaction::{follow_main, insert, scalar, seal};
use super::generations::Lineage;
use super::*;
use crate::replica::Class;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn header_scans_page_their_reads_and_restart_on_a_changed_source() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let alice = lineage
        .open(&dir.path().join("a.db"), &PrivateKey::new(), 3, None)
        .await
        .unwrap();
    follow_main(&lineage, &alice).await;
    for key in ["a", "b", "c", "d", "e"] {
        insert(&alice, key, "title").await;
    }
    let unpaged = alice
        .inner
        .lock(Class::Background)
        .await
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap();

    let measurements = alice.lock_measurements();
    measurements.start();
    assert_eq!(
        alice.seal_frontier(lineage.domain, false).await.unwrap(),
        unpaged
    );
    let observation = alice.tip_observation(lineage.domain).await.unwrap();
    assert!(observation.operations_since_seal >= 5);
    let pages: Vec<u64> = measurements
        .stop()
        .holders
        .values()
        .flat_map(|holder| holder.units.get("domain_header").into_iter().flatten())
        .map(|(count, _)| *count)
        .collect();
    assert!(pages.len() > 2, "{pages:?}");
    assert!(
        pages
            .iter()
            .all(|count| *count <= crate::replica::headers::HEADER_ROWS as u64)
    );
    let uninterrupted_scan_rows: u64 = {
        let measurements = alice.lock_measurements();
        measurements.start();
        alice.seal_frontier(lineage.domain, false).await.unwrap();
        measurements
            .stop()
            .holders
            .values()
            .flat_map(|holder| holder.units.get("domain_header").into_iter().flatten())
            .map(|(count, _)| *count)
            .sum()
    };

    for (sql, invalidates) in [
        ("UPDATE secure_metadata SET revision=revision", false),
        ("UPDATE secure_operations SET status=status", true),
    ] {
        let (reached, waiting) = tokio::sync::oneshot::channel();
        let (resume, paused) = tokio::sync::oneshot::channel();
        alice.pause_header_scan_for_test(reached, paused).await;
        let scan = alice.seal_frontier(lineage.domain, false);
        let change = async {
            waiting.await.unwrap();
            let mut inner = alice.inner.lock(Class::Background).await;
            inner.conn.execute(sql, ()).await.unwrap();
            inner.note_commit().await;
            drop(inner);
            resume.send(()).unwrap();
        };
        let measurements = alice.lock_measurements();
        measurements.start();
        let (result, ()) = tokio::join!(scan, change);
        assert_eq!(
            result.unwrap(),
            unpaged,
            "{sql}: a changed source restarts the scan instead of acting on it"
        );
        let pages: u64 = measurements
            .stop()
            .holders
            .values()
            .flat_map(|holder| holder.units.get("domain_header").into_iter().flatten())
            .map(|(count, _)| *count)
            .sum();
        assert_eq!(
            pages > uninterrupted_scan_rows,
            invalidates,
            "{sql}: {pages} of {uninterrupted_scan_rows}"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn seal_paths_span_pages_and_restart_when_a_graph_of_the_same_size_replaces_them() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = lineage
        .open(&dir.path().join("paths.db"), &PrivateKey::new(), 3, None)
        .await
        .unwrap();
    follow_main(&lineage, &replica).await;
    let domain = lineage.domain;
    for key in 0..8 {
        insert(&replica, &key.to_string(), "sealed").await;
        seal(&lineage, &replica).await;
    }
    for key in ["third last", "second last", "last"] {
        insert(&replica, key, "unsealed").await;
    }
    let tip = replica.followed_tip().await;
    HistoryCost::take();
    let cut = replica.seal_contents(domain, tip, false).await.unwrap();
    let cost = HistoryCost::take();
    println!(
        "history-r2 paged headers={} hops={}",
        cost.cut_headers, cost.cut_hops
    );
    assert_eq!(cost.cut_headers, 3, "the eight sealed writes are not read");
    assert_eq!(cost.cut_hops, 0);
    let (reached, waiting) = tokio::sync::oneshot::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    replica.pause_header_scan_for_test(reached, paused).await;
    let change = async {
        waiting.await.unwrap();
        replica
            .inner
            .lock(Class::Background)
            .await
            .reload_frontier_graphs()
            .await
            .unwrap();
        resume.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(replica.seal_contents(domain, tip, false), change);
    assert_eq!(result.unwrap(), cut);
    let retried = HistoryCost::take();
    assert_eq!(
        retried.cut_headers,
        cost.cut_headers + crate::replica::headers::HEADER_ROWS
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_and_its_observation_read_nothing_the_last_seal_covers() {
    use crate::replica::lock::WorkUnit::DomainHeader;
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = lineage
        .open(&dir.path().join("covered.db"), &PrivateKey::new(), 3, None)
        .await
        .unwrap();
    follow_main(&lineage, &replica).await;
    let domain = lineage.domain;
    let measurements = replica.lock_measurements();
    let headers = || measurements.work_snapshot()[DomainHeader as usize];
    for round in 0..3 {
        for key in 0..4 {
            insert(&replica, &format!("{round} {key}"), "kept").await;
        }
        seal(&lineage, &replica).await;
        let before = headers();
        let seen = replica.tip_observation(domain).await.unwrap();
        assert_eq!(seen.operations_since_seal, 0);
        replica.seal_frontier(domain, false).await.unwrap();
        assert_eq!(headers(), before, "round {round}");
        insert(&replica, &format!("{round} new"), "open").await;
        let seen = replica.tip_observation(domain).await.unwrap();
        assert!(seen.operations_since_seal > 0);
        assert!((1..=4).contains(&(headers() - before)), "only the new ones");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn writes_of_an_earlier_key_between_the_base_and_the_last_seal_are_still_found() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = lineage
        .open(&dir.path().join("epochs.db"), &PrivateKey::new(), 3, None)
        .await
        .unwrap();
    follow_main(&lineage, &replica).await;
    for key in ["in the base", "after the base"] {
        insert(&replica, key, "first key").await;
        seal(&lineage, &replica).await;
    }
    let key = KeyMaterial::new(lineage.scope("items"), 2, [60; 32]);
    replica.install_key_epoch(key).await.unwrap();
    let report = replica.compact(lineage.domain, 1).await.unwrap();
    assert!(report.compacted.is_some(), "{report:?}");
    assert_eq!(
        replica.earlier_epoch_writes(lineage.domain).await.unwrap(),
        crate::EarlierEpochWrites::Unbased
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_refuses_an_index_that_differs_from_the_headers() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = lineage
        .open(&dir.path().join("index.db"), &PrivateKey::new(), 3, None)
        .await
        .unwrap();
    follow_main(&lineage, &replica).await;
    insert(&replica, "only", "open").await;
    let next = scalar(
        &replica,
        "SELECT max(sequence)+1 FROM secure_position_sources",
    )
    .await;
    for (change, expected) in [
        (
            format!("UPDATE secure_position_sources SET sequence={next} WHERE sequence={next}-1"),
            "a listed write differs from its header",
        ),
        (
            format!(
                "INSERT INTO secure_position_sources SELECT zeroblob(32),kind,scope,author,{next},signer,tip,log_sequence+1,pending,applied FROM secure_position_sources WHERE sequence={next}-1"
            ),
            "a listed write has no header",
        ),
    ] {
        let mut inner = replica.inner.lock(Class::Background).await;
        let result: Result<(), Error> = transaction!(inner, |inner| {
            inner.conn.execute(change.as_str(), ()).await?;
            let refused = inner.seal_frontier(lineage.domain, false).await;
            assert!(
                matches!(&refused, Err(Error::Corrupt(reason)) if reason == expected),
                "{refused:?}"
            );
            Err(Error::InjectedFailure)
        });
        assert!(matches!(result, Err(Error::InjectedFailure)), "{result:?}");
    }
    replica.seal_frontier(lineage.domain, false).await.unwrap();
}
