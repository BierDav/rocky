use super::super::generations::{identity_insert, session};
use super::open_members::{an_item_and_two_tag_partitions, hold_tag_partitions};
use super::pruned_peers::{base, serve};
use super::*;
use crate::network;
use rocky_credentials::RevocationMode;

struct Behind {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 3],
    relay: Replica,
    device: Replica,
    first_final: Commitment,
}

impl Behind {
    async fn by(seals: usize) -> Self {
        Self::with(Lineage::new(), &[], seals, seals).await
    }
    async fn by_with_a_relay_that_stopped_after(seals: usize, relay_seals: usize) -> Self {
        Self::with(Lineage::new(), &[], seals, relay_seals).await
    }
    async fn with_a_partition_its_relay_cannot_open() -> Self {
        let mut lineage = Lineage::new();
        lineage.partitioned = true;
        Self::with(lineage, &["shared", "private"], 10, 10).await
    }
    async fn with(lineage: Lineage, partitions: &[&str], seals: usize, relay_seals: usize) -> Self {
        let dir = Scratch::new().await;
        let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
        let host = open(&lineage, &dir, "host", &keys[0]).await;
        let relay = open(&lineage, &dir, "relay", &keys[1]).await;
        let device = open(&lineage, &dir, "device", &keys[2]).await;
        for replica in [&host, &device] {
            hold_tag_partitions(&lineage, replica, partitions).await;
        }
        let shared = partitions.len().min(1);
        hold_tag_partitions(&lineage, &relay, &partitions[..shared]).await;
        for label in &partitions[shared..] {
            let (scope, tuple) = lineage.tag_partition(label);
            relay
                .register_partition(scope, tuple, crate::tests::PARTITION_NAME)
                .await
                .unwrap();
        }
        follow_main(&lineage, &host).await;
        let items = lineage.scope("items");
        let quiet = match partitions {
            [] => vec![lineage.scope("tags")],
            labels => labels
                .iter()
                .map(|label| lineage.tag_partition(label).0)
                .collect(),
        };
        let held: Vec<_> = std::iter::once(items).chain(quiet.clone()).collect();
        let relayed = &held[..held.len() - (partitions.len() - shared)];
        for scope in held.clone() {
            let nothing_requires_frames = crate::RetentionPolicy {
                copies: 0,
                ..Default::default()
            };
            host.set_retention_policy(scope, nothing_requires_frames)
                .await
                .unwrap();
        }
        if partitions.is_empty() {
            let quiet = "INSERT INTO tags(key,label) VALUES('quiet','tag')";
            identity_insert(&session(&host).await, quiet, vec![])
                .await
                .unwrap();
        } else {
            an_item_and_two_tag_partitions(&host, partitions).await;
        }
        let first_final = seal(&lineage, &host).await.id().unwrap();
        crate::tests::exchange_graphs(&host, &device, lineage.domain).await;
        device
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
        for scope in &held {
            sync_scope(&lineage, &host, &device, &keys[2], *scope).await;
        }
        device.finalize_path(lineage.domain).await.unwrap();
        for number in 0..seals {
            insert(&host, &format!("item {number}"), "active").await;
            seal(&lineage, &host).await;
            host.compact(lineage.domain, 0).await.unwrap();
            if number + 1 == relay_seals {
                crate::tests::exchange_graphs(&host, &relay, lineage.domain).await;
                for scope in relayed {
                    import_checkpoint(&lineage, &host, &relay, &keys[1], *scope).await;
                }
            }
        }
        list_checkpoints(&lineage, &host).await;
        for replica in [&relay, &device] {
            crate::tests::exchange_graphs(&host, replica, lineage.domain).await;
        }
        import_checkpoint(&lineage, &host, &device, &keys[2], items).await;
        device.finalize_path(lineage.domain).await.unwrap();
        let behind = Self {
            lineage,
            _dir: dir,
            keys,
            relay,
            device,
            first_final,
        };
        assert_eq!(behind.last_final().await, Some(first_final));
        behind
    }
    async fn last_final(&self) -> Option<Commitment> {
        let status = self.device.compaction_status(self.lineage.domain).await;
        status.unwrap().finalized
    }
    async fn syncs_with_the_relay(&self) -> network::SealImports {
        let (imports, _) = self.replaces_bases_from_the_relay().await;
        self.device
            .finalize_path(self.lineage.domain)
            .await
            .unwrap();
        imports
    }
    async fn replaces_bases_from_the_relay(&self) -> (network::SealImports, usize) {
        let [_, relay_key, key] = &self.keys;
        let (mut client, server) = network::link::testing::sessions(
            (&self.device, key.clone(), self.lineage.credentials(3, key)),
            (
                &self.relay,
                relay_key.clone(),
                self.lineage.credentials(3, relay_key),
            ),
        )
        .await
        .unwrap();
        let (replaced, ()) = tokio::join!(
            async {
                let imports = client.replace_outdated_bases(&self.device).await.unwrap();
                let position_requests = client.sent_counts.placement_requests;
                client.close().await.unwrap();
                (imports, position_requests)
            },
            serve(server, &self.relay)
        );
        replaced
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_relay_brings_a_quiet_table_the_listed_base_its_device_waits_for() {
    let behind = Behind::by(10).await;
    let tags = behind.lineage.scope("tags");
    let waiting = behind
        .device
        .tables_short_of_the_next_seal(behind.lineage.domain)
        .await
        .unwrap();
    let waiting: Vec<_> = waiting.iter().map(|table| table.scope).collect();
    assert_eq!(waiting, [tags], "only the quiet table's base is outdated");
    let imports = behind.syncs_with_the_relay().await;
    assert!(imports.failed.is_empty(), "{imports:?}");
    assert_eq!(
        base(&behind.device, tags).await,
        base(&behind.relay, tags).await
    );
    assert_ne!(behind.last_final().await, Some(behind.first_final));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn writes_no_peer_has_yet_survive_when_their_table_gets_the_listed_base() {
    let behind = Behind::by(10).await;
    let (device, relay) = (&behind.device, &behind.relay);
    let (items, tags) = (behind.lineage.scope("items"), behind.lineage.scope("tags"));
    let before = base(device, tags).await;
    let writer = session(device).await;
    let tag = "INSERT INTO tags(key,label) VALUES(?,'tag')";
    identity_insert(&writer, tag, vec![text("alone")])
        .await
        .unwrap();
    writer.run("BEGIN", vec![]).await.unwrap();
    let item = "INSERT INTO items(key,title) VALUES(?,'item')";
    for insert in [item, tag] {
        identity_insert(&writer, insert, vec![text("together")])
            .await
            .unwrap();
    }
    writer.run("COMMIT", vec![]).await.unwrap();

    behind.syncs_with_the_relay().await;
    assert_ne!(base(device, tags).await, before);
    assert_ne!(behind.last_final().await, Some(behind.first_final));

    relay
        .follow_bookmark(behind.lineage.domain, "main")
        .await
        .unwrap();
    for scope in [items, tags] {
        sync_scope(&behind.lineage, device, relay, &behind.keys[1], scope).await;
    }
    let written_here = "SELECT 'items',key FROM items WHERE title='item' UNION ALL SELECT 'tags',key FROM tags ORDER BY 1,2";
    let expected = [
        ("items", "together"),
        ("tags", "alone"),
        ("tags", "quiet"),
        ("tags", "together"),
    ]
    .map(|(table, key)| vec![text(table), text(key)]);
    for replica in [device, relay] {
        assert_eq!(select(replica, written_here).await, expected);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_removed_signers_base_does_not_replace_a_quiet_tables_base() {
    let behind = Behind::by(10).await;
    let tags = behind.lineage.scope("tags");
    let before = base(&behind.device, tags).await;
    let removed = revoked_signers::node_revocation(
        &behind.lineage,
        &behind.keys[0],
        RevocationMode::Lost,
        Vec::new(),
    );
    behind.device.learn_revocations(&removed).await.unwrap();
    behind.syncs_with_the_relay().await;
    assert_eq!(base(&behind.device, tags).await, before);
    let status = behind
        .device
        .compaction_status(behind.lineage.domain)
        .await
        .unwrap();
    assert!(status.waiting.is_some(), "the device reports that it waits");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn finding_outdated_bases_costs_the_same_however_many_seals_are_open() {
    let mut costs = Vec::new();
    for seals in [10, 60] {
        let behind = Behind::by(seals).await;
        let domain = behind.lineage.domain;
        let find = async || behind.device.tables_short_of_the_next_seal(domain).await;
        assert_eq!(find().await.unwrap().len(), 1);
        let before = crate::sqlite::steps();
        assert_eq!(find().await.unwrap().len(), 1);
        costs.push(crate::sqlite::steps() - before);
    }
    assert!(
        costs[1] <= costs[0] + costs[0] / 10,
        "{costs:?} VM steps with 10 and 60 open seals"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partition_its_peer_cannot_open_does_not_stop_the_other_tables() {
    let behind = Behind::with_a_partition_its_relay_cannot_open().await;
    let [shared, private] =
        ["shared", "private"].map(|label| behind.lineage.tag_partition(label).0);
    let waiting = behind
        .device
        .tables_short_of_the_next_seal(behind.lineage.domain)
        .await
        .unwrap();
    let waiting: std::collections::BTreeSet<_> = waiting.iter().map(|table| table.scope).collect();
    assert_eq!(waiting, [shared, private].into());
    let before = base(&behind.device, private).await;
    behind.syncs_with_the_relay().await;
    assert_eq!(
        base(&behind.device, shared).await,
        base(&behind.relay, shared).await
    );
    assert_eq!(base(&behind.device, private).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_that_installs_nothing_asks_for_positions_once() {
    let behind = Behind::by_with_a_relay_that_stopped_after(20, 9).await;
    let tags = behind.lineage.scope("tags");
    let before = base(&behind.device, tags).await;
    let wanted = behind.device.wanted_placements().await.unwrap().len();
    assert!(wanted > 0);
    let (imports, position_requests) = behind.replaces_bases_from_the_relay().await;
    assert!(imports.failed.is_empty(), "{imports:?}");
    assert_eq!(base(&behind.device, tags).await, before);
    assert_eq!(position_requests, wanted);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn asking_again_after_a_new_base_looks_only_at_later_seals() {
    let mut costs = Vec::new();
    for seals in [10, 58] {
        let behind = Behind::by(seals).await;
        behind.replaces_bases_from_the_relay().await;
        let status = behind
            .device
            .checkpoint_status(behind.lineage.scope("tags"))
            .await
            .unwrap();
        let based_at = status.checkpoint.unwrap().statement.seal.unwrap();
        let again = async || behind.device.wanted_placements_after(&[based_at]).await;
        assert_eq!(
            again().await.unwrap(),
            behind.device.wanted_placements().await.unwrap()
        );
        let before = crate::sqlite::steps();
        again().await.unwrap();
        costs.push(crate::sqlite::steps() - before);
    }
    assert!(
        costs[1] <= costs[0] + costs[0] / 10,
        "{costs:?} VM steps with 10 and 58 open seals"
    );
}
