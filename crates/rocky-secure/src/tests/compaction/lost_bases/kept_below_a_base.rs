use super::*;
use std::collections::BTreeSet;

const COMPACTS: usize = 0;
const IMPORTS: usize = 1;
const UNCONFIRMED: usize = 2;
const WRITES: usize = 5;
const OWN_ENTRIES: &str = "SELECT hash FROM secure_operations WHERE author IN (SELECT author FROM secure_own_logs) ORDER BY hash";
const APPLIED_ENTRIES: &str = "SELECT a.hash FROM secure_applied a JOIN secure_operations o ON o.hash=a.hash AND o.status='applied' ORDER BY a.hash";
const VERDICTS: &str = "SELECT hash,txn,era,members,sealed,deciding_seal,dropped,violated,undo,verdict_unknown FROM secure_replayed ORDER BY hash";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entries {
    Applied,
    WaitingAfterARestart,
}

struct SameBase {
    devices: Devices,
    compacted_itself: Replica,
    kept: BTreeSet<Vec<u8>>,
}

impl SameBase {
    async fn new(entries: Entries) -> Self {
        let mut devices = Devices::that_know_each_other(UNCONFIRMED + 1).await;
        let both = [COMPACTS, IMPORTS];
        let everything = ["items", "tags"];
        devices
            .append(COMPACTS, &everything, "<first>", "common")
            .await;
        devices.meet(&both).await;
        for write in 1..WRITES {
            for device in both {
                let key = format!("device {device} write {write}");
                devices.append(device, &everything, "<write>", &key).await;
                devices.append(device, &["items"], "<alone>", "alone").await;
            }
            devices.meet(&both).await;
        }
        devices.seal(COMPACTS).await;
        let everywhere = "SELECT hash FROM secure_operations";
        let sealed = hashes(devices.at(COMPACTS), everywhere).await;
        let mut kept = hashes(devices.at(IMPORTS), OWN_ENTRIES).await;
        kept.retain(|entry| sealed.contains(entry));
        assert!(kept.len() >= WRITES);
        devices.compact(COMPACTS).await;
        let domain = devices.lineage.domain;
        crate::tests::exchange_graphs(devices.at(COMPACTS), devices.at(IMPORTS), domain).await;

        devices.replicas[IMPORTS].take().unwrap().close().await;
        for suffix in ["", "-wal"] {
            let [from, to] =
                ["d1", "same"].map(|name| devices.dir.path().join(format!("{name}.db{suffix}")));
            if rocky_platform::fs::exists(from.clone()) {
                rocky_platform::fs::copy(from, to).unwrap();
            }
        }
        let key = &devices.keys[IMPORTS];
        let compacted_itself = open(&devices.lineage, &devices.dir, "same", key).await;
        devices.start(IMPORTS).await;
        for device in [&compacted_itself, devices.at(IMPORTS)] {
            device.finalize_path(domain).await.unwrap();
        }
        compacted_itself.compact(domain, 0).await.unwrap();
        if entries == Entries::WaitingAfterARestart {
            for scope in devices.scopes() {
                devices.at(IMPORTS).restart_scope_for_test(scope).await;
            }
            let applied = hashes(devices.at(IMPORTS), APPLIED_ENTRIES).await;
            assert_eq!(applied, BTreeSet::new());
        }
        for scope in devices.scopes() {
            let report = import_checkpoint_report(
                &devices.lineage,
                devices.at(COMPACTS),
                devices.at(IMPORTS),
                &devices.keys[IMPORTS],
                scope,
            )
            .await;
            let mut again = report.reapplied.iter().chain(&report.pending);
            let twice = again.find(|hash| kept.contains(hash.as_bytes().as_slice()));
            assert_eq!(twice, None, "{entries:?}: the base holds its effect");
        }
        for scope in devices.scopes() {
            devices.at(IMPORTS).restored(scope).await.unwrap();
        }
        let finished = devices.at(IMPORTS).finish_seal_rebootstrap(domain).await;
        finished.unwrap();
        devices.at(IMPORTS).finalize_path(domain).await.unwrap();
        let same = Self {
            devices,
            compacted_itself,
            kept,
        };
        same.every_kept_entry_is_applied(entries).await;
        same
    }
    async fn every_kept_entry_is_applied(&self, entries: Entries) {
        let imported = self.devices.at(IMPORTS);
        for (state, stored) in [("held", OWN_ENTRIES), ("applied", APPLIED_ENTRIES)] {
            let mut missing = self.kept.clone();
            for entry in hashes(imported, stored).await {
                missing.remove(&entry);
            }
            assert_eq!(missing.len(), 0, "{entries:?}: not {state}");
        }
        assert_eq!(
            self.devices.rows(IMPORTS).await,
            self.devices.rows(COMPACTS).await,
            "{entries:?}"
        );
        assert_eq!(imported.blockers().await.unwrap(), [], "{entries:?}");
    }
    async fn verdicts_of_kept_entries(&self, replica: &Replica) -> Vec<Vec<SqlValue>> {
        let mut verdicts = stored(replica, VERDICTS).await;
        verdicts.retain(
            |verdict| matches!(&verdict[0], SqlValue::Blob(hash) if self.kept.contains(hash)),
        );
        verdicts
    }
}

async fn stored(replica: &Replica, sql: &str) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(&inner.conn, sql).await.unwrap()
}

async fn hashes(replica: &Replica, sql: &str) -> BTreeSet<Vec<u8>> {
    stored(replica, sql)
        .await
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(hash)] => hash.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[tokio::test]
async fn an_import_judges_kept_entries_as_an_own_compaction_does() {
    let same = SameBase::new(Entries::Applied).await;
    let compacted = same.verdicts_of_kept_entries(&same.compacted_itself).await;
    assert!(!compacted.is_empty());
    let imported = same.devices.at(IMPORTS);
    assert_eq!(same.verdicts_of_kept_entries(imported).await, compacted);
}

#[tokio::test]
async fn a_device_that_kept_entries_below_an_imported_base_opens_writes_and_seals_on() {
    for entries in [Entries::Applied, Entries::WaitingAfterARestart] {
        let mut same = SameBase::new(entries).await;
        same.devices.restart(IMPORTS).await;
        same.every_kept_entry_is_applied(entries).await;
        for device in [COMPACTS, IMPORTS] {
            let key = format!("later {device}");
            same.devices
                .append(device, &["items", "tags"], "<later>", &key)
                .await;
        }
        same.devices.meet(&[COMPACTS, IMPORTS]).await;
        same.devices.seal(IMPORTS).await;
        same.devices.compact(IMPORTS).await;
        same.devices.meet(&[COMPACTS, IMPORTS]).await;
        same.every_kept_entry_is_applied(entries).await;
    }
}
