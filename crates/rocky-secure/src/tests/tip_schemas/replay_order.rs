use super::super::compaction::{
    self, Replica, bookmark, follow_main, insert, scalar, sign_seal, titles,
};
use super::super::generations::{identity_insert, text, write};
use super::pending_close::*;
use super::*;
use rocky_core::SqlValue;
use rocky_core::replay::{DropReason, TransactionOutcome};
use rocky_credentials::AuthorMark;

mod covered_moves;

pub(super) struct Devices<const N: usize> {
    pub(super) lineage: Lineage,
    pub(super) dir: Scratch,
    pub(super) keys: [PrivateKey; N],
    pub(super) replicas: Vec<Replica>,
}

impl<const N: usize> Devices<N> {
    pub(super) async fn following_main() -> Self {
        let lineage = Lineage::new();
        let dir = Scratch::new().await;
        let keys: [PrivateKey; N] = std::array::from_fn(|_| PrivateKey::new());
        let mut replicas = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            let replica = compaction::open(&lineage, &dir, &format!("d{index}"), key).await;
            follow_main(&lineage, &replica).await;
            replicas.push(replica);
        }
        Self {
            lineage,
            dir,
            keys,
            replicas,
        }
    }
    pub(super) async fn send(&self, author: usize, target: usize) -> Vec<ReceiveStatus> {
        receive(
            &self.lineage,
            (&self.replicas[author], &self.keys[author]),
            (&self.replicas[target], &self.keys[target]),
        )
        .await
    }
    pub(super) async fn publish(
        &self,
        tip: rocky_core::TipId,
        frontier: Vec<AuthorMark>,
    ) -> rocky_core::TipId {
        let contents = crate::SealContents {
            advances: frontier,
            abandoned: Vec::new(),
        };
        self.publish_contents(tip, contents).await
    }
    pub(super) async fn contents(&self, replica: usize) -> crate::SealContents {
        let replica = &self.replicas[replica];
        let tip = replica.followed_tip().await;
        let domain = self.lineage.domain;
        let at_most = replica.newly_sealed_at_most(domain).await.unwrap();
        let exactly = replica.newly_sealed(domain).await.unwrap();
        assert!(
            at_most.transactions >= exactly.transactions
                && at_most.operations >= exactly.operations
                && at_most.bytes >= exactly.bytes,
            "the estimate {at_most:?} is below the count {exactly:?}"
        );
        let contents = replica.seal_contents(domain, tip, false).await;
        contents.unwrap()
    }
    pub(super) async fn publish_contents(
        &self,
        tip: rocky_core::TipId,
        contents: crate::SealContents,
    ) -> rocky_core::TipId {
        let seal = compaction::sign_contents(&self.lineage, tip, contents);
        let next = seal.successor().unwrap().unwrap();
        let statements = [
            TipStatement::Seal(seal),
            bookmark(&self.lineage, Some(tip), next),
        ];
        for replica in &self.replicas {
            replica.receive_tip_statements(&statements).await.unwrap();
        }
        next
    }
    pub(super) async fn list_bases(&self, source: usize, target: usize) {
        let sealer = &self.replicas[source];
        sealer.compact(self.lineage.domain, 0).await.unwrap();
        compaction::list_checkpoints(&self.lineage, sealer).await;
        let listed = sealer.tip_statements(None, 32).await.unwrap();
        self.finalize(target, &listed).await;
    }
    pub(super) async fn import_base(&self, source: usize, target: usize) {
        self.list_bases(source, target).await;
        let sealer = &self.replicas[source];
        for table in ["items", "tags"] {
            compaction::import_checkpoint(
                &self.lineage,
                sealer,
                &self.replicas[target],
                &self.keys[target],
                self.lineage.scope(table),
            )
            .await;
        }
    }
    pub(super) async fn frontier(&self, replica: usize) -> Vec<AuthorMark> {
        self.replicas[replica]
            .seal_frontier(self.lineage.domain, false)
            .await
            .unwrap()
    }
    pub(super) fn without(&self, frontier: &[AuthorMark], author: usize) -> Vec<AuthorMark> {
        frontier
            .iter()
            .filter(|mark| mark.author != writer_of(&self.keys[author]))
            .cloned()
            .collect()
    }
    pub(super) async fn finalize(&self, replica: usize, statements: &[TipStatement]) {
        let replica = &self.replicas[replica];
        replica.receive_tip_statements(statements).await.unwrap();
        replica.finalize_path(self.lineage.domain).await.unwrap();
    }
    pub(super) async fn titles(&self, replica: usize) -> Vec<Vec<SqlValue>> {
        titles(&self.replicas[replica]).await
    }
}

async fn a_losing_seal_was_finalized_first(followed: bool) {
    const SIGNED_PAIRS: usize = 64;
    let (a, b, c) = (0, 1, 2);
    for _ in 0..SIGNED_PAIRS {
        let devices = Devices::<3>::following_main().await;
        let lineage = &devices.lineage;
        insert(&devices.replicas[b], "shared", "from b").await;
        insert(&devices.replicas[a], "shared", "from a").await;
        devices.send(b, a).await;
        devices.send(a, c).await;
        devices.send(b, c).await;
        let full = devices.frontier(a).await;
        let tip = devices.replicas[a].followed_tip().await;
        let loser = sign_seal(lineage, tip, devices.without(&full, b));
        let winner = sign_seal(lineage, tip, full);
        if winner.id().unwrap() > loser.id().unwrap() {
            continue;
        }
        let moved =
            |seal: &SignedSeal| bookmark(lineage, Some(tip), seal.successor().unwrap().unwrap());
        let mut statements = vec![TipStatement::Seal(loser.clone())];
        if followed {
            statements.push(moved(&loser));
        }
        devices.finalize(a, &statements).await;
        let status = devices.replicas[a]
            .compaction_status(lineage.domain)
            .await
            .unwrap();
        assert_eq!(status.finalized, Some(loser.id().unwrap()));
        let rival = [TipStatement::Seal(winner.clone()), moved(&winner)];
        for replica in [a, c] {
            devices.finalize(replica, &rival).await;
            let status = devices.replicas[replica]
                .compaction_status(lineage.domain)
                .await
                .unwrap();
            assert_eq!(status.finalized, Some(winner.id().unwrap()));
        }
        assert_eq!(devices.titles(a).await, devices.titles(c).await);
        return;
    }
    unreachable!("half of all signed pairs rank the full seal first");
}

#[tokio::test]
async fn a_device_that_finalized_the_losing_seal_agrees_once_the_winner_arrives() {
    a_losing_seal_was_finalized_first(false).await;
}

#[tokio::test]
async fn a_device_that_followed_the_losing_seal_agrees_once_the_winner_arrives() {
    a_losing_seal_was_finalized_first(true).await;
}

#[tokio::test]
async fn a_write_left_out_by_a_seal_survives_when_the_bookmark_arrives_after_finalization() {
    let (a, b, c) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    let lineage = &devices.lineage;
    insert(&devices.replicas[b], "left out", "from b").await;
    insert(&devices.replicas[a], "covered", "from a").await;
    devices.send(b, a).await;
    devices.send(a, c).await;
    devices.send(b, c).await;
    let without_b = devices.without(&devices.frontier(a).await, b);
    for _ in ["the write's own tip", "a descendant tip"] {
        let tip = devices.replicas[a].followed_tip().await;
        let seal = sign_seal(lineage, tip, without_b.clone());
        let moved = bookmark(lineage, Some(tip), seal.successor().unwrap().unwrap());
        let seal = TipStatement::Seal(seal);
        devices.finalize(a, std::slice::from_ref(&seal)).await;
        devices.finalize(a, std::slice::from_ref(&moved)).await;
        devices.finalize(c, &[seal, moved]).await;
        assert_eq!(devices.titles(a).await, devices.titles(c).await);
        assert_eq!(devices.titles(a).await.len(), 2);
    }
    for replica in [a, c] {
        compaction::seal(lineage, &devices.replicas[replica]).await;
        devices.finalize(replica, &[]).await;
    }
    assert_eq!(devices.titles(a).await, devices.titles(c).await);
    assert_eq!(devices.titles(a).await.len(), 2);
}

#[tokio::test]
async fn a_checkpoint_older_than_a_finalized_seal_keeps_the_edits_that_seal_left_out() {
    let (a, b, c, imports) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let lineage = &devices.lineage;
    let publish = async |tip, frontier| {
        let seal = sign_seal(lineage, tip, frontier);
        let next = seal.successor().unwrap().unwrap();
        let statements = [TipStatement::Seal(seal), bookmark(lineage, Some(tip), next)];
        for replica in &devices.replicas {
            replica.receive_tip_statements(&statements).await.unwrap();
        }
        next
    };
    insert(&devices.replicas[a], "base", "sealed").await;
    let tip = devices.replicas[a].followed_tip().await;
    let tip = publish(tip, devices.frontier(a).await).await;
    devices.send(a, c).await;
    devices.send(a, imports).await;
    devices.replicas[a]
        .compact(lineage.domain, 0)
        .await
        .unwrap();
    compaction::list_checkpoints(lineage, &devices.replicas[a]).await;

    insert(&devices.replicas[b], "shared", "from b").await;
    devices.send(b, c).await;
    write(
        &devices.replicas[c],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    devices.send(b, imports).await;
    devices.send(c, imports).await;
    let full = devices.frontier(imports).await;
    let tip = publish(tip, devices.without(&full, b)).await;
    for replica in [c, imports] {
        devices.finalize(replica, &[]).await;
    }
    let listed = devices.replicas[a].tip_statements(None, 32).await.unwrap();
    devices.finalize(imports, &listed).await;
    compaction::import_checkpoint(
        lineage,
        &devices.replicas[a],
        &devices.replicas[imports],
        &devices.keys[imports],
        lineage.scope("items"),
    )
    .await;

    publish(tip, full).await;
    for replica in [c, imports] {
        devices.finalize(replica, &[]).await;
    }
    let edited = vec![text("shared"), text("edited")];
    assert!(devices.titles(c).await.contains(&edited));
    assert_eq!(devices.titles(c).await, devices.titles(imports).await);
}

#[tokio::test]
async fn an_answer_on_a_write_an_earlier_seal_left_out_is_open_again_once_its_own_seal_lost() {
    const SIGNED_PAIRS: usize = 64;
    let (inserts, renames, seals, rival) = (0, 1, 2, 3);
    for _ in 0..SIGNED_PAIRS {
        let devices = Devices::<4>::following_main().await;
        let lineage = &devices.lineage;
        insert(&devices.replicas[rival], "taken", "written first").await;
        insert(&devices.replicas[inserts], "shared", "inserted").await;
        for target in [renames, seals, rival] {
            devices.send(inserts, target).await;
        }
        let rename = "UPDATE items SET key='taken' WHERE key='shared'";
        write(&devices.replicas[renames], rename).await;
        for target in [seals, rival] {
            devices.send(renames, target).await;
        }
        let placed = devices.replicas[renames].replayed_positions().await;
        let placed = placed.unwrap().into_iter();
        let (renamed, _) = placed.max_by(|a, b| a.1.cmp(&b.1)).unwrap();
        let answer = async |device: usize| {
            let answer = devices.replicas[device].transaction_outcome(renamed).await;
            answer.unwrap()
        };
        let covers_the_rename_alone = devices.without(&devices.frontier(seals).await, inserts);
        let tip = devices.replicas[seals].followed_tip().await;
        let tip = devices.publish(tip, covers_the_rename_alone).await;
        for device in [inserts, renames, seals, rival] {
            devices.finalize(device, &[]).await;
        }
        let open = Some(TransactionOutcome::Applied { sealed: false });
        assert_eq!(answer(seals).await, open, "the seal left the rename out");

        insert(&devices.replicas[seals], "unseen", "needs a base").await;
        devices.send(seals, rival).await;
        let loser = sign_seal(lineage, tip, devices.frontier(seals).await);
        let winner = sign_seal(lineage, tip, devices.frontier(rival).await);
        if winner.id().unwrap() > loser.id().unwrap() {
            continue;
        }
        let followed = |seal: &SignedSeal| {
            let next = seal.successor().unwrap().unwrap();
            let moved = bookmark(lineage, Some(tip), next);
            [TipStatement::Seal(seal.clone()), moved]
        };
        devices.finalize(seals, &followed(&loser)).await;
        devices.import_base(seals, renames).await;
        let applied = Some(TransactionOutcome::Applied { sealed: true });
        assert_eq!(answer(renames).await, applied);
        devices.finalize(rival, &followed(&winner)).await;
        let dropped = Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed: true,
        });
        assert_eq!(answer(rival).await, dropped);
        devices.finalize(renames, &followed(&winner)).await;
        assert_ne!(answer(renames).await, applied, "its seal lost");
        devices.import_base(rival, renames).await;
        assert_eq!(answer(renames).await, dropped);
        assert_eq!(devices.titles(renames).await, devices.titles(rival).await);
        return;
    }
    unreachable!("half of all signed pairs rank the rival first");
}

#[tokio::test]
async fn a_write_concurrent_with_a_transaction_orders_the_same_in_every_arrival_order() {
    const AHEAD_OF_EVERY_WALL_CLOCK_SECONDS: u64 = 20;
    let (a, b, sees_a_first, sees_b_first) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    crate::CLOCK_SKEW.with(|skew| skew.set(AHEAD_OF_EVERY_WALL_CLOCK_SECONDS));
    insert(&devices.replicas[a], "shared", "base").await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    for target in [b, sees_a_first, sees_b_first] {
        devices.send(a, target).await;
    }
    if writer_of(&devices.keys[b]) < writer_of(&devices.keys[a]) {
        insert(&devices.replicas[b], "unrelated", "takes the first clock").await;
    }
    write(
        &devices.replicas[b],
        "UPDATE items SET title='from b' WHERE key='shared'",
    )
    .await;
    let sql = session(&devices.replicas[a]).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run("UPDATE items SET title='from a' WHERE key='shared'", vec![])
        .await
        .unwrap();
    identity_insert(
        &sql,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("tag"), text("beside")],
    )
    .await
    .unwrap();
    sql.run("COMMIT", vec![]).await.unwrap();
    devices.send(a, sees_a_first).await;
    devices.send(b, sees_a_first).await;
    devices.send(b, sees_b_first).await;
    devices.send(a, sees_b_first).await;
    assert_eq!(
        devices.titles(sees_a_first).await,
        devices.titles(sees_b_first).await
    );
}

struct RestoredBehindALeftOutEdit {
    devices: Devices<5>,
    next_tip: rocky_core::TipId,
}

impl RestoredBehindALeftOutEdit {
    const SEALER: usize = 0;
    const INSERTS: usize = 1;
    const EDITS: usize = 2;
    const RESTORED: usize = 3;
    const BASE: usize = 4;

    async fn new() -> Self {
        let devices = Devices::<5>::following_main().await;
        insert(&devices.replicas[Self::BASE], "base", "sealed").await;
        identity_insert(
            &session(&devices.replicas[Self::BASE]).await,
            "INSERT INTO tags(key,label) VALUES(?,?)",
            vec![text("base"), text("sealed")],
        )
        .await
        .unwrap();
        insert(&devices.replicas[Self::INSERTS], "shared", "from b").await;
        devices.send(Self::BASE, Self::EDITS).await;
        insert(&devices.replicas[Self::BASE], "base later", "sealed").await;
        devices.send(Self::BASE, Self::SEALER).await;
        devices.send(Self::INSERTS, Self::EDITS).await;
        devices.send(Self::INSERTS, Self::SEALER).await;
        write(
            &devices.replicas[Self::EDITS],
            "UPDATE items SET title='edited by c' WHERE key='shared'",
        )
        .await;
        devices.send(Self::EDITS, Self::SEALER).await;
        let first = devices.frontier(Self::SEALER).await;
        let tip = devices.replicas[Self::SEALER].followed_tip().await;
        let next_tip = devices
            .publish(tip, devices.without(&first, Self::INSERTS))
            .await;
        devices.finalize(Self::SEALER, &[]).await;
        devices.import_base(Self::SEALER, Self::RESTORED).await;
        Self { devices, next_tip }
    }
    async fn seal_everything(&self) {
        let full = self.devices.frontier(Self::SEALER).await;
        self.devices.publish(self.next_tip, full).await;
        self.devices.finalize(Self::SEALER, &[]).await;
        self.devices.finalize(Self::RESTORED, &[]).await;
    }
    async fn restored_loses_the_items_key(&mut self) -> crate::KeyMaterial {
        let lineage = &self.devices.lineage;
        let items = lineage.scope("items");
        let mut config = lineage.config(3, &self.devices.keys[Self::RESTORED]);
        let key = config
            .keys
            .iter()
            .find(|key| key.scope == items)
            .cloned()
            .unwrap();
        config.keys.retain(|key| key.scope != items);
        drop(self.devices.replicas.remove(Self::RESTORED));
        let keyless = lineage
            .open_with(
                &self.devices.dir.path().join("d3.db"),
                config,
                3,
                Some(lineage.projection(3)),
            )
            .await
            .unwrap();
        self.devices.replicas.insert(Self::RESTORED, keyless);
        key
    }
    async fn restored_learns_the_editor_is_revoked(&self) {
        self.devices.replicas[Self::RESTORED]
            .learn_revocations(&compaction::revoked_signers::node_revocation(
                &self.devices.lineage,
                &self.devices.keys[Self::EDITS],
                rocky_credentials::RevocationMode::Lost,
                Vec::new(),
            ))
            .await
            .unwrap();
    }
    async fn restored_waits_for(&self) -> Option<String> {
        self.devices.replicas[Self::RESTORED]
            .compaction_status(self.devices.lineage.domain)
            .await
            .unwrap()
            .waiting
    }
    async fn base_covers_the_edit(&self) -> bool {
        let positions = self.devices.replicas[Self::SEALER]
            .replayed_positions()
            .await
            .unwrap();
        let editor = writer_of(&self.devices.keys[Self::EDITS]);
        let ((_, edit), _) = positions
            .values()
            .find(|((_, stamp), _)| stamp.author == editor)
            .unwrap();
        self.devices.replicas[Self::RESTORED]
            .base_covers(self.devices.lineage.scope("items"), edit)
            .await
            .unwrap()
    }
    async fn assert_converged(&self) {
        let devices = &self.devices;
        assert_eq!(self.restored_waits_for().await, None);
        assert!(
            devices
                .titles(Self::RESTORED)
                .await
                .iter()
                .flatten()
                .any(|value| *value == text("edited by c"))
        );
        assert_eq!(
            devices.titles(Self::SEALER).await,
            devices.titles(Self::RESTORED).await
        );
        let placed = async |replica: usize| {
            devices.replicas[replica]
                .replayed_positions()
                .await
                .unwrap()
        };
        let (full, restored) = (placed(Self::SEALER).await, placed(Self::RESTORED).await);
        assert!(!restored.is_empty());
        for (transaction, position) in restored {
            assert_eq!(full[&transaction], position);
        }
    }
}

#[tokio::test]
async fn a_base_whose_seal_left_an_edit_out_waits_for_it_before_the_next_seal() {
    type Case = RestoredBehindALeftOutEdit;
    let case = Case::new().await;
    case.devices.send(Case::INSERTS, Case::RESTORED).await;
    case.seal_everything().await;
    assert_eq!(
        case.restored_waits_for().await.as_deref(),
        Some(crate::replica::LEFT_OUT_OF_BASE)
    );
    assert!(!case.base_covers_the_edit().await);
    case.devices.send(Case::EDITS, Case::RESTORED).await;
    case.devices.finalize(Case::RESTORED, &[]).await;
    case.assert_converged().await;
}

#[tokio::test]
async fn a_left_out_edit_that_arrives_before_the_insert_it_builds_on_waits_for_it() {
    type Case = RestoredBehindALeftOutEdit;
    let case = Case::new().await;
    assert_eq!(
        case.devices.send(Case::EDITS, Case::RESTORED).await,
        [ReceiveStatus::PendingDependencies]
    );
    case.devices.finalize(Case::RESTORED, &[]).await;
    case.seal_everything().await;
    assert!(
        case.restored_waits_for()
            .await
            .is_some_and(|reason| reason.contains("missing frames")),
        "the insert has not arrived"
    );
    case.devices.send(Case::INSERTS, Case::RESTORED).await;
    case.devices.finalize(Case::RESTORED, &[]).await;
    case.assert_converged().await;
}

#[tokio::test]
async fn a_revoked_head_inside_the_base_does_not_stand_in_for_a_missing_insert() {
    type Case = RestoredBehindALeftOutEdit;
    let case = Case::new().await;
    let lineage = &case.devices.lineage;
    let items = lineage.scope("items");
    let [edits, restored] = [Case::EDITS, Case::RESTORED].map(|at| &case.devices.replicas[at]);
    assert_eq!(
        case.devices.send(Case::EDITS, Case::RESTORED).await,
        [ReceiveStatus::PendingDependencies]
    );
    let revoked = compaction::revoked_signers::node_revocation(
        lineage,
        &case.devices.keys[Case::BASE],
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    for replica in [edits, restored] {
        replica.learn_revocations(&revoked).await.unwrap();
    }
    let missing = restored.missing_heads(items).await.unwrap();
    assert_eq!(missing.len(), 2, "the insert and the older covered head");
    let key = &case.devices.keys[Case::RESTORED];
    let evidence = edits
        .revoked_heads(
            key.public_key(),
            &lineage.credentials(2, key),
            items,
            &missing,
        )
        .await
        .unwrap();
    assert_eq!(evidence.len(), 1, "only the older head's author is revoked");
    restored
        .receive_revoked_heads(items, evidence)
        .await
        .unwrap();
    assert!(
        restored.replayed_positions().await.unwrap().is_empty(),
        "the edit still waits for the insert"
    );
    case.devices.send(Case::INSERTS, Case::RESTORED).await;
    case.seal_everything().await;
    case.assert_converged().await;
}

#[tokio::test]
async fn an_edit_received_with_its_insert_applies_in_any_order_of_its_heads() {
    type Case = RestoredBehindALeftOutEdit;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let case = Case::new().await;
        let to_restored = async |author: usize| {
            frames_by(
                &case.devices.lineage,
                (&case.devices.replicas[author], &case.devices.keys[author]),
                (
                    &case.devices.replicas[Case::RESTORED],
                    &case.devices.keys[Case::RESTORED],
                ),
            )
            .await
        };
        let (edit, inserted) = (
            to_restored(Case::EDITS).await,
            to_restored(Case::INSERTS).await,
        );
        let heads = &edit[0].operation_ref().unwrap().header.previous;
        assert_eq!(heads.len(), 2);
        if !seen.insert(heads[0] == inserted[0].id().unwrap()) {
            continue;
        }
        let restored = &case.devices.replicas[Case::RESTORED];
        for status in restored.receive_all([edit, inserted].concat()).await {
            status.unwrap();
        }
        assert_eq!(restored.replayed_positions().await.unwrap().len(), 2);
        case.seal_everything().await;
        case.assert_converged().await;
        if seen.len() == 2 {
            return;
        }
    }
    panic!("the insert never sorted on both sides of the older head");
}

#[tokio::test]
async fn a_left_out_write_whose_author_was_revoked_here_waits_for_a_listed_checkpoint() {
    type Case = RestoredBehindALeftOutEdit;
    let case = Case::new().await;
    case.devices.send(Case::EDITS, Case::RESTORED).await;
    case.restored_learns_the_editor_is_revoked().await;
    case.devices.send(Case::INSERTS, Case::RESTORED).await;
    case.seal_everything().await;
    assert_eq!(
        case.restored_waits_for().await.as_deref(),
        Some(crate::replica::LEFT_OUT_OF_BASE),
        "the full device sealed the edit that is refused here"
    );
    case.devices.import_base(Case::SEALER, Case::RESTORED).await;
    assert_eq!(case.restored_waits_for().await, None);
    assert_eq!(
        case.devices.titles(Case::SEALER).await,
        case.devices.titles(Case::RESTORED).await
    );
}

#[tokio::test]
async fn a_sealed_write_whose_author_was_revoked_here_waits_for_a_listed_checkpoint() {
    let (inserts, edits, sealer, late) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    insert(&devices.replicas[inserts], "shared", "inserted").await;
    devices.send(inserts, edits).await;
    devices.send(inserts, sealer).await;
    write(
        &devices.replicas[edits],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    devices.send(edits, sealer).await;
    assert_eq!(
        devices.send(edits, late).await,
        [ReceiveStatus::PendingDependencies]
    );
    devices.replicas[late]
        .learn_revocations(&compaction::revoked_signers::node_revocation(
            &devices.lineage,
            &devices.keys[edits],
            rocky_credentials::RevocationMode::Lost,
            Vec::new(),
        ))
        .await
        .unwrap();
    devices.send(inserts, late).await;
    let covered = devices.frontier(sealer).await;
    let editor = writer_of(&devices.keys[edits]);
    assert!(
        devices
            .frontier(late)
            .await
            .iter()
            .all(|mark| mark.author != editor),
        "a device can't seal a write it refused"
    );
    devices.replicas[late]
        .audit(devices.lineage.scope("items"))
        .await
        .unwrap();
    devices
        .publish(devices.replicas[sealer].followed_tip().await, covered)
        .await;
    devices.finalize(sealer, &[]).await;
    devices.finalize(late, &[]).await;
    let waiting = devices.replicas[late]
        .compaction_status(devices.lineage.domain)
        .await
        .unwrap()
        .waiting;
    assert!(
        waiting.is_some_and(|reason| reason.contains("missing frames")),
        "the seal covers the edit that is refused here"
    );
    devices.import_base(sealer, late).await;
    assert_eq!(devices.titles(sealer).await, devices.titles(late).await);
}

#[tokio::test]
async fn a_write_accepted_before_its_author_was_revoked_survives_a_replay() {
    let (inserts, edits, late) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    insert(&devices.replicas[inserts], "shared", "inserted").await;
    devices.send(inserts, edits).await;
    devices.send(inserts, late).await;
    insert(&devices.replicas[inserts], "concurrent", "arrives late").await;
    write(
        &devices.replicas[edits],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    devices.send(edits, late).await;
    devices.replicas[late]
        .learn_revocations(&compaction::revoked_signers::node_revocation(
            &devices.lineage,
            &devices.keys[edits],
            rocky_credentials::RevocationMode::Lost,
            Vec::new(),
        ))
        .await
        .unwrap();
    devices.send(inserts, late).await;
    assert_eq!(
        devices.titles(late).await,
        [
            vec![text("concurrent"), text("arrives late")],
            vec![text("shared"), text("edited")],
        ],
        "the late insert replays the edit after it, which was accepted before the revocation"
    );
}

#[tokio::test]
async fn a_seal_alone_decides_whether_a_revoked_authors_accepted_write_stays() {
    let (inserts, edits, accepted, never_saw) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    insert(&devices.replicas[inserts], "shared", "inserted").await;
    for target in [edits, accepted, never_saw] {
        devices.send(inserts, target).await;
    }
    write(
        &devices.replicas[edits],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    devices.send(edits, accepted).await;
    let covering_the_edit = devices.frontier(accepted).await;
    for replica in [accepted, never_saw] {
        devices.replicas[replica]
            .learn_revocations(&compaction::revoked_signers::node_revocation(
                &devices.lineage,
                &devices.keys[edits],
                rocky_credentials::RevocationMode::Lost,
                Vec::new(),
            ))
            .await
            .unwrap();
    }
    let without_the_edit = devices.frontier(never_saw).await;
    let tip = devices
        .publish(
            devices.replicas[accepted].followed_tip().await,
            without_the_edit,
        )
        .await;
    for replica in [accepted, never_saw] {
        devices.finalize(replica, &[]).await;
        assert_eq!(
            devices.titles(replica).await,
            [vec![text("shared"), text("inserted")]],
            "no device keeps an edit that others can never receive"
        );
    }
    devices.publish(tip, covering_the_edit).await;
    devices.finalize(accepted, &[]).await;
    assert_eq!(
        devices.titles(accepted).await,
        [vec![text("shared"), text("edited")]],
        "a device that accepted the edit seals it like the device that covered it"
    );
}

async fn revoke<const N: usize>(devices: &Devices<N>, node: usize, learners: &[usize]) {
    let revocations = compaction::revoked_signers::node_revocation(
        &devices.lineage,
        &devices.keys[node],
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    for learner in learners {
        devices.replicas[*learner]
            .learn_revocations(&revocations)
            .await
            .unwrap();
    }
}

async fn fetch_refused_heads<const N: usize>(devices: &Devices<N>, from: usize, target: usize) {
    let items = devices.lineage.scope("items");
    let missing = devices.replicas[target].missing_heads(items).await.unwrap();
    let evidence = devices.replicas[from]
        .revoked_heads(
            devices.keys[target].public_key(),
            &devices.lineage.credentials(2, &devices.keys[target]),
            items,
            &missing,
        )
        .await
        .unwrap();
    devices.replicas[target]
        .receive_revoked_heads(items, evidence)
        .await
        .unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HolderLearns {
    BeforeTheSeal,
    AfterTheSeal,
    WhileItsBaseIsPrepared,
}

async fn a_seal_covers_a_write_built_on_a_revoked_one(learns: HolderLearns) {
    let (admin, edits, holder, informed) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    insert(&devices.replicas[admin], "shared", "inserted").await;
    for target in [edits, holder, informed] {
        devices.send(admin, target).await;
    }
    write(
        &devices.replicas[edits],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    for target in [holder, informed] {
        devices.send(edits, target).await;
    }
    write(
        &devices.replicas[holder],
        "UPDATE items SET title='by the holder' WHERE key='shared'",
    )
    .await;
    write(
        &devices.replicas[admin],
        "UPDATE items SET title='by the admin, later' WHERE key='shared'",
    )
    .await;
    devices.send(admin, holder).await;
    devices.send(holder, informed).await;
    revoke(&devices, edits, &[admin, informed]).await;
    if learns == HolderLearns::BeforeTheSeal {
        revoke(&devices, edits, &[holder]).await;
    }
    devices.send(holder, admin).await;
    fetch_refused_heads(&devices, informed, admin).await;
    let contents = devices.contents(admin).await;
    let holder_writes = writer_of(&devices.keys[holder]);
    assert!(
        contents
            .advances
            .iter()
            .any(|mark| mark.author == holder_writes),
        "the seal covers the write that builds on the revoked one"
    );
    devices
        .publish_contents(devices.replicas[admin].followed_tip().await, contents)
        .await;
    for replica in [admin, holder] {
        devices.finalize(replica, &[]).await;
    }
    match learns {
        HolderLearns::BeforeTheSeal => {}
        HolderLearns::AfterTheSeal => revoke(&devices, edits, &[holder]).await,
        HolderLearns::WhileItsBaseIsPrepared => {
            let replica = &devices.replicas[holder];
            let (first, resume_first) = replica.pause_base_prepare().await;
            let (compacted, ()) = tokio::join!(replica.compact(devices.lineage.domain, 0), async {
                first.await.unwrap();
                let (second, resume_second) = replica.pause_base_prepare().await;
                resume_first.send(()).unwrap();
                second.await.unwrap();
                revoke(&devices, edits, &[holder]).await;
                resume_second.send(()).unwrap();
            });
            assert!(matches!(compacted, Err(crate::Error::Conflict)));
        }
    }
    devices.finalize(holder, &[]).await;
    assert_eq!(devices.titles(admin).await, devices.titles(holder).await);
    let unsealed = "SELECT count(*) FROM secure_replayed WHERE sealed=0 AND dropped IS NULL";
    for replica in [admin, holder] {
        assert_eq!(scalar(&devices.replicas[replica], unsealed).await, 0);
    }
}

#[tokio::test]
async fn a_covered_write_is_sealed_although_it_builds_on_a_revoked_authors_write() {
    a_seal_covers_a_write_built_on_a_revoked_one(HolderLearns::BeforeTheSeal).await;
}

#[tokio::test]
async fn a_revocation_learned_after_a_seal_finalizes_that_seal_again() {
    a_seal_covers_a_write_built_on_a_revoked_one(HolderLearns::AfterTheSeal).await;
}

#[tokio::test]
async fn a_revocation_learned_while_a_base_is_prepared_drops_that_base() {
    a_seal_covers_a_write_built_on_a_revoked_one(HolderLearns::WhileItsBaseIsPrepared).await;
}

#[tokio::test]
async fn a_device_without_its_keys_learns_a_revocation_that_reopens_a_seal() {
    let (inserts, edits, holder) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    insert(&devices.replicas[inserts], "shared", "inserted").await;
    for target in [edits, holder] {
        devices.send(inserts, target).await;
    }
    let without_the_edit = devices.frontier(inserts).await;
    write(
        &devices.replicas[edits],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    devices.send(edits, holder).await;
    devices
        .publish(
            devices.replicas[inserts].followed_tip().await,
            without_the_edit,
        )
        .await;
    devices.finalize(holder, &[]).await;
    devices.replicas[holder].logout().await;
    revoke(&devices, edits, &[holder]).await;
}

#[tokio::test]
async fn a_revocation_learned_after_the_seal_leaves_the_same_rows() {
    let (inserts, edits, before, after) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    insert(&devices.replicas[inserts], "shared", "inserted").await;
    for target in [edits, before, after] {
        devices.send(inserts, target).await;
    }
    let without_the_edit = devices.frontier(inserts).await;
    write(
        &devices.replicas[edits],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    for target in [before, after] {
        devices.send(edits, target).await;
    }
    revoke(&devices, edits, &[before]).await;
    devices
        .publish(
            devices.replicas[inserts].followed_tip().await,
            without_the_edit,
        )
        .await;
    for replica in [before, after] {
        devices.finalize(replica, &[]).await;
    }
    revoke(&devices, edits, &[after]).await;
    devices.finalize(after, &[]).await;
    assert_eq!(devices.titles(before).await, devices.titles(after).await);
}

#[tokio::test]
async fn a_write_after_a_seal_builds_on_what_that_seal_left_out() {
    let (a, b, c) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    insert(&devices.replicas[a], "shared", "from a").await;
    devices.send(a, c).await;
    let tag = async |replica: &Replica, key: &str, transaction: &[&str]| {
        let sql = session(replica).await;
        sql.run("BEGIN", vec![]).await.unwrap();
        for statement in transaction {
            sql.run(statement, vec![]).await.unwrap();
        }
        identity_insert(
            &sql,
            "INSERT INTO tags(key,label) VALUES(?,?)",
            vec![text(key), text("tag")],
        )
        .await
        .unwrap();
        sql.run("COMMIT", vec![]).await.unwrap();
    };
    tag(&devices.replicas[b], "uncovered", &[]).await;
    devices.send(b, c).await;
    devices.send(b, a).await;
    tag(
        &devices.replicas[c],
        "covered",
        &["UPDATE items SET title='from c' WHERE key='shared'"],
    )
    .await;
    devices.send(c, a).await;
    let seal = async |tip| {
        let frontier = devices.without(&devices.frontier(a).await, b);
        let next = devices.publish(tip, frontier).await;
        devices.finalize(a, &[]).await;
        next
    };
    let tip = seal(devices.replicas[a].followed_tip().await).await;
    let last_title = async || devices.titles(a).await[0].last().cloned();
    assert_eq!(last_title().await, Some(text("from c")));
    write(
        &devices.replicas[a],
        "UPDATE items SET title='last' WHERE key='shared'",
    )
    .await;
    seal(tip).await;
    assert_eq!(
        last_title().await,
        Some(text("last")),
        "the edit made after seeing c's transaction still wins"
    );
}

#[tokio::test]
async fn a_device_without_the_key_of_a_left_out_write_does_not_hold_the_seal_back() {
    type Case = RestoredBehindALeftOutEdit;
    let mut case = Case::new().await;
    case.restored_loses_the_items_key().await;
    for author in [Case::EDITS, Case::INSERTS] {
        case.devices.send(author, Case::RESTORED).await;
    }
    case.seal_everything().await;
    assert_eq!(case.restored_waits_for().await, None);
}

#[tokio::test]
async fn a_refused_left_out_write_found_after_its_key_returns_is_replaced_from_a_listed_checkpoint()
{
    type Case = RestoredBehindALeftOutEdit;
    let mut case = Case::new().await;
    let key = case.restored_loses_the_items_key().await;
    for author in [Case::EDITS, Case::INSERTS] {
        case.devices.send(author, Case::RESTORED).await;
    }
    case.seal_everything().await;
    case.restored_learns_the_editor_is_revoked().await;
    let devices = &case.devices;
    let lineage = &devices.lineage;
    let items = lineage.scope("items");
    let restored = &devices.replicas[Case::RESTORED];
    restored.install_key(key).await.unwrap();
    restored.recover_locally().await.unwrap();
    devices.finalize(Case::RESTORED, &[]).await;
    assert_eq!(
        case.restored_waits_for().await.as_deref(),
        Some(crate::replica::LEFT_OUT_OF_BASE)
    );
    assert!(
        restored
            .listed_replacements(items)
            .await
            .unwrap()
            .is_empty(),
        "the checkpoint already imported cannot clear the wait"
    );
    devices.list_bases(Case::SEALER, Case::RESTORED).await;
    assert_eq!(restored.listed_replacements(items).await.unwrap().len(), 1);
    let end = |device: usize| {
        let key = &devices.keys[device];
        (
            &devices.replicas[device],
            key.clone(),
            lineage.credentials(3, key),
        )
    };
    let (mut client, server) =
        crate::network::link::testing::sessions(end(Case::RESTORED), end(Case::SEALER))
            .await
            .unwrap();
    tokio::join!(
        async {
            assert!(client.replace_with_listed(restored, items).await.unwrap());
            client.close().await.unwrap();
        },
        compaction::pruned_peers::serve(server, &devices.replicas[Case::SEALER])
    );
    devices.finalize(Case::RESTORED, &[]).await;
    assert_eq!(case.restored_waits_for().await, None);
    assert_eq!(
        devices.titles(Case::SEALER).await,
        devices.titles(Case::RESTORED).await
    );
}

#[tokio::test]
async fn a_table_ahead_of_the_next_seal_is_not_offered_the_checkpoint_it_already_has() {
    type Case = RestoredBehindALeftOutEdit;
    let case = Case::new().await;
    let lineage = &case.devices.lineage;
    let items = lineage.scope("items");
    let sealer = &case.devices.replicas[Case::SEALER];
    let key = PrivateKey::new();
    let joining = compaction::open(lineage, &case.devices.dir, "joining", &key).await;
    follow_main(lineage, &joining).await;
    joining
        .receive_tip_statements(&sealer.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    compaction::import_checkpoint(lineage, sealer, &joining, &key, items).await;
    joining.finalize_path(lineage.domain).await.unwrap();
    let status = joining.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, None, "the tags of the seal are missing");
    assert_eq!(
        joining.base_for_test(items).await.unwrap().left_out.len(),
        1
    );
    assert!(joining.listed_replacements(items).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_write_waiting_for_its_key_is_not_offered_the_checkpoint_already_installed() {
    let (sealer, joining) = (0, 1);
    let mut devices = Devices::<2>::following_main().await;
    let items = devices.lineage.scope("items");
    insert(&devices.replicas[sealer], "sealed", "in the base").await;
    identity_insert(
        &session(&devices.replicas[sealer]).await,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("tag"), text("not pulled yet")],
    )
    .await
    .unwrap();
    let frontier = devices.frontier(sealer).await;
    devices
        .publish(devices.replicas[sealer].followed_tip().await, frontier)
        .await;
    devices.finalize(sealer, &[]).await;
    devices.list_bases(sealer, joining).await;
    compaction::import_checkpoint(
        &devices.lineage,
        &devices.replicas[sealer],
        &devices.replicas[joining],
        &devices.keys[joining],
        items,
    )
    .await;
    let mut config = devices.lineage.config(3, &devices.keys[joining]);
    config.keys.retain(|key| key.scope != items);
    drop(devices.replicas.remove(joining));
    let keyless = devices
        .lineage
        .open_with(
            &devices.dir.path().join(format!("d{joining}.db")),
            config,
            3,
            Some(devices.lineage.projection(3)),
        )
        .await
        .unwrap();
    devices.replicas.insert(joining, keyless);
    insert(&devices.replicas[sealer], "later", "after the seal").await;
    let end = |device: usize| (&devices.replicas[device], &devices.keys[device]);
    let mut later = frames_by(&devices.lineage, end(sealer), end(joining)).await;
    later.retain(|frame| frame.operation_ref().unwrap().header.extensions.scope == items);
    for status in devices.replicas[joining].receive_all(later).await {
        assert_eq!(status.unwrap(), ReceiveStatus::MissingKey);
    }
    assert!(
        devices.replicas[joining]
            .listed_replacements(items)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_write_names_the_uncovered_head_it_builds_on_before_the_newer_covered_ones() {
    let (sealer, inserts, edits) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    insert(&devices.replicas[inserts], "shared", "from b").await;
    let uncovered = frames_by(
        &devices.lineage,
        (&devices.replicas[inserts], &devices.keys[inserts]),
        (&devices.replicas[edits], &devices.keys[edits]),
    )
    .await;
    let insert_hash = uncovered[0].operation_ref().unwrap().hash;
    devices.send(inserts, edits).await;
    crowd_out_older_heads(
        &devices.lineage,
        &devices.replicas[sealer],
        &devices.keys[sealer],
        crate::wire::MAX_PREVIOUS,
    )
    .await;
    let newer = frames_of(
        &devices.lineage,
        &devices.replicas[sealer],
        (&devices.replicas[edits], &devices.keys[edits]),
    )
    .await;
    for status in devices.replicas[edits].receive_all(newer).await {
        status.unwrap();
    }
    assert_eq!(
        compaction::scalar(
            &devices.replicas[edits],
            "SELECT count(*) FROM secure_operations WHERE status='pending'"
        )
        .await,
        0
    );
    let tip = devices.replicas[sealer].followed_tip().await;
    devices.publish(tip, devices.frontier(sealer).await).await;
    write(
        &devices.replicas[edits],
        "UPDATE items SET title='edited by c' WHERE key='shared'",
    )
    .await;
    let edit = frames_by(
        &devices.lineage,
        (&devices.replicas[edits], &devices.keys[edits]),
        (&devices.replicas[sealer], &devices.keys[sealer]),
    )
    .await;
    assert!(
        edit[0]
            .operation_ref()
            .unwrap()
            .header
            .previous
            .contains(&insert_hash)
    );
    assert_eq!(
        devices.send(edits, sealer).await,
        vec![ReceiveStatus::PendingDependencies],
        "the edit waits for the insert it changes"
    );
}

#[tokio::test]
async fn an_imported_base_does_not_seal_the_outcome_of_an_edit_it_leaves_out() {
    type Case = RestoredBehindALeftOutEdit;
    let case = Case::new().await;
    let items = case.devices.lineage.scope("items");
    let base = case.devices.replicas[Case::RESTORED]
        .base_for_test(items)
        .await
        .unwrap();
    let editor = writer_of(&case.devices.keys[Case::EDITS]);
    let inner = case.devices.replicas[Case::EDITS]
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    let own_edit = format!(
        "author=x'{}'",
        p2panda_core::Hash::from_bytes(*editor.as_bytes()).to_hex()
    );
    inner
        .conn
        .execute(
            format!("INSERT INTO secure_kept_outcomes SELECT hash,txn,scope,author,clock,sequence,dropped,sealed,violated,0,deciding_seal FROM secure_replayed WHERE {own_edit}"),
            (),
        )
        .await
        .unwrap();
    let kept = async |columns: &str| {
        crate::storage::rows(
            &inner.conn,
            &format!("SELECT {columns} FROM secure_kept_outcomes WHERE {own_edit}"),
        )
        .await
        .unwrap()
    };
    let [scope] = kept("scope").await.try_into().unwrap();
    let [SqlValue::Integer(id)] = scope[..] else {
        panic!("one scope id");
    };
    inner.cover_kept(items, id, &base).await.unwrap();
    assert_eq!(
        kept("sealed,based").await,
        vec![vec![SqlValue::Integer(0), SqlValue::Integer(0)]]
    );
}

#[tokio::test]
async fn a_base_rebuilt_at_its_seal_still_names_the_writes_that_seal_left_out() {
    type Case = RestoredBehindALeftOutEdit;
    let case = Case::new().await;
    let lineage = &case.devices.lineage;
    let restored = &case.devices.replicas[Case::RESTORED];
    let base = async || {
        restored
            .base_for_test(lineage.scope("items"))
            .await
            .unwrap()
    };
    let imported = base().await;
    assert_eq!(
        imported.left_out.len(),
        1,
        "the seal covers the edit but not the insert it builds on"
    );
    restored
        .learn_revocations(&compaction::revoked_signers::node_revocation(
            lineage,
            &PrivateKey::new(),
            rocky_credentials::RevocationMode::Lost,
            Vec::new(),
        ))
        .await
        .unwrap();
    restored.compact(lineage.domain, 0).await.unwrap();
    let rebuilt = base().await;
    assert_ne!(
        rebuilt.revocations, imported.revocations,
        "new revocations rebuild the base"
    );
    assert_eq!(rebuilt.seal, imported.seal);
    assert_eq!(rebuilt.left_out, imported.left_out);
}

#[tokio::test]
async fn a_void_does_not_separate_a_left_out_write_from_the_later_writes_of_its_log() {
    let (a, b, c) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    let lineage = &devices.lineage;
    let tag = "INSERT INTO tags(key,label) VALUES(?,?)";
    identity_insert(
        &session(&devices.replicas[c]).await,
        tag,
        vec![text("uncovered"), text("from c")],
    )
    .await
    .unwrap();
    devices.send(c, b).await;
    devices.send(c, a).await;
    let sql = session(&devices.replicas[b]).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    for (statement, key) in [
        ("INSERT INTO items(key,title) VALUES(?,?)", "tagged"),
        (tag, "tag"),
    ] {
        identity_insert(&sql, statement, vec![text(key), text("from b")])
            .await
            .unwrap();
    }
    sql.run("COMMIT", vec![]).await.unwrap();
    for key in ["voided", "later"] {
        insert(&devices.replicas[b], key, "from b").await;
    }
    let each_member_once: std::collections::BTreeMap<_, _> = frames_by(
        lineage,
        (&devices.replicas[b], &devices.keys[b]),
        (&devices.replicas[a], &devices.keys[a]),
    )
    .await
    .into_iter()
    .map(|frame| {
        let written = frame
            .operation_ref()
            .unwrap()
            .header
            .extensions
            .author_sequence;
        (written, frame)
    })
    .collect();
    let (mut frames, items): (Vec<_>, Vec<_>) = each_member_once
        .into_values()
        .partition(|frame| frame.scope().unwrap() == lineage.scope("tags"));
    let [member, outcome, voided, later] = <[_; 4]>::try_from(items).unwrap();
    frames.extend([member, outcome, later]);
    let void =
        crate::SignedVoid::sign(&devices.keys[b], vec![voided.header_bytes().to_vec()]).unwrap();
    let sealer = &devices.replicas[a];
    assert!(matches!(
        sealer.receive_voids(&[void]).await[..],
        [Ok(ReceiveStatus::Applied)]
    ));
    for status in sealer.receive_all(frames).await {
        assert_eq!(status.unwrap(), ReceiveStatus::Applied);
    }
    let full = devices.frontier(a).await;
    let tip = sealer.followed_tip().await;
    devices.publish(tip, devices.without(&full, c)).await;
    devices.finalize(a, &[]).await;
    let positions = sealer.replayed_positions().await.unwrap();
    assert_eq!(positions.len(), 3);
    for ((era, stamp), sealed) in positions.values() {
        assert_eq!(
            (*era, *sealed),
            (1, false),
            "{stamp:?} is sealed without the write before it in its log"
        );
    }
}

#[tokio::test]
async fn a_void_record_that_starts_inside_a_base_still_voids_the_positions_after_it() {
    let (a, b, joins) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    let lineage = &devices.lineage;
    for key in ["voided", "sealed", "voided later"] {
        insert(&devices.replicas[b], key, "from b").await;
    }
    let frames = frames_by(
        lineage,
        (&devices.replicas[b], &devices.keys[b]),
        (&devices.replicas[a], &devices.keys[a]),
    )
    .await;
    let [first, sealed, last] = <[_; 3]>::try_from(frames).unwrap();
    let void = |frames: &[&EncryptedFrame]| {
        crate::SignedVoid::sign(
            &devices.keys[b],
            frames
                .iter()
                .map(|frame| frame.header_bytes().to_vec())
                .collect(),
        )
        .unwrap()
    };
    let sealer = &devices.replicas[a];
    assert!(matches!(
        sealer.receive_voids(&[void(&[&first])]).await[..],
        [Ok(ReceiveStatus::Applied)]
    ));
    assert_eq!(
        sealer.receive(sealed).await.unwrap(),
        ReceiveStatus::Applied
    );
    let tip = sealer.followed_tip().await;
    devices.publish(tip, devices.frontier(a).await).await;
    devices.finalize(a, &[]).await;
    devices.import_base(a, joins).await;
    let joined = &devices.replicas[joins];
    assert!(matches!(
        joined.receive_voids(&[void(&[&first])]).await[..],
        [Ok(ReceiveStatus::Rejected)]
    ));
    assert!(matches!(
        joined.receive_voids(&[void(&[&first, &last])]).await[..],
        [Ok(ReceiveStatus::Applied)]
    ));
    assert!(matches!(
        joined.receive_voids(&[void(&[&first, &last])]).await[..],
        [Ok(ReceiveStatus::Duplicate)]
    ));
}

async fn effective_order<const N: usize>(
    devices: &Devices<N>,
    device: usize,
) -> Vec<Vec<SqlValue>> {
    let inner = devices.replicas[device]
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    let scope = rocky_credentials::encode(&devices.lineage.scope("items")).unwrap();
    let written = "SELECT r.era,r.clock,r.author,r.sequence,r.sealed FROM secure_replayed r JOIN secure_scope_state s ON s.id=r.scope WHERE s.scope=? AND r.dropped IS NULL ORDER BY r.era,r.clock,r.author,r.sequence";
    crate::storage::collect_rows(inner.conn.query(written, [scope]).await.unwrap())
        .await
        .unwrap()
}

async fn assert_same_order<const N: usize>(devices: &Devices<N>, compared: &[usize], when: &str) {
    let expected = effective_order(devices, compared[0]).await;
    let titles = devices.titles(compared[0]).await;
    for device in compared {
        let status = devices.replicas[*device]
            .compaction_status(devices.lineage.domain)
            .await;
        let context = format!("device {device} {when}");
        assert_eq!(status.unwrap().waiting, None, "{context}");
        assert_eq!(
            effective_order(devices, *device).await,
            expected,
            "{context}"
        );
        assert_eq!(devices.titles(*device).await, titles, "{context}");
    }
}

async fn frames_of_items<const N: usize>(
    devices: &Devices<N>,
    author: usize,
    target: usize,
) -> Vec<EncryptedFrame> {
    frames_by(
        &devices.lineage,
        (&devices.replicas[author], &devices.keys[author]),
        (&devices.replicas[target], &devices.keys[target]),
    )
    .await
    .into_iter()
    .filter(|frame| frame.scope().unwrap() == devices.lineage.scope("items"))
    .collect()
}

#[tokio::test]
async fn a_write_built_on_one_behind_an_authors_gap_orders_the_same_on_every_device() {
    let (sealer, gapped, plain, complete) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let edit = async |device: usize, mark: &str| {
        let sql = format!("UPDATE items SET title=title||'{mark}' WHERE key='shared'");
        write(&devices.replicas[device], &sql).await;
    };
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    for target in [gapped, plain, complete] {
        devices.send(sealer, target).await;
    }
    identity_insert(
        &session(&devices.replicas[gapped]).await,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("tag"), text("first")],
    )
    .await
    .unwrap();
    edit(gapped, "<gapped>").await;
    for target in [sealer, plain] {
        let later_table_only = frames_of_items(&devices, gapped, target).await;
        for received in devices.replicas[target].receive_all(later_table_only).await {
            assert_eq!(received.unwrap(), ReceiveStatus::Applied);
        }
    }
    devices.send(gapped, complete).await;
    edit(plain, "<plain>").await;
    for target in [sealer, complete] {
        devices.send(plain, target).await;
    }
    let marks = devices.frontier(sealer).await;
    let sealed = |device: usize| {
        let author = writer_of(&devices.keys[device]);
        marks.iter().any(|mark| mark.author == author)
    };
    assert!(sealed(plain) && !sealed(gapped), "{marks:?}");
    let tip = devices.replicas[sealer].followed_tip().await;
    let tip = devices.publish(tip, marks.clone()).await;
    for device in [sealer, plain, complete] {
        devices.finalize(device, &[]).await;
    }
    let compared = [sealer, plain, complete];
    assert_same_order(&devices, &compared, "after a seal that stops at the gap").await;
    for target in [sealer, plain] {
        devices.send(gapped, target).await;
    }
    devices.publish(tip, devices.frontier(sealer).await).await;
    for device in [sealer, plain, complete] {
        devices.finalize(device, &[]).await;
    }
    assert_same_order(&devices, &compared, "after the gap is filled").await;
    assert_eq!(
        devices.titles(sealer).await,
        [vec![text("shared"), text("inserted<gapped><plain>")]]
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Learns {
    BetweenTheSeals,
    AfterTheCoveringSeal,
    AfterTheBase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecondSeal {
    CoversTheWrite,
    AbandonsIt,
    LeavesItOut,
}

async fn a_revocation_around_a_base_leaves_the_same_rows(
    [sealer_learns, importer_learns, plain_learns]: [Learns; 3],
    second_seal: SecondSeal,
) {
    let base_covers_the_write = second_seal == SecondSeal::CoversTheWrite;
    let (sealer, revoked, importer, plain) = (0, 1, 2, 3);
    let readers = [sealer, importer, plain];
    let learns = [
        (sealer, sealer_learns),
        (importer, importer_learns),
        (plain, plain_learns),
    ];
    let context = format!("{learns:?}, {second_seal:?}");
    let devices = Devices::<4>::following_main().await;
    let edit = async |device: usize, mark: &str| {
        let sql = format!("UPDATE items SET title=title||'{mark}' WHERE key='shared'");
        write(&devices.replicas[device], &sql).await;
    };
    let learn = async |now: Learns| {
        for (device, when) in learns {
            if when == now {
                revoke(&devices, revoked, &[device]).await;
            }
        }
    };
    let send_to_all = async |source: usize| {
        for target in readers {
            if target != source {
                devices.send(source, target).await;
            }
        }
    };
    let finalize_all = async || {
        for device in readers {
            devices.finalize(device, &[]).await;
        }
    };
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    devices.send(sealer, revoked).await;
    send_to_all(sealer).await;
    edit(revoked, "<revoked>").await;
    send_to_all(revoked).await;
    let left_out = devices.without(&devices.frontier(sealer).await, revoked);
    let tip = devices.replicas[sealer].followed_tip().await;
    let tip = devices.publish(tip, left_out).await;
    finalize_all().await;
    learn(Learns::BetweenTheSeals).await;
    edit(plain, "<plain>").await;
    send_to_all(plain).await;
    let mut covering = devices.frontier(sealer).await;
    covering.retain(|mark| mark.author != writer_of(&devices.keys[revoked]));
    if base_covers_the_write {
        covering.push(AuthorMark {
            author: writer_of(&devices.keys[revoked]),
            sequence: 0,
        });
    }
    covering.sort_by_key(|mark| mark.author);
    let contents = crate::SealContents {
        advances: covering,
        abandoned: match second_seal {
            SecondSeal::AbandonsIt => vec![AuthorMark {
                author: writer_of(&devices.keys[revoked]),
                sequence: 0,
            }],
            SecondSeal::CoversTheWrite | SecondSeal::LeavesItOut => Vec::new(),
        },
    };
    let tip = devices.publish_contents(tip, contents).await;
    finalize_all().await;
    learn(Learns::AfterTheCoveringSeal).await;
    finalize_all().await;
    devices.import_base(sealer, importer).await;
    learn(Learns::AfterTheBase).await;
    finalize_all().await;
    let titles = async |when: &str| {
        let expected = devices.titles(plain).await;
        for device in [sealer, importer] {
            let found = devices.titles(device).await;
            assert_eq!(found, expected, "device {device} {when}, {context}");
        }
    };
    titles("after the revocation").await;
    let [title] = devices.titles(plain).await.try_into().unwrap();
    let kept = matches!(&title[1], SqlValue::Text(title) if title.contains("<revoked>"));
    assert_eq!(kept, base_covers_the_write, "{context}");
    edit(importer, "<importer>").await;
    send_to_all(importer).await;
    titles("after a later write").await;
    devices.publish(tip, devices.frontier(sealer).await).await;
    finalize_all().await;
    titles("after a later seal").await;
}

async fn a_revocation_learned_around_a_base_leaves_the_same_rows(second_seal: SecondSeal) {
    const WHEN: [Learns; 3] = [
        Learns::BetweenTheSeals,
        Learns::AfterTheCoveringSeal,
        Learns::AfterTheBase,
    ];
    for sealer in WHEN {
        for importer in WHEN {
            for plain in WHEN {
                let learns = [sealer, importer, plain];
                a_revocation_around_a_base_leaves_the_same_rows(learns, second_seal).await;
            }
        }
    }
}

#[tokio::test]
async fn a_revocation_around_a_base_whose_write_the_next_seal_covers_leaves_the_same_rows() {
    a_revocation_learned_around_a_base_leaves_the_same_rows(SecondSeal::CoversTheWrite).await;
}

#[tokio::test]
async fn a_revocation_around_a_base_whose_write_the_next_seal_abandons_leaves_the_same_rows() {
    a_revocation_learned_around_a_base_leaves_the_same_rows(SecondSeal::AbandonsIt).await;
}

#[tokio::test]
async fn a_revocation_around_a_base_whose_write_the_next_seal_leaves_out_leaves_the_same_rows() {
    a_revocation_learned_around_a_base_leaves_the_same_rows(SecondSeal::LeavesItOut).await;
}

async fn unsealed_edits<const N: usize>(devices: &Devices<N>, device: usize) -> usize {
    let order = effective_order(devices, device).await;
    let open = order.iter().filter(|row| row[4] == SqlValue::Integer(0));
    open.count()
}

const EDITED_BY_THE_REMOVED: &str = "UPDATE items SET title=title||'<removed>' WHERE key='shared'";
const EDITED_BY_THE_PLAIN: &str = "UPDATE items SET title=title||'<plain>' WHERE key='shared'";

#[tokio::test]
async fn a_device_that_refused_a_write_seals_like_those_that_accepted_it() {
    let (sealer, removed, plain, refuser, informed) = (0, 1, 2, 3, 4);
    let devices = Devices::<5>::following_main().await;
    let compared = [sealer, plain, refuser];
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    for target in [removed, plain, refuser, informed] {
        devices.send(sealer, target).await;
    }
    let sql = session(&devices.replicas[removed]).await;
    let tagged = "INSERT INTO tags(key,label) VALUES(?,?)";
    identity_insert(&sql, tagged, vec![text("tag"), text("nobody has it")])
        .await
        .unwrap();
    sql.run(EDITED_BY_THE_REMOVED, vec![]).await.unwrap();
    revoke(&devices, removed, &[refuser]).await;
    for target in [sealer, plain, refuser, informed] {
        let edit = frames_of_items(&devices, removed, target).await.remove(0);
        let received = devices.replicas[target].receive(edit).await;
        let refused = matches!(received, Err(crate::Error::Rejected(_)));
        assert_eq!(refused, target == refuser, "{received:?}");
    }
    revoke(&devices, removed, &[informed]).await;
    write(&devices.replicas[plain], EDITED_BY_THE_PLAIN).await;
    for target in [sealer, refuser] {
        devices.send(plain, target).await;
    }
    fetch_refused_heads(&devices, informed, refuser).await;
    let author = writer_of(&devices.keys[removed]);
    let unaware = devices.contents(sealer).await;
    let covers = |writer| unaware.advances.iter().any(|mark| mark.author == writer);
    assert!(covers(writer_of(&devices.keys[plain])) && !covers(author));
    assert_eq!(unaware.abandoned, []);
    let tip = devices.replicas[sealer].followed_tip().await;
    let tip = devices.publish_contents(tip, unaware).await;
    for device in compared {
        devices.finalize(device, &[]).await;
    }
    revoke(&devices, removed, &[sealer, plain]).await;
    assert_same_order(&devices, &compared, "after an unaware seal").await;
    let open = unsealed_edits(&devices, refuser).await;
    assert_eq!(
        open, 1,
        "the seal holds back the edit built on the refused one"
    );
    let aware = devices.contents(sealer).await;
    let abandoned = [AuthorMark {
        author,
        sequence: 1,
    }];
    assert_eq!(aware.abandoned, abandoned);
    assert_eq!(
        devices.contents(refuser).await.abandoned,
        abandoned,
        "a device that only has the refused head abandons it too"
    );
    devices.publish_contents(tip, aware).await;
    for device in compared {
        devices.finalize(device, &[]).await;
    }
    assert_same_order(&devices, &compared, "after an aware seal").await;
    let open = unsealed_edits(&devices, refuser).await;
    assert_eq!(
        open, 0,
        "the seal takes the edit built on the abandoned one"
    );
    assert_eq!(
        devices.contents(sealer).await.abandoned,
        [],
        "later seals inherit what is abandoned"
    );
}

async fn a_seal_splits_a_removed_authors_transaction(abandoned: bool) {
    let (sealer, removed, unaware, refuser) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let compared = [sealer, unaware];
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    for target in [removed, unaware, refuser] {
        devices.send(sealer, target).await;
    }
    let sql = session(&devices.replicas[removed]).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run(EDITED_BY_THE_REMOVED, vec![]).await.unwrap();
    let tagged = "INSERT INTO tags(key,label) VALUES(?,?)";
    identity_insert(&sql, tagged, vec![text("tag"), text("the other half")])
        .await
        .unwrap();
    sql.run("COMMIT", vec![]).await.unwrap();
    for target in compared {
        devices.send(removed, target).await;
    }
    write(&devices.replicas[unaware], EDITED_BY_THE_PLAIN).await;
    revoke(&devices, removed, &[sealer, refuser]).await;
    for target in [sealer, refuser] {
        devices.send(unaware, target).await;
    }
    fetch_refused_heads(&devices, sealer, refuser).await;
    devices.send(sealer, unaware).await;
    let author = writer_of(&devices.keys[removed]);
    let whole = devices.frontier(sealer).await;
    let last = whole.iter().find(|mark| mark.author == author).cloned();
    let mut split = whole.clone();
    for mark in split.iter_mut().filter(|mark| mark.author == author) {
        mark.sequence = 0;
    }
    let contents = crate::SealContents {
        advances: split,
        abandoned: match abandoned {
            true => last.into_iter().collect(),
            false => Vec::new(),
        },
    };
    let tip = devices.replicas[sealer].followed_tip().await;
    let tip = devices.publish_contents(tip, contents).await;
    for device in [sealer, unaware, refuser] {
        devices.finalize(device, &[]).await;
    }
    revoke(&devices, removed, &[unaware]).await;
    let when = format!("after the split, abandoned: {abandoned}");
    assert_same_order(&devices, &compared, &when).await;
    let open = unsealed_edits(&devices, sealer).await;
    assert_eq!(open, usize::from(!abandoned), "{when}");
    let waiting = devices.replicas[refuser]
        .compaction_status(devices.lineage.domain)
        .await
        .unwrap()
        .waiting;
    assert!(
        waiting.is_some_and(|reason| reason.contains("missing frames")),
        "the seal covers the half that is refused here"
    );
    devices.publish(tip, whole).await;
    for device in compared {
        devices.finalize(device, &[]).await;
    }
    let when = format!("once both halves are covered, abandoned: {abandoned}");
    assert_same_order(&devices, &compared, &when).await;
    devices.import_base(sealer, refuser).await;
    assert_eq!(devices.titles(refuser).await, devices.titles(sealer).await);
}

#[tokio::test]
async fn a_removed_authors_split_transaction_orders_the_same_on_every_device() {
    for abandoned in [true, false] {
        a_seal_splits_a_removed_authors_transaction(abandoned).await;
    }
}

#[tokio::test]
async fn a_seal_that_abandons_a_write_still_waits_for_its_authors_later_ones() {
    let (sealer, author, plain) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    let compared = [sealer, plain];
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    for target in [author, plain] {
        devices.send(sealer, target).await;
    }
    for (device, mark) in [
        (author, "<abandoned>"),
        (author, "<later>"),
        (plain, "<plain>"),
    ] {
        let sql = format!("UPDATE items SET title=title||'{mark}' WHERE key='shared'");
        write(&devices.replicas[device], &sql).await;
        for target in compared.into_iter().filter(|target| *target != device) {
            devices.send(device, target).await;
        }
    }
    let covering = devices.frontier(sealer).await;
    let contents = crate::SealContents {
        advances: devices.without(&covering, author),
        abandoned: vec![AuthorMark {
            author: writer_of(&devices.keys[author]),
            sequence: 0,
        }],
    };
    let tip = devices.replicas[sealer].followed_tip().await;
    let tip = devices.publish_contents(tip, contents).await;
    for device in compared {
        devices.finalize(device, &[]).await;
    }
    assert_same_order(&devices, &compared, "while the later write is left out").await;
    devices.publish(tip, covering).await;
    for device in compared {
        devices.finalize(device, &[]).await;
    }
    assert_same_order(&devices, &compared, "once it is covered").await;
    assert_eq!(
        devices.titles(sealer).await,
        [vec![
            text("shared"),
            text("inserted<abandoned><later><plain>")
        ]]
    );
}

#[tokio::test]
async fn an_edit_behind_an_abandoned_write_still_waits_for_an_active_authors_older_one() {
    let (sealer, removed, active, plain, refuser, informed) = (0, 1, 2, 3, 4, 5);
    let devices = Devices::<6>::following_main().await;
    let edit = async |device: usize, mark: &str| {
        let sql = format!("UPDATE items SET title=title||'{mark}' WHERE key='shared'");
        write(&devices.replicas[device], &sql).await;
    };
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    for target in [removed, active, plain, refuser, informed] {
        devices.send(sealer, target).await;
    }
    edit(active, "<active>").await;
    for target in [sealer, removed, plain, informed] {
        devices.send(active, target).await;
    }
    edit(removed, "<removed>").await;
    for target in [sealer, plain, informed] {
        devices.send(removed, target).await;
    }
    revoke(&devices, removed, &[sealer, refuser, informed]).await;
    edit(plain, "<plain>").await;
    for target in [sealer, refuser] {
        devices.send(plain, target).await;
    }
    fetch_refused_heads(&devices, informed, refuser).await;
    let whole = devices.frontier(sealer).await;
    let left_out = [removed, active].map(|device| writer_of(&devices.keys[device]));
    let mut advances = whole.clone();
    advances.retain(|mark| !left_out.contains(&mark.author));
    let contents = crate::SealContents {
        advances,
        abandoned: vec![AuthorMark {
            author: left_out[0],
            sequence: 0,
        }],
    };
    let tip = devices.replicas[sealer].followed_tip().await;
    let tip = devices.publish_contents(tip, contents).await;
    for device in [sealer, plain, refuser] {
        devices.finalize(device, &[]).await;
    }
    revoke(&devices, removed, &[plain]).await;
    devices.send(active, refuser).await;
    let compared = [sealer, plain, refuser];
    assert_same_order(&devices, &compared, "after the seal").await;
    let open = unsealed_edits(&devices, refuser).await;
    assert_eq!(open, 2, "an edit names every author's latest write itself");
    let mut covering = whole;
    covering.retain(|mark| mark.author != left_out[0]);
    devices.publish(tip, covering).await;
    for device in compared {
        devices.finalize(device, &[]).await;
    }
    assert_same_order(&devices, &compared, "once the older edit is covered").await;
    assert_eq!(
        devices.titles(refuser).await,
        [vec![text("shared"), text("inserted<active><plain>")]]
    );
}

#[tokio::test]
async fn a_covered_write_of_a_removed_author_survives_every_later_replay() {
    let (sealer, removed, replays, imports) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let kept = [vec![text("shared"), text("inserted<removed>")]];
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    for target in [removed, replays, imports] {
        devices.send(sealer, target).await;
    }
    write(&devices.replicas[removed], EDITED_BY_THE_REMOVED).await;
    for target in [sealer, replays, imports] {
        devices.send(removed, target).await;
    }
    let covering = devices.frontier(sealer).await;
    let tip = devices.replicas[sealer].followed_tip().await;
    let tip = devices
        .publish(tip, devices.without(&covering, removed))
        .await;
    for device in [sealer, replays, imports] {
        devices.finalize(device, &[]).await;
    }
    devices.replicas[replays]
        .compact(devices.lineage.domain, 0)
        .await
        .unwrap();
    devices.list_bases(sealer, imports).await;
    devices.publish(tip, covering).await;
    for device in [replays, imports] {
        devices.finalize(device, &[]).await;
    }
    revoke(&devices, removed, &[sealer, replays, imports]).await;
    for device in [replays, imports] {
        assert_eq!(devices.titles(device).await, kept, "device {device}");
        devices.replicas[device]
            .audit(devices.lineage.scope("items"))
            .await
            .unwrap();
        assert_eq!(devices.titles(device).await, kept, "device {device}");
    }
    for table in ["items", "tags"] {
        compaction::import_checkpoint(
            &devices.lineage,
            &devices.replicas[sealer],
            &devices.replicas[imports],
            &devices.keys[imports],
            devices.lineage.scope(table),
        )
        .await;
    }
    devices.finalize(imports, &[]).await;
    let status = devices.replicas[imports].compaction_status(devices.lineage.domain);
    assert_eq!(status.await.unwrap().waiting, None);
    assert_eq!(devices.titles(imports).await, kept, "after an older base");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BehindTheGap {
    AnEdit,
    ARecord,
}

async fn a_record_is_rejected(replica: &Replica, record: EncryptedFrame) {
    let hash = record.id().unwrap();
    let received = replica.receive_all(vec![record]);
    let received = crate::replica::DEFER_FRAME.scope(hash, received).await;
    assert_eq!(
        received.into_iter().map(Result::unwrap).collect::<Vec<_>>(),
        [ReceiveStatus::PendingDependencies]
    );
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let reject = "UPDATE secure_operations SET status='rejected' WHERE hash=?";
    let rejected = inner.conn.execute(reject, [hash.as_bytes().to_vec()]).await;
    assert_eq!(rejected.unwrap(), 1);
}

async fn a_lost_phones_gap_holds_edits_back_until_it_is_removed(behind: BehindTheGap) {
    let (sealer, phone, plain, late) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let compared = [sealer, plain];
    let context = format!("{behind:?}");
    insert(&devices.replicas[sealer], "shared", "inserted").await;
    for target in [phone, plain, late] {
        devices.send(sealer, target).await;
    }
    let tagged = "INSERT INTO tags(key,label) VALUES(?,?)";
    let lost = vec![text("tag"), text("nobody has it")];
    identity_insert(&session(&devices.replicas[phone]).await, tagged, lost)
        .await
        .unwrap();
    match behind {
        BehindTheGap::AnEdit => {
            write(&devices.replicas[phone], EDITED_BY_THE_REMOVED).await;
        }
        BehindTheGap::ARecord => {
            let sql = session(&devices.replicas[sealer]).await;
            sql.run("BEGIN", vec![]).await.unwrap();
            identity_insert(
                &sql,
                "INSERT INTO items(key,title) VALUES(?,?)",
                vec![text("both"), text("in a transaction")],
            )
            .await
            .unwrap();
            identity_insert(&sql, tagged, vec![text("both"), text("in a transaction")])
                .await
                .unwrap();
            sql.run("COMMIT", vec![]).await.unwrap();
            for target in [phone, plain, late] {
                devices.send(sealer, target).await;
            }
        }
    }
    for target in compared {
        let frames = frames_of_items(&devices, phone, target).await;
        assert_eq!(frames.len(), 1, "{context}");
        for received in devices.replicas[target].receive_all(frames).await {
            assert_eq!(received.unwrap(), ReceiveStatus::Applied, "{context}");
        }
    }
    if behind == BehindTheGap::ARecord {
        let record = frames_of_items(&devices, phone, late).await.remove(0);
        a_record_is_rejected(&devices.replicas[late], record).await;
    }
    let exchange = async || {
        devices.send(plain, sealer).await;
        let frames = frames_by(
            &devices.lineage,
            (&devices.replicas[sealer], &devices.keys[sealer]),
            (&devices.replicas[plain], &devices.keys[plain]),
        );
        for received in devices.replicas[plain].receive_all(frames.await).await {
            received.unwrap();
        }
    };
    let seal = async || {
        let tip = devices.replicas[sealer].followed_tip().await;
        let contents = devices.contents(sealer).await;
        devices.publish_contents(tip, contents.clone()).await;
        for device in compared {
            devices.finalize(device, &[]).await;
        }
        contents.abandoned
    };
    let shown = async || {
        let titles = devices.titles(sealer).await;
        let shared = titles.iter().find(|row| row[0] == text("shared")).unwrap();
        let SqlValue::Text(title) = &shared[1] else {
            panic!("{shared:?}")
        };
        title.matches("<plain>").count()
    };
    for round in 1..=3 {
        write(&devices.replicas[plain], EDITED_BY_THE_PLAIN).await;
        exchange().await;
        assert_eq!(seal().await, [], "{context}");
        let when = format!("{context}, seal {round}");
        assert_same_order(&devices, &compared, &when).await;
        assert_eq!(shown().await, round, "{when}: the edits stay visible");
        assert!(unsealed_edits(&devices, sealer).await >= round, "{when}");
    }
    revoke(&devices, phone, &[sealer, plain, late]).await;
    if behind == BehindTheGap::ARecord {
        for author in [sealer, plain] {
            devices.send(author, late).await;
        }
        devices.finalize(late, &[]).await;
        let when = format!("{context}, on a device that rejected the record");
        assert_same_order(&devices, &[sealer, plain, late], &when).await;
    }
    write(&devices.replicas[plain], EDITED_BY_THE_PLAIN).await;
    exchange().await;
    let abandoned = seal().await;
    assert_eq!(abandoned.len(), 1, "{context}");
    assert_eq!(abandoned[0].author, writer_of(&devices.keys[phone]));
    let when = format!("{context}, once the phone is removed");
    assert_same_order(&devices, &compared, &when).await;
    assert_eq!(unsealed_edits(&devices, sealer).await, 0, "{when}");
    assert_eq!(shown().await, 4, "{when}");
    for device in compared {
        let domain = devices.lineage.domain;
        devices.replicas[device].compact(domain, 0).await.unwrap();
        let status = devices.replicas[device].compaction_status(domain);
        let status = status.await.unwrap();
        assert_eq!(status.compacted, status.finalized, "{when}");
    }
}

#[tokio::test]
async fn an_edit_behind_a_lost_phones_gap_is_sealed_once_the_phone_is_removed() {
    a_lost_phones_gap_holds_edits_back_until_it_is_removed(BehindTheGap::AnEdit).await;
}

#[tokio::test]
async fn a_record_behind_a_lost_phones_gap_is_sealed_past_once_the_phone_is_removed() {
    a_lost_phones_gap_holds_edits_back_until_it_is_removed(BehindTheGap::ARecord).await;
}
