use super::super::compaction::{
    self, Replica, bookmark, follow_main, insert, scalar, sign_seal, titles,
};
use super::super::generations::{identity_insert, text, write};
use super::pending_close::*;
use super::*;
use rocky_core::SqlValue;
use rocky_credentials::AuthorMark;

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
        let seal = sign_seal(&self.lineage, tip, frontier);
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum HolderLearns {
    BeforeTheSeal,
    AfterTheSeal,
    WhileItsBaseIsPrepared,
}

async fn a_seal_covers_a_write_built_on_a_revoked_one(learns: HolderLearns) {
    let (admin, edits, holder, informed) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let items = devices.lineage.scope("items");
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
    let missing = devices.replicas[admin].missing_heads(items).await.unwrap();
    let evidence = devices.replicas[informed]
        .revoked_heads(
            devices.keys[admin].public_key(),
            &devices.lineage.credentials(2, &devices.keys[admin]),
            items,
            &missing,
        )
        .await
        .unwrap();
    devices.replicas[admin]
        .receive_revoked_heads(items, evidence)
        .await
        .unwrap();
    let frontier = devices.frontier(admin).await;
    let holder_writes = writer_of(&devices.keys[holder]);
    assert!(
        frontier.iter().any(|mark| mark.author == holder_writes),
        "the seal covers the write that builds on the revoked one"
    );
    devices
        .publish(devices.replicas[admin].followed_tip().await, frontier)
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
            format!("INSERT INTO secure_kept_outcomes SELECT hash,txn,scope,author,clock,sequence,dropped,sealed,violated,0 FROM secure_replayed WHERE {own_edit}"),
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
