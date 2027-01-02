use super::super::generations::{select, text};
use super::*;
use crate::{LineNode, SchemaConfig, SchemaStage};

pub(super) struct Staged {
    pub(super) l: Lineage,
    pub(super) dir: Scratch,
    pub(super) key: PrivateKey,
    pub(super) replica: EncryptedReplica<TypedRows>,
    pub(super) publication: Commitment,
    pub(super) writer: CredentialChain,
}

pub(super) async fn staged(n: usize) -> Staged {
    staged_tags(n, 0).await
}

pub(super) async fn staged_tags(n: usize, labels: usize) -> Staged {
    let mut l = Lineage::new();
    l.partitioned = labels > 0;
    stage_with_peer(l, n, labels, None).await
}

async fn stage_with_peer(l: Lineage, n: usize, labels: usize, peer: Option<&PrivateKey>) -> Staged {
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = l
        .open_certified(
            &dir.path().join("source.db"),
            (l.publisher(), &key),
            2,
            None,
        )
        .await
        .unwrap();
    follow_main(&l, &replica).await;
    let source = replica.followed_tip().await;
    let close = SignedSeal::sign(
        SealStatement {
            format: rocky_credentials::SEAL_FORMAT,
            scope: l.domain,
            tip: source,
            advances: vec![],
            abandoned: Vec::new(),
            action: SealAction::Close,
        },
        l.publisher(),
    )
    .unwrap();
    let opening = SignedTipOpening::sign(
        TipOpeningStatement {
            format: rocky_credentials::TIP_OPENING_FORMAT,
            scope: l.domain,
            seal: close.id().unwrap(),
            schema: l.definition(3).hash(),
        },
        l.publisher(),
    )
    .unwrap();
    let target = opening.tip().unwrap();
    let publication = rocky_core::commitment("rocky.sdk.migration.v3", &target.0);
    if let Some(peer) = peer {
        replica
            .admit_peer(peer.public_key(), &l.credentials(3, peer), target)
            .await
            .unwrap();
    }
    replica
        .stage_schema(SchemaStage {
            publication,
            scope: l.domain,
            bookmark: "main".into(),
            source,
            target,
            from_version: 2,
            statements: vec![
                TipStatement::Seal(close),
                TipStatement::Opening(opening),
                bookmark(&l, Some(source), target),
            ],
            program: vec![],
            parents: vec![],
        })
        .await
        .unwrap();
    replica
        .install_tip_schema(target, l.definition(3), b"verified".to_vec())
        .await
        .unwrap();
    let mut config = l.config(3, &key);
    config.manifest = l.config(2, &key).manifest;
    config.credentials = l.certified(3, l.publisher(), &key);
    replica
        .switch_schema(
            target,
            l.app(3),
            SchemaConfig {
                security: config,
                tables: Some(l.projection(3)),
            },
        )
        .await
        .unwrap();
    let writer = PrivateKey::new();
    let credentials = l.certified(3, l.publisher(), &writer);
    let author = crate::writer::writer(&writer.public_key());
    replica
        .register_line_node(LineNode {
            key: writer,
            credentials: credentials.clone(),
        })
        .await
        .unwrap();
    if l.counted_by_tags {
        replica.forget_key(l.scope("tags")).await;
    }
    let mut scopes: std::collections::BTreeSet<_> = [l.scope("items")].into();
    if labels == 0 {
        scopes.insert(l.scope("tags"));
    }
    if l.partitioned {
        scopes.extend(hold_tags(&l, &replica, labels).await);
    } else if labels > 0 {
        scopes.insert(l.scope("tags"));
    }
    let sql = replica
        .session(scopes)
        .await
        .unwrap()
        .migration_sql(publication, crate::sql::SqlOptions::default())
        .await
        .unwrap();
    sql.run("BEGIN", vec![]).await.unwrap();
    for i in 0..n {
        sql.run(
            "INSERT INTO items(key,title,id) VALUES(?,?,?)",
            vec![
                SqlValue::Text(format!("k{i}")),
                SqlValue::Text(format!("item{i}")),
                RowIdentity::new(author, (i + 1) as u64).unwrap().sql(),
            ],
        )
        .await
        .unwrap();
    }
    for label in 0..labels {
        sql.run(
            "INSERT INTO tags(label,key,id) VALUES(?,'tag',?)",
            vec![
                SqlValue::Text(format!("t{label}")),
                RowIdentity::new(author, (label + 1) as u64).unwrap().sql(),
            ],
        )
        .await
        .unwrap();
    }
    sql.run("UPDATE items SET title = title || '!'", vec![])
        .await
        .unwrap();
    let committed = sql.commit_publication(publication).await.unwrap();
    assert!(committed.committed.unwrap().frames.is_empty());
    Staged {
        l,
        dir,
        key,
        replica,
        publication,
        writer: credentials,
    }
}

async fn hold_tags(
    l: &Lineage,
    replica: &EncryptedReplica<TypedRows>,
    labels: usize,
) -> Vec<ResourceScope> {
    let mut scopes = Vec::new();
    for label in 0..labels {
        let (scope, tuple) = l.tag_partition(&format!("t{label}"));
        replica
            .register_partition(scope, tuple, crate::tests::PARTITION_NAME)
            .await
            .unwrap();
        replica
            .install_key(KeyMaterial::new(scope, 1, [60 + label as u8; 32]))
            .await
            .unwrap();
        scopes.push(scope);
    }
    scopes
}

const LABELS: usize = 16;

async fn authored(replica: &EncryptedReplica<TypedRows>, publication: Commitment) -> Vec<Hash> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let mut hashes = Vec::new();
    for position in 0.. {
        let frames = inner
            .bundle_frames(&crate::replica::publication::handle(&publication, position))
            .await
            .unwrap();
        if frames.is_empty() {
            return hashes;
        }
        hashes.extend(
            frames
                .into_iter()
                .flatten()
                .map(|frame| frame.id().unwrap()),
        );
    }
    hashes
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_execution_commits_staged_and_authoring_records_it_once() {
    let s = staged(3).await;
    let items =
        |replica| async move { select(replica, "SELECT key,title FROM items ORDER BY key").await };
    assert_eq!(
        items(&s.replica).await,
        (0..3)
            .map(|i| vec![text(&format!("k{i}")), text(&format!("item{i}!"))])
            .collect::<Vec<_>>(),
        "the issuer's execution is its result before anything is authored"
    );
    assert!(s.replica.publication_staged(s.publication).await.unwrap());
    assert!(authored(&s.replica, s.publication).await.is_empty());
    assert!(
        s.replica
            .migration_intent(s.publication)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    );
    let frames = authored(&s.replica, s.publication).await;
    assert_eq!(
        frames.len(),
        1,
        "one unpartitioned partition authors one bundle, then the record"
    );
    assert!(
        !s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    );
    assert!(!s.replica.publication_staged(s.publication).await.unwrap());
    let (statement, _) = s
        .replica
        .migration_intent(s.publication)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(statement.frames, 1);
    assert_eq!(authored(&s.replica, s.publication).await, frames);
    s.replica
        .author_staged_publication(s.publication)
        .await
        .expect("nothing is left to author or record again");
    assert_eq!(
        s.replica.publications().await.unwrap(),
        vec![crate::Publication {
            id: s.publication,
            bundles: 1,
            published: 0,
        }]
    );
}

async fn link_withholds(
    s: &Staged,
    member: &EncryptedReplica<TypedRows>,
    member_key: &PrivateKey,
    scopes: &[ResourceScope],
    unsent: &[Hash],
) -> usize {
    let credentials = s.l.credentials(3, member_key);
    assert!(
        s.replica
            .admit_peer(
                member_key.public_key(),
                &credentials,
                s.replica.followed_tip().await,
            )
            .await
            .is_err()
    );
    let mut served = Vec::new();
    for scope in scopes {
        let frontier = member.frontier(*scope).await.unwrap();
        let page = s
            .replica
            .range_page(
                member_key.public_key(),
                &credentials,
                &frontier,
                None,
                MAX_SECURE_FRAME / 2,
            )
            .await
            .unwrap();
        served.extend(page.frames);
    }
    let page = s
        .replica
        .transfer_page(
            member_key.public_key(),
            &credentials,
            scopes,
            None,
            MAX_SECURE_FRAME / 2,
        )
        .await
        .unwrap();
    served.extend(page.frames);
    assert!(
        served
            .iter()
            .all(|frame| !unsent.contains(&frame.id().unwrap()))
    );
    let mut inner = s
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    let refused = inner
        .record_offered_before_sending(unsent)
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("still being authored"),
        "{refused}"
    );
    served.len()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_staged_publication_is_neither_offered_nor_served_before_its_record() {
    let member_key = PrivateKey::new();
    let mut l = Lineage::new();
    l.partitioned = true;
    let s = stage_with_peer(l, 3, LABELS, Some(&member_key)).await;
    let member =
        s.l.open(&s.dir.path().join("member.db"), &member_key, 2, None)
            .await
            .unwrap();
    let scopes: Vec<_> = std::iter::once(s.l.scope("items"))
        .chain((0..LABELS).map(|label| s.l.tag_partition(&format!("t{label}")).0))
        .collect();
    let bundles_after_each_chunk = [8, 16, 17];
    for authored_bundles in bundles_after_each_chunk {
        assert!(
            s.replica
                .author_publication_step(s.publication)
                .await
                .unwrap()
        );
        let unsent = authored(&s.replica, s.publication).await;
        assert_eq!(unsent.len(), authored_bundles);
        link_withholds(&s, &member, &member_key, &scopes, &unsent).await;
        let held = s
            .replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .unsent()
            .await
            .unwrap();
        assert!(unsent.iter().all(|frame| held.contains(frame)));
    }
    s.replica
        .author_staged_publication(s.publication)
        .await
        .unwrap();
    assert!(
        s.replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .unsent()
            .await
            .unwrap()
            .is_empty()
    );
    let (statement, writer) = s
        .replica
        .migration_intent(s.publication)
        .await
        .unwrap()
        .unwrap();
    let signed = SignedMigrationPublication::endorse(
        statement,
        s.l.publisher(),
        &CredentialChain::default(),
        writer,
    )
    .unwrap();
    release(&s.replica, &signed).await;
    let mut config = s.l.config(3, &member_key);
    config.credentials = s.l.credentials(3, &member_key);
    s.l.follow(&member, config, 3, &all_tip_statements(&s.replica).await)
        .await
        .unwrap();
    hold_tags(&s.l, &member, LABELS).await;
    member.admit_migration_publication(signed).await.unwrap();
    for status in member.receive_migration_all(frames(&s.replica).await).await {
        status.unwrap();
    }
    for table in ["items", "tags"] {
        let state = format!("SELECT * FROM {table} ORDER BY id");
        assert_eq!(
            select(&member, &state).await,
            select(&s.replica, &state).await
        );
    }
    assert_eq!(
        select(&member, "SELECT count(*) FROM tags").await,
        vec![vec![SqlValue::Integer(LABELS as i64)]]
    );
    let _ = s.key;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_revoked_writer_between_chunks_names_its_blocker_and_releases_nothing() {
    let s = staged_tags(3, LABELS).await;
    assert!(
        s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    );
    let first = authored(&s.replica, s.publication).await;
    assert_eq!(first.len(), 8);
    let writers_own_capability = s.writer.0.last().unwrap().id().unwrap();
    let revoked = crate::tests::revoking(
        s.l.publisher(),
        s.l.definition(3).app,
        &[],
        &[writers_own_capability],
    );
    assert_eq!(
        s.replica.learn_revocations(&revoked).await.unwrap().len(),
        1
    );
    let line_node = s
        .replica
        .blockers()
        .await
        .unwrap()
        .into_iter()
        .find(|blocker| blocker.kind == crate::BlockerKind::LineNode { failure: None })
        .unwrap();
    assert_eq!(
        line_node.clears_by,
        rocky_core::ClearsBy::Application,
        "a publication needs one writer across its bundles, so a replacement cannot finish it"
    );
    assert!(!s.replica.line_node_needed().await);
    let refused = s
        .replica
        .author_staged_publication(s.publication)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.starts_with(
            "replication data rejected: the staged publication stopped at bundle 8 of 17: "
        ) && refused.contains(&format!("blockers: [{line_node}]")),
        "{refused}"
    );
    for _ in 0..2 {
        assert!(
            s.replica
                .author_publication_step(s.publication)
                .await
                .is_err()
        );
    }
    assert!(s.replica.publication_staged(s.publication).await.unwrap());
    assert_eq!(
        authored(&s.replica, s.publication).await,
        first,
        "the stage stays at its cursor, private, for the next attempt"
    );
    let unsent = s
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .unsent()
        .await
        .unwrap();
    assert_eq!(unsent, first.iter().copied().collect());
    assert!(s.replica.private_schema().await.unwrap());
    assert_eq!(
        s.replica
            .staged_schema()
            .await
            .unwrap()
            .map(|(_, committed)| committed),
        Some(false)
    );
    assert!(
        s.replica
            .migration_intent(s.publication)
            .await
            .unwrap()
            .is_none()
    );
    assert!(s.replica.publications().await.unwrap().is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replacement_writer_cannot_join_a_staged_publication() {
    let s = staged_tags(3, LABELS).await;
    assert!(
        s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    );
    let first = authored(&s.replica, s.publication).await;
    assert_eq!(first.len(), 8);
    let writers_own_capability = s.writer.0.last().unwrap().id().unwrap();
    let revoked = crate::tests::revoking(
        s.l.publisher(),
        s.l.definition(3).app,
        &[],
        &[writers_own_capability],
    );
    s.replica.learn_revocations(&revoked).await.unwrap();
    let replacement = PrivateKey::new();
    let credentials = s.l.certified(3, s.l.publisher(), &replacement);
    let refused = s
        .replica
        .register_line_node(LineNode {
            key: replacement,
            credentials,
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("needs one writer across its bundles"),
        "{refused}"
    );
    assert!(
        s.replica
            .author_publication_step(s.publication)
            .await
            .is_err()
    );
    assert_eq!(
        authored(&s.replica, s.publication).await,
        first,
        "no chunk commits under a second writer"
    );
    let line_node = s
        .replica
        .blockers()
        .await
        .unwrap()
        .into_iter()
        .find(|blocker| blocker.kind == crate::BlockerKind::LineNode { failure: None })
        .unwrap();
    assert_eq!(line_node.clears_by, rocky_core::ClearsBy::Application);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replacement_writer_cannot_join_a_staged_publication_after_reopen() {
    let s = staged_tags(3, LABELS).await;
    assert!(
        s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    );
    let first = authored(&s.replica, s.publication).await;
    assert_eq!(first.len(), 8);
    let writers_own_capability = s.writer.0.last().unwrap().id().unwrap();
    let revoked = crate::tests::revoking(
        s.l.publisher(),
        s.l.definition(3).app,
        &[],
        &[writers_own_capability],
    );
    s.replica.learn_revocations(&revoked).await.unwrap();
    let Staged {
        l,
        dir,
        key,
        replica,
        publication,
        ..
    } = s;
    drop(replica);
    let mut config = l.config(3, &key);
    config.manifest = l.config(2, &key).manifest;
    config.credentials = l.certified(3, l.publisher(), &key);
    config.revocations = revoked;
    let replica = EncryptedReplica::open(&dir.path().join("source.db"), l.app(3), config)
        .await
        .unwrap();
    let replacement = PrivateKey::new();
    let credentials = l.certified(3, l.publisher(), &replacement);
    let refused = replica
        .register_line_node(LineNode {
            key: replacement,
            credentials,
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("needs one writer across its bundles"),
        "{refused}"
    );
    assert!(replica.author_publication_step(publication).await.is_err());
    assert_eq!(
        authored(&replica, publication).await,
        first,
        "no chunk commits under a second writer"
    );
    let line_node = replica
        .blockers()
        .await
        .unwrap()
        .into_iter()
        .find(|blocker| blocker.kind == crate::BlockerKind::LineNode { failure: None })
        .unwrap();
    assert_eq!(line_node.clears_by, rocky_core::ClearsBy::Application);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_chunk_is_never_signed_by_another_writer_than_the_stages() {
    let s = staged_tags(3, LABELS).await;
    assert!(
        s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    );
    let first = authored(&s.replica, s.publication).await;
    let replacement = PrivateKey::new();
    let credentials = s.l.certified(3, s.l.publisher(), &replacement);
    s.replica
        .select_line_node_unchecked(LineNode {
            key: replacement,
            credentials,
        })
        .await
        .unwrap();
    let refused = s
        .replica
        .author_publication_step(s.publication)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(authored(&s.replica, s.publication).await, first);
    let listed = s
        .replica
        .blockers()
        .await
        .unwrap()
        .into_iter()
        .find(|blocker| blocker.kind == crate::BlockerKind::LineNode { failure: None })
        .unwrap();
    assert_eq!(listed.clears_by, rocky_core::ClearsBy::Application);
    assert!(
        refused.contains(&format!("blockers: [{listed}]")),
        "a second writer must not sign the next chunk: {refused}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn each_authoring_transaction_writes_at_most_one_chunk() {
    let s = staged_tags(3, LABELS).await;
    let mut bundles = Vec::new();
    while s
        .replica
        .author_publication_step(s.publication)
        .await
        .unwrap()
    {
        bundles.push(authored(&s.replica, s.publication).await.len());
    }
    assert_eq!(bundles, [8, 16, 17]);
    let frames = authored(&s.replica, s.publication).await;
    assert_eq!(
        frames
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        frames.len()
    );
    assert_eq!(s.replica.publications().await.unwrap()[0].bundles, 17);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_publication_staged_without_a_key_is_checked_once_the_key_is_there() {
    use rocky_core::replay::{DropReason, TransactionOutcome};
    for key_before_authoring in [true, false] {
        let mut l = Lineage::new();
        l.counted_by_tags = true;
        let s = stage_with_peer(l, 2, 0, None).await;
        let tags = KeyMaterial::new(s.l.scope("tags"), 1, [41; 32]);
        if key_before_authoring {
            s.replica.install_key_epoch(tags.clone()).await.unwrap();
        }
        s.replica
            .author_staged_publication(s.publication)
            .await
            .unwrap();
        if !key_before_authoring {
            s.replica.install_key_epoch(tags).await.unwrap();
        }
        s.replica.settle().await.unwrap();
        let bundle = crate::replica::publication::handle(&s.publication, 0);
        assert_eq!(
            s.replica
                .transaction_outcome(s.replica.transaction_of(bundle))
                .await
                .unwrap(),
            Some(TransactionOutcome::Dropped {
                reason: DropReason::Constraint,
                sealed: false,
            }),
            "key before authoring: {key_before_authoring}"
        );
        assert_eq!(
            select(&s.replica, "SELECT count(*) FROM items").await,
            vec![vec![SqlValue::Integer(0)]]
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_publication_staged_without_a_key_is_checked_after_another_write_was() {
    use rocky_core::replay::{DropReason, TransactionOutcome};
    let mut l = Lineage::new();
    l.counted_by_tags = true;
    let s = stage_with_peer(l, 2, 0, None).await;
    let tags = KeyMaterial::new(s.l.scope("tags"), 1, [41; 32]);
    s.replica.install_key_epoch(tags).await.unwrap();
    s.replica.another_write_was_checked_for_test().await;
    s.replica
        .author_staged_publication(s.publication)
        .await
        .unwrap();
    s.replica.settle().await.unwrap();
    let bundle = crate::replica::publication::handle(&s.publication, 0);
    assert_eq!(
        s.replica
            .transaction_outcome(s.replica.transaction_of(bundle))
            .await
            .unwrap(),
        Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed: false,
        })
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_finished_publication_states_nothing_while_its_note_names_a_table_held_since() {
    let s = stage_with_peer(Lineage::new(), 1, 1, None).await;
    let step = async || {
        s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    };
    let stated = async || {
        let inner = s
            .replica
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        crate::storage::rows(&inner.conn, "SELECT record FROM secure_outcomes")
            .await
            .unwrap()
            .len()
    };
    assert!(step().await);
    let bundle = crate::replica::publication::handle(&s.publication, 0);
    let transaction = s.replica.transaction_of(bundle);
    s.replica
        .note_for_test(
            transaction,
            "a rule reads tables that are not held here: seats",
        )
        .await;
    assert!(!step().await);
    assert_eq!(stated().await, 0, "the note is checked before it is stated");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_finished_publication_states_the_drop_its_transaction_already_has() {
    use rocky_core::replay::{DropReason, OutcomeRecord};
    let s = stage_with_peer(Lineage::new(), 1, 1, None).await;
    let step = async || {
        s.replica
            .author_publication_step(s.publication)
            .await
            .unwrap()
    };
    assert!(step().await);
    let bundle = crate::replica::publication::handle(&s.publication, 0);
    let transaction = s.replica.transaction_of(bundle);
    {
        let inner = s
            .replica
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let dropped = inner
            .conn
            .execute(
                "UPDATE secure_replayed SET dropped='constraint' WHERE txn=?",
                [transaction.to_vec()],
            )
            .await
            .unwrap();
        assert_eq!(dropped, 2);
    }
    assert!(!step().await);
    let inner = s
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    let stated: Vec<_> = crate::storage::rows(&inner.conn, "SELECT record FROM secure_outcomes")
        .await
        .unwrap()
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(record)] => crate::decode::<OutcomeRecord>(record).unwrap().dropped,
            other => panic!("an outcome record: {other:?}"),
        })
        .collect();
    assert_eq!(stated, [Some(DropReason::Constraint)]);
}
