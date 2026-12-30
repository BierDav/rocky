use super::compaction::{bookmark, follow_main, insert, sign_seal};
use super::generations::{Lineage, session};
use super::*;
use rocky_credentials::{SealAction, SignedSeal};

mod employees;
mod engine;
mod pending_close;
#[cfg(not(target_family = "wasm"))]
mod replay_order;
#[cfg(not(target_family = "wasm"))]
mod seal_verdicts;
#[cfg(not(target_family = "wasm"))]
mod source_availability;
pub(in crate::tests) mod source_validation;
mod staging;
mod withdrawal;

async fn every_stored_statement_is_genuine<A: rocky_core::RowApplication>(
    replica: &EncryptedReplica<A>,
) {
    use rocky_core::SqlValue;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let stored = crate::storage::rows(
        &inner.conn,
        "SELECT digest,statement FROM secure_tip_statements",
    )
    .await
    .unwrap();
    assert!(!stored.is_empty());
    for row in stored {
        let [SqlValue::Blob(id), SqlValue::Blob(bytes)] = row.as_slice() else {
            panic!("{row:?}")
        };
        let statement: TipStatement = rocky_credentials::decode_bounded(bytes, 256 * 1024).unwrap();
        assert_eq!(statement.id().unwrap().as_slice(), id);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn withdrawing_a_private_stage_discards_cached_schema_paths_and_frontiers() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = lineage
        .open(&dir.path().join("withdraw.db"), &key, 2, None)
        .await
        .unwrap();
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "retained").await;
    let scope = lineage.scope("items");
    let original = replica.frontier(scope).await.unwrap();
    let source = replica.followed_tip().await;
    let mut statement = sign_seal(
        &lineage,
        source,
        replica.seal_frontier(lineage.domain, false).await.unwrap(),
    )
    .into_statement();
    statement.action = SealAction::Continue {
        schema: lineage.definition(3).hash(),
    };
    let seal = SignedSeal::sign(statement, lineage.publisher()).unwrap();
    let target = seal.successor().unwrap().unwrap();
    let statements = vec![
        TipStatement::Seal(seal),
        bookmark(&lineage, Some(source), target),
    ];
    let peer = PrivateKey::new();
    let credentials = lineage.credentials(3, &peer);
    replica
        .admit_peer(peer.public_key(), &credentials, target)
        .await
        .unwrap();
    let publication = rocky_core::commitment("cache.stage", &target.0);
    replica
        .stage_schema(crate::SchemaStage {
            publication,
            scope: lineage.domain,
            bookmark: "main".into(),
            source,
            target,
            from_version: 2,
            statements: statements.clone(),
            program: vec![],
            parents: vec![],
        })
        .await
        .unwrap();
    replica
        .install_tip_schema(target, lineage.definition(3), b"verified".to_vec())
        .await
        .unwrap();
    let mut security = lineage.config(3, &key);
    security.manifest = lineage.config(2, &key).manifest;
    replica
        .switch_schema(
            target,
            lineage.app(3),
            crate::SchemaConfig {
                security,
                tables: Some(lineage.projection(3)),
            },
        )
        .await
        .unwrap();
    assert_eq!(replica.frontier(scope).await.unwrap(), original);
    let before = replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .frontier_cache_stats()
        .0;
    assert!(
        replica.tip_statements(None, 32).await.is_err(),
        "the schema stays private after its local switch"
    );
    assert!(
        replica
            .admit_peer(peer.public_key(), &credentials, target)
            .await
            .is_err()
    );
    let request = ScopeFrontier {
        scope,
        logs: vec![],
    };
    assert!(
        replica
            .range_page(
                peer.public_key(),
                &credentials,
                &request,
                None,
                MAX_SECURE_FRAME
            )
            .await
            .unwrap()
            .frames
            .is_empty()
    );
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_tip_statements SET statement=zeroblob(length(statement)) WHERE staged=0",
            (),
        )
        .await
        .unwrap();
    replica
        .withdraw_staged_schema(
            publication,
            lineage.app(2),
            crate::SchemaConfig {
                security: lineage.config(2, &key),
                tables: Some(lineage.projection(2)),
            },
        )
        .await
        .unwrap();
    every_stored_statement_is_genuine(&replica).await;
    assert_eq!(replica.followed_tip().await, source);
    assert!(replica.staged_schema().await.unwrap().is_none());
    assert!(
        replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .frontier_cache_stats()
            .0
            > before
    );
    let restored = replica.frontier(scope).await.unwrap();
    assert_eq!(restored, original);
    assert_eq!(
        restored,
        replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .compute_tip_frontier(scope)
            .await
            .unwrap()
    );
    assert_eq!(
        super::generations::select(&replica, "SELECT title FROM items").await,
        vec![vec![rocky_core::SqlValue::Text("retained".into())]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_followed_unknown_schema_is_pending_read_only_and_survives_reopen() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("pending.db");
    let key = PrivateKey::new();
    let replica = lineage.open(&path, &key, 3, None).await.unwrap();
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "before the schema change").await;
    let original = replica.followed_tip().await;
    let mut statement = sign_seal(
        &lineage,
        original,
        replica.seal_frontier(lineage.domain, false).await.unwrap(),
    )
    .into_statement();
    statement.action = SealAction::Continue {
        schema: lineage.definition(4).hash(),
    };
    let seal = SignedSeal::sign(statement, lineage.publisher()).unwrap();
    let target = seal.successor().unwrap().unwrap();
    replica
        .receive_tip_statements(&[
            TipStatement::Seal(seal),
            bookmark(&lineage, Some(original), target),
        ])
        .await
        .unwrap();
    let pending = replica.pending_schema().await.unwrap().unwrap();
    assert_eq!(pending.tip, target);
    assert_eq!(pending.manifest, lineage.definition(4).hash());
    assert_eq!(replica.followed_tip().await, original);
    assert!(
        session(&replica)
            .await
            .run("UPDATE items SET title='refused'", vec![])
            .await
            .is_err()
    );
    assert!(
        replica
            .required_schemas()
            .await
            .unwrap()
            .contains(&(target, lineage.definition(4).hash()))
    );
    assert!(
        replica
            .install_tip_schema(target, lineage.definition(5), b"forged".to_vec())
            .await
            .is_err()
    );
    assert!(
        replica
            .tip_schema(lineage.definition(5).hash())
            .await
            .unwrap()
            .is_none()
    );
    replica
        .install_tip_schema(
            target,
            lineage.definition(4),
            b"verified-adapter-record".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(
        replica
            .tip_schema(lineage.definition(4).hash())
            .await
            .unwrap(),
        Some(b"verified-adapter-record".to_vec())
    );
    drop(replica);
    let reopened = lineage.open(&path, &key, 3, None).await.unwrap();
    assert_eq!(reopened.pending_schema().await.unwrap(), Some(pending));
    assert_eq!(reopened.followed_tip().await, original);
    assert!(
        session(&reopened)
            .await
            .run("UPDATE items SET title='refused'", vec![])
            .await
            .is_err()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_additive_switch_preserves_rows_observers_cursors_and_existing_sessions() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("additive.db");
    let key = PrivateKey::new();
    let identity = PrivateKey::new();
    let replica = lineage
        .open_certified(&path, (&identity, &key), 2, None)
        .await
        .unwrap();
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "retained").await;
    let old = session(&replica).await;
    let mut cursor = old
        .cursor(
            "SELECT title FROM items",
            vec![],
            crate::cursor::CursorLimits::default(),
        )
        .await
        .unwrap();
    let original = replica.followed_tip().await;
    let mut statement = sign_seal(
        &lineage,
        original,
        replica.seal_frontier(lineage.domain, false).await.unwrap(),
    )
    .into_statement();
    statement.action = SealAction::Continue {
        schema: lineage.definition(3).hash(),
    };
    let seal = SignedSeal::sign(statement, lineage.publisher()).unwrap();
    let target = seal.successor().unwrap().unwrap();
    replica
        .receive_tip_statements(&[
            TipStatement::Seal(seal),
            bookmark(&lineage, Some(original), target),
        ])
        .await
        .unwrap();
    replica
        .install_tip_schema(target, lineage.definition(3), b"new-schema".to_vec())
        .await
        .unwrap();
    let mut observer = replica.observe_tables(None).unwrap();
    let mut config = lineage.config(3, &key);
    config.credentials = lineage.certified(3, &identity, &key);
    config.manifest = lineage.config(2, &key).manifest;
    replica
        .switch_schema(
            target,
            lineage.app(3),
            crate::SchemaConfig {
                security: config,
                tables: Some(lineage.projection(3)),
            },
        )
        .await
        .unwrap();
    assert_eq!(replica.followed_tip().await, target);
    assert_eq!(replica.pending_schema().await.unwrap(), None);
    assert_eq!(observer.try_next().unwrap(), None);
    assert_eq!(
        cursor.next().await.unwrap().rows,
        vec![vec![super::generations::text("retained")]]
    );
    old.run("BEGIN", vec![]).await.unwrap();
    old.run("UPDATE items SET rank=7", vec![]).await.unwrap();
    old.run("COMMIT", vec![]).await.unwrap();
    assert!(observer.try_next().unwrap().is_some());
    drop(cursor);
    drop(old);
    drop(observer);
    drop(replica);
    let mut config = lineage.config(3, &key);
    config.credentials = lineage.certified(3, &identity, &key);
    config.manifest = lineage.config(2, &key).manifest;
    let reopened = EncryptedReplica::open(&path, lineage.app(3), config)
        .await
        .unwrap();
    assert_eq!(reopened.followed_tip().await, target);
}

const ROWS_PER_TRANSACTION_UNDER_THE_INTENT_LIMIT: usize = 200;

async fn additive_switch_changes(rows: usize) -> (i64, usize) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let identity = PrivateKey::new();
    let replica = lineage
        .open_certified(&dir.path().join("rows.db"), (&identity, &key), 2, None)
        .await
        .unwrap();
    follow_main(&lineage, &replica).await;
    let writer = session(&replica).await;
    for row in 0..rows {
        if row % ROWS_PER_TRANSACTION_UNDER_THE_INTENT_LIMIT == 0 {
            if row > 0 {
                let handle = rocky_core::commitment("switch rows", &row.to_be_bytes());
                writer.commit(handle).await.unwrap();
            }
            writer.run("BEGIN IMMEDIATE", vec![]).await.unwrap();
        }
        super::generations::identity_insert(
            &writer,
            "INSERT INTO items(key,title) VALUES(?,?)",
            vec![
                super::generations::text(&format!("{row:06}")),
                super::generations::text("row"),
            ],
        )
        .await
        .unwrap();
    }
    writer.commit([8; 32]).await.unwrap();
    drop(writer);
    let original = replica.followed_tip().await;
    let mut statement = sign_seal(
        &lineage,
        original,
        replica.seal_frontier(lineage.domain, false).await.unwrap(),
    )
    .into_statement();
    statement.action = SealAction::Continue {
        schema: lineage.definition(3).hash(),
    };
    let seal = SignedSeal::sign(statement, lineage.publisher()).unwrap();
    let target = seal.successor().unwrap().unwrap();
    replica
        .receive_tip_statements(&[
            TipStatement::Seal(seal),
            bookmark(&lineage, Some(original), target),
        ])
        .await
        .unwrap();
    replica
        .install_tip_schema(target, lineage.definition(3), b"new-schema".to_vec())
        .await
        .unwrap();
    let mut observer = replica.observe_tables(None).unwrap();
    let mut config = lineage.config(3, &key);
    config.credentials = lineage.certified(3, &identity, &key);
    config.manifest = lineage.config(2, &key).manifest;
    let total = |replica: &crate::EncryptedReplica<rocky_core::TypedRows>| {
        let replica = replica.clone();
        async move {
            match crate::storage::rows(
                &replica
                    .inner
                    .lock(crate::replica::Class::Background)
                    .await
                    .conn,
                "SELECT total_changes()",
            )
            .await
            .unwrap()[0][..]
            {
                [rocky_core::SqlValue::Integer(changes)] => changes,
                _ => panic!("total_changes"),
            }
        }
    };
    let before = total(&replica).await;
    replica
        .switch_schema(
            target,
            lineage.app(3),
            crate::SchemaConfig {
                security: config,
                tables: Some(lineage.projection(3)),
            },
        )
        .await
        .unwrap();
    let changes = total(&replica).await - before;
    let mut events = 0;
    while observer.try_next().unwrap().is_some() {
        events += 1;
    }
    assert_eq!(
        super::generations::select(&replica, "SELECT count(*), count(rank) FROM items").await,
        vec![vec![
            rocky_core::SqlValue::Integer(rows as i64),
            rocky_core::SqlValue::Integer(0)
        ]]
    );
    (changes, events)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_additive_switch_changes_the_same_storage_for_ten_or_a_thousand_rows() {
    let (small, small_events) = additive_switch_changes(10).await;
    let (large, large_events) = additive_switch_changes(1000).await;
    assert_eq!(
        small, large,
        "only metadata changes, so SQLite's change count does not grow with the rows"
    );
    assert_eq!((small_events, large_events), (0, 0));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_withdrawn_stage_leaves_the_live_chain_signed_meanwhile_accepted_elsewhere() {
    use rocky_credentials::{BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, SignedBookmarkMove};
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let a = lineage
        .open(&dir.path().join("a.db"), &key, 2, None)
        .await
        .unwrap();
    let b = lineage
        .open(&dir.path().join("b.db"), &PrivateKey::new(), 2, None)
        .await
        .unwrap();
    follow_main(&lineage, &a).await;
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let source = a.followed_tip().await;
    let trusted = PrivateKey::new();
    let chain = CredentialChain(vec![
        rocky_credentials::Authority::owner(lineage.publisher())
            .issue_trusted(trusted.public_key(), lineage.domain, now().unwrap())
            .unwrap(),
    ]);
    let node_chain = chain.clone().certify(&trusted, &trusted).unwrap();
    let signer = || rocky_credentials::Signer::node(&trusted, &node_chain).unwrap();
    let lane = trusted.public_key();
    let create = |name: &str, link, tip| {
        TipStatement::Bookmark(
            SignedBookmarkMove::endorse_linked(
                BookmarkMoveStatement {
                    format: BOOKMARK_MOVE_FORMAT,
                    scope: lineage.domain,
                    name: name.into(),
                    from: None,
                    to: Some(tip),
                },
                signer(),
                &chain,
                Some(link),
            )
            .unwrap(),
        )
    };
    let (link, _) = a.own_chain(lineage.domain, lane, lane).await.unwrap();
    a.publish_tip_statements(&[create("before", link, source)])
        .await
        .unwrap();

    let (live_head, _) = a.own_chain(lineage.domain, lane, lane).await.unwrap();
    let mut statement = sign_seal(
        &lineage,
        source,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    )
    .into_statement();
    statement.action = SealAction::Continue {
        schema: lineage.definition(3).hash(),
    };
    let staged = live_head.branch(&statement).unwrap();
    let seal = SignedSeal::endorse_linked(statement, signer(), &chain, Some(staged)).unwrap();
    let target = seal.successor().unwrap().unwrap();
    let movement = SignedBookmarkMove::endorse_linked(
        BookmarkMoveStatement {
            format: BOOKMARK_MOVE_FORMAT,
            scope: lineage.domain,
            name: "main".into(),
            from: Some(source),
            to: Some(target),
        },
        signer(),
        &chain,
        Some(staged.next(seal.id().unwrap())),
    )
    .unwrap();
    let publication = rocky_core::commitment("branch.stage", &target.0);
    a.stage_schema(crate::SchemaStage {
        publication,
        scope: lineage.domain,
        bookmark: "main".into(),
        source,
        target,
        from_version: 2,
        statements: vec![TipStatement::Seal(seal), TipStatement::Bookmark(movement)],
        program: vec![],
        parents: vec![],
    })
    .await
    .unwrap();

    let (meanwhile, _) = a.own_chain(lineage.domain, lane, lane).await.unwrap();
    assert_eq!(
        (meanwhile.sequence, meanwhile.stage),
        (1, None),
        "while the stage waits, the live chain signs on after its own head"
    );
    let invalid = create("private-target", meanwhile, target);
    assert!(a.publish_tip_statements(&[invalid]).await.is_err());
    a.publish_tip_statements(&[create("meanwhile", meanwhile, source)])
        .await
        .unwrap();
    a.install_tip_schema(target, lineage.definition(3), b"verified".to_vec())
        .await
        .unwrap();
    let mut security = lineage.config(3, &key);
    security.manifest = lineage.config(2, &key).manifest;
    a.switch_schema(
        target,
        lineage.app(3),
        crate::SchemaConfig {
            security,
            tables: Some(lineage.projection(3)),
        },
    )
    .await
    .unwrap();
    a.withdraw_staged_schema(
        publication,
        lineage.app(2),
        crate::SchemaConfig {
            security: lineage.config(2, &key),
            tables: Some(lineage.projection(2)),
        },
    )
    .await
    .unwrap();
    let (after, _) = a.own_chain(lineage.domain, lane, lane).await.unwrap();
    a.publish_tip_statements(&[create("after", after, source)])
        .await
        .unwrap();
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let graph = b.tip_graph(lineage.domain).await.unwrap();
    for name in ["before", "meanwhile", "after"] {
        assert_eq!(graph.bookmark(name).unwrap(), Some(source), "{name}");
    }
    assert!(graph.equivocations.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn file_continuity_uses_the_same_surviving_seal_as_the_running_replica() {
    use rocky_credentials::{ChainLink, RevocationMode, Signer};
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("surviving.db");
    let key = PrivateKey::new();
    let replica = lineage.open(&path, &key, 3, None).await.unwrap();
    follow_main(&lineage, &replica).await;
    let source = replica.followed_tip().await;
    let statement = sign_seal(&lineage, source, Vec::new()).into_statement();
    let mut candidates = [PrivateKey::new(), PrivateKey::new()].map(|key| {
        let chain = lineage.admin_credentials(&key, None);
        let seal = SignedSeal::endorse_linked(
            statement.clone(),
            Signer::node(&key, &chain).unwrap(),
            &chain.capabilities(),
            Some(ChainLink::first(key.public_key())),
        )
        .unwrap();
        (key, seal)
    });
    candidates.sort_by_key(|(_, seal)| seal.id().unwrap());
    let [(removed, preferred), (_, survivor)] = candidates;
    let target = survivor.successor().unwrap().unwrap();
    replica
        .receive_tip_statements(&[TipStatement::Seal(preferred), TipStatement::Seal(survivor)])
        .await
        .unwrap();
    replica
        .learn_revocations(&super::compaction::revoked_signers::node_revocation(
            &lineage,
            &removed,
            RevocationMode::Lost,
            vec![],
        ))
        .await
        .unwrap();
    replica
        .publish_tip_statements(&[bookmark(&lineage, Some(source), target)])
        .await
        .unwrap();
    assert_eq!(replica.followed_tip().await, target);
    let graph = replica.tip_graph(lineage.domain).await.unwrap();
    assert!(graph.continues(source, target).unwrap());
    let rows = replica.tip_statements(None, 32).await.unwrap().len();
    lineage.publish(&replica, 4).await.unwrap();
    let pending = replica.pending_schema().await.unwrap().unwrap();
    let expected = replica.tip_statements(None, 32).await.unwrap().len();
    assert!(expected > rows);
    replica.close().await;
    use crate::replica::tips::{STORED_DECODES, VERIFICATIONS};
    STORED_DECODES.set(0);
    VERIFICATIONS.set(0);
    let file = ReplicaFile::check(&path).await.unwrap();
    for from in [None, Some(source)] {
        let installed = file
            .installed_tip_schema(
                lineage.domain,
                lineage.publisher().public_key(),
                key.public_key(),
                from,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(installed.tip, target);
        assert_eq!(installed.continues, from.is_some());
    }
    let opened =
        EncryptedReplica::open_checked(file, lineage.app(3), lineage.config(3, &key), None)
            .await
            .unwrap();
    let counts = (STORED_DECODES.get(), VERIFICATIONS.get());
    println!(
        "history-cost open rows={expected} decodes={} verify={}",
        counts.0, counts.1
    );
    assert_eq!(opened.followed_tip().await, target);
    assert_eq!(opened.pending_schema().await.unwrap(), Some(pending));
    assert_eq!(
        opened.tip_graph(lineage.domain).await.unwrap().revoked(),
        graph.revoked()
    );
    assert_eq!(counts, (expected, expected));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn deleting_the_followed_bookmark_clears_an_unstarted_schema_switch_in_either_order() {
    use rocky_credentials::{BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, SignedBookmarkMove};
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let source = lineage
        .open(&dir.path().join("source.db"), &PrivateKey::new(), 3, None)
        .await
        .unwrap();
    let mut records = lineage.publish(&source, 4).await.unwrap();
    let target = source.pending_schema().await.unwrap().unwrap().tip;
    let deletion = TipStatement::Bookmark(
        SignedBookmarkMove::sign(
            BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope: lineage.domain,
                name: "main".into(),
                from: Some(target),
                to: None,
            },
            lineage.publisher(),
        )
        .unwrap(),
    );
    source
        .publish_tip_statements(std::slice::from_ref(&deletion))
        .await
        .unwrap();
    records.push(deletion);
    for split in [false, true] {
        let path = dir.path().join(format!("split-{split}.db"));
        let key = PrivateKey::new();
        let receiver = lineage.open(&path, &key, 3, None).await.unwrap();
        follow_main(&lineage, &receiver).await;
        let before = receiver.followed_tip().await;
        let last = records.len() - 1;
        if split {
            receiver
                .receive_tip_statements(&records[..last])
                .await
                .unwrap();
            assert_eq!(
                receiver.pending_schema().await.unwrap().unwrap().tip,
                target
            );
            receiver
                .receive_tip_statements(&records[last..])
                .await
                .unwrap();
        } else {
            receiver.receive_tip_statements(&records).await.unwrap();
        }
        assert_eq!(
            receiver
                .tip_graph(lineage.domain)
                .await
                .unwrap()
                .bookmark("main")
                .unwrap(),
            None
        );
        assert_eq!(
            receiver.pending_schema().await.unwrap(),
            None,
            "split={split}"
        );
        receiver.close().await;
        let reopened = lineage.open(&path, &key, 3, None).await.unwrap();
        assert_eq!(reopened.pending_schema().await.unwrap(), None);
        assert_eq!(reopened.followed_tip().await, before);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_schema_switch_keeps_removals_learned_after_preparing_the_config() {
    use super::compaction::revoked_signers::node_revocation;
    use rocky_credentials::RevocationMode;
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("authority.db");
    let key = PrivateKey::new();
    let replica = lineage.open(&path, &key, 2, None).await.unwrap();
    let statements = lineage.publish(&replica, 3).await.unwrap();
    let mut prepared = lineage.config(3, &key);
    let already_removed = PrivateKey::new();
    let newly_removed = PrivateKey::new();
    prepared.revocations = node_revocation(&lineage, &newly_removed, RevocationMode::Lost, vec![]);
    let learned = node_revocation(&lineage, &already_removed, RevocationMode::Lost, vec![]);
    replica.learn_revocations(&learned).await.unwrap();
    assert!(
        lineage
            .follow(&replica, prepared, 3, &statements)
            .await
            .unwrap()
    );
    let current = replica.revocations().await;
    for removed in [&already_removed, &newly_removed] {
        assert!(current.revokes(&removed.public_key()));
    }
    replica.close().await;
    let mut config = lineage.config(3, &key);
    config.manifest = lineage.config(2, &key).manifest;
    let reopened = EncryptedReplica::open(&path, lineage.app(3), config)
        .await
        .unwrap();
    assert_eq!(reopened.revocations().await, current);
}
