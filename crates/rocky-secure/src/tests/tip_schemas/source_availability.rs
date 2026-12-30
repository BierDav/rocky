use super::super::generations::identity_insert;
use super::*;
use crate::storage::rows;
use rocky_core::{RowApplication, SqlValue};
use rocky_credentials::{SignedTipOpening, TipOpeningStatement};

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_of_a_version_not_installed_here_is_passed_over_until_its_exact_definition_is() {
    let lineage = Lineage::pinned(190);
    let dir = Scratch::new().await;
    let source_key = PrivateKey::from_bytes(&[191; 32]);
    let target_key = PrivateKey::from_bytes(&[192; 32]);
    let source = lineage
        .open_certified(
            &dir.path().join("source.db"),
            (lineage.publisher(), &source_key),
            2,
            None,
        )
        .await
        .unwrap();
    let target = lineage
        .open(&dir.path().join("target.db"), &target_key, 2, None)
        .await
        .unwrap();
    let root = source.followed_tip().await;
    let close = SignedSeal::sign(
        rocky_credentials::SealStatement {
            format: rocky_credentials::SEAL_FORMAT,
            scope: lineage.domain,
            tip: root,
            advances: vec![],
            abandoned: Vec::new(),
            action: SealAction::Close,
        },
        lineage.publisher(),
    )
    .unwrap();
    let opening = |version| {
        SignedTipOpening::sign(
            TipOpeningStatement {
                format: rocky_credentials::TIP_OPENING_FORMAT,
                scope: lineage.domain,
                seal: close.id().unwrap(),
                schema: lineage.definition(version).hash(),
            },
            lineage.publisher(),
        )
        .unwrap()
    };
    let source_opening = opening(3);
    let target_opening = opening(4);
    let source_tip = source_opening.tip().unwrap();
    let target_tip = target_opening.tip().unwrap();
    let bookmark = |name: &str, tip| {
        TipStatement::Bookmark(
            rocky_credentials::SignedBookmarkMove::sign(
                rocky_credentials::BookmarkMoveStatement {
                    format: rocky_credentials::BOOKMARK_MOVE_FORMAT,
                    scope: lineage.domain,
                    name: name.into(),
                    from: None,
                    to: Some(tip),
                },
                lineage.publisher(),
            )
            .unwrap(),
        )
    };
    let mut statements = vec![
        TipStatement::Seal(close.clone()),
        TipStatement::Opening(source_opening.clone()),
        TipStatement::Opening(target_opening),
        bookmark("dev", source_tip),
        bookmark("main", target_tip),
    ];
    source
        .publish_tip_statements(&[bookmark("dev", root)])
        .await
        .unwrap();
    source.follow_bookmark(lineage.domain, "dev").await.unwrap();
    let publication = rocky_core::commitment("rocky.sdk.migration.v3", &source_tip.0);
    let public = source
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .checked_sync_root(None)
        .await;
    source
        .stage_schema(crate::SchemaStage {
            publication,
            scope: lineage.domain,
            bookmark: "dev".into(),
            source: root,
            target: source_tip,
            from_version: 2,
            statements: vec![
                TipStatement::Seal(close),
                TipStatement::Opening(source_opening),
                TipStatement::Bookmark(
                    rocky_credentials::SignedBookmarkMove::sign(
                        rocky_credentials::BookmarkMoveStatement {
                            format: rocky_credentials::BOOKMARK_MOVE_FORMAT,
                            scope: lineage.domain,
                            name: "dev".into(),
                            from: Some(root),
                            to: Some(source_tip),
                        },
                        lineage.publisher(),
                    )
                    .unwrap(),
                ),
            ],
            program: vec![],
            parents: vec![],
        })
        .await
        .unwrap();
    source
        .install_tip_schema(source_tip, lineage.definition(3), b"verified".to_vec())
        .await
        .unwrap();
    let mut config = lineage.config(3, &source_key);
    config.credentials = lineage.certified(3, lineage.publisher(), &source_key);
    config.manifest = lineage.config(2, &source_key).manifest;
    source
        .switch_schema(
            source_tip,
            lineage.app(3),
            crate::SchemaConfig {
                security: config,
                tables: Some(lineage.projection(3)),
            },
        )
        .await
        .unwrap();
    let writer = PrivateKey::from_bytes(&[198; 32]);
    source
        .register_line_node(crate::LineNode {
            credentials: lineage.certified(3, lineage.publisher(), &writer),
            key: writer,
        })
        .await
        .unwrap();
    let migration = source
        .session([lineage.scope("items")].into())
        .await
        .unwrap()
        .migration_sql(publication, crate::sql::SqlOptions::default())
        .await
        .unwrap();
    migration.run("BEGIN", vec![]).await.unwrap();
    assert!(
        migration
            .commit_publication(publication)
            .await
            .unwrap()
            .committed
            .unwrap()
            .frames
            .is_empty()
    );
    drop(migration);
    let (intent, writer) = source.migration_intent(publication).await.unwrap().unwrap();
    let descriptor = rocky_credentials::SignedMigrationPublication::endorse(
        intent,
        lineage.publisher(),
        &CredentialChain::default(),
        writer,
    )
    .unwrap();
    source
        .admit_migration_publication(descriptor.clone())
        .await
        .unwrap();
    source.inner.lock(crate::replica::Class::Background).await.conn.execute(
        "CREATE TEMP TRIGGER damage_release AFTER UPDATE OF state ON secure_staged_schema WHEN NEW.state='released' BEGIN DELETE FROM secure_authority_state WHERE key LIKE 'proven-history/%'; UPDATE secure_tip_statements SET statement=zeroblob(length(statement)); END",
        (),
    ).await.unwrap();
    assert!(matches!(
        source.release_committed_schema(publication).await,
        Err(Error::Rejected(_) | Error::Corrupt(_))
    ));
    assert!(source.staged_schema().await.unwrap().unwrap().1);
    assert_eq!(
        source
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .checked_sync_root(None)
            .await,
        public
    );
    source
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute("DROP TRIGGER damage_release", ())
        .await
        .unwrap();
    source.inner.lock(crate::replica::Class::Background).await.conn.execute(
        "CREATE TEMP TRIGGER repairable_damage AFTER UPDATE OF state ON secure_staged_schema WHEN NEW.state='released' BEGIN UPDATE secure_tip_statements SET statement=zeroblob(length(statement)); END",
        (),
    ).await.unwrap();
    let proven = source.proven_statements().await;
    source.release_committed_schema(publication).await.unwrap();
    {
        let inner = source.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("DROP TRIGGER repairable_damage", ())
            .await
            .unwrap();
        let stored = rows(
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
            let statement: TipStatement =
                rocky_credentials::decode_bounded(bytes, 256 * 1024).unwrap();
            assert_eq!(statement.id().unwrap().as_slice(), id);
        }
    }
    assert!(source.proven_statements().await > proven);
    assert_eq!(
        source.proven_statements().await,
        source.tip_statements(None, 32).await.unwrap().len()
    );
    assert_ne!(
        source
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .checked_sync_root(None)
            .await,
        public
    );
    assert!(source.staged_schema().await.unwrap().is_none());
    let frames = identity_insert(
        &session(&source).await,
        "INSERT INTO items(key,title,note) VALUES('held','source3','exact source note')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap()
    .frames;
    let close_source = SignedSeal::sign(
        rocky_credentials::SealStatement {
            format: rocky_credentials::SEAL_FORMAT,
            scope: lineage.domain,
            tip: source_tip,
            advances: vec![],
            abandoned: Vec::new(),
            action: SealAction::Close,
        },
        lineage.publisher(),
    )
    .unwrap();
    let reopened = SignedTipOpening::sign(
        TipOpeningStatement {
            format: rocky_credentials::TIP_OPENING_FORMAT,
            scope: lineage.domain,
            seal: close_source.id().unwrap(),
            schema: lineage.definition(3).hash(),
        },
        lineage.publisher(),
    )
    .unwrap();
    let dev = reopened.tip().unwrap();
    statements.extend([
        TipStatement::Seal(close_source),
        TipStatement::Opening(reopened),
        TipStatement::Bookmark(
            rocky_credentials::SignedBookmarkMove::sign(
                rocky_credentials::BookmarkMoveStatement {
                    format: rocky_credentials::BOOKMARK_MOVE_FORMAT,
                    scope: lineage.domain,
                    name: "dev".into(),
                    from: Some(source_tip),
                    to: Some(dev),
                },
                lineage.publisher(),
            )
            .unwrap(),
        ),
    ]);
    target.receive_tip_statements(&statements).await.unwrap();
    target
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    target
        .install_tip_schema(target_tip, lineage.definition(4), b"verified".to_vec())
        .await
        .unwrap();
    let mut config = lineage.config(4, &target_key);
    config.manifest = lineage.config(2, &target_key).manifest;
    target
        .switch_schema(
            target_tip,
            lineage.app(4),
            crate::SchemaConfig {
                security: config,
                tables: Some(lineage.projection(4)),
            },
        )
        .await
        .unwrap();
    assert!(
        target
            .tip_schema(lineage.definition(3).hash())
            .await
            .unwrap()
            .is_none()
    );
    let before = super::super::compaction::audit::snapshot(&target).await;
    target.receive_held_frames(frames.clone()).await.unwrap();
    assert_eq!(
        super::super::compaction::audit::snapshot(&target).await,
        before,
        "a write of an unknown version leaves no trace"
    );
    target.follow_bookmark(lineage.domain, "dev").await.unwrap();
    assert!(
        target
            .required_schemas()
            .await
            .unwrap()
            .contains(&(source_tip, lineage.definition(3).hash())),
        "acquisition stays scoped: only following the source branch requires its catalog"
    );
    let acquisition = super::super::compaction::audit::snapshot(&target).await;
    let mut wrong = lineage.definition(3);
    wrong.projection += 1;
    assert_eq!(wrong.schema, 3);
    assert_ne!(wrong.hash(), lineage.definition(3).hash());
    assert!(
        target
            .install_tip_schema(source_tip, wrong, b"wrong same version".to_vec())
            .await
            .is_err()
    );
    assert_eq!(
        super::super::compaction::audit::snapshot(&target).await,
        acquisition
    );
    target
        .install_tip_schema(
            source_tip,
            lineage.definition(3),
            b"verified exact source".to_vec(),
        )
        .await
        .unwrap();
    target
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    let without_descriptor = super::super::compaction::audit::snapshot(&target).await;
    target.receive_held_frames(frames.clone()).await.unwrap();
    assert_eq!(
        super::super::compaction::audit::snapshot(&target).await,
        without_descriptor,
        "a write behind an unknown migration leaves no trace"
    );
    target.follow_bookmark(lineage.domain, "dev").await.unwrap();
    target
        .admit_migration_publication(descriptor)
        .await
        .unwrap();
    target
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    assert_eq!(
        target
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .app
            .manifest()
            .hash(),
        lineage.definition(4).hash()
    );
    target.receive_held_frames(frames.clone()).await.unwrap();
    let held = target.held_changes().await.unwrap();
    assert_eq!(
        held.iter()
            .map(|change| (change.rows.len(), change.intents.len()))
            .collect::<Vec<_>>(),
        [(0, 1)],
        "an intent is held whole and listed with no rows to re-author"
    );
    assert_eq!(held[0].intents[0].table, "items");
    target.audit(lineage.scope("items")).await.unwrap();
}
