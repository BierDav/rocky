use super::*;
use crate::network::link::testing;

struct Wide {
    typed: Typed,
    scopes: Vec<(String, ResourceScope)>,
}

impl Wide {
    fn new(tables: usize) -> Self {
        let publisher = PrivateKey::new();
        let items = || {
            vec![
                column("key", Affinity::Text, true),
                column("title", Affinity::Text, true),
                column("done", Affinity::Integer, true),
            ]
        };
        let mut logical = vec![
            table("items", ITEMS, items()),
            table(
                "salaries",
                SALARIES,
                vec![
                    column("key", Affinity::Text, true),
                    column("amount", Affinity::Integer, true),
                ],
            ),
        ];
        for index in 2..tables {
            let name = format!("t{index}");
            logical.push(table(&name, &ITEMS.replace("items", &name), items()));
        }
        logical.sort_by(|left, right| left.sql_name.cmp(&right.sql_name));
        let schema = LogicalSchema {
            format: LOGICAL_SCHEMA_FORMAT,
            publisher: *publisher.public_key().as_bytes(),
            application: "secure-sql".into(),
            source: SchemaSource {
                kind: "test".into(),
                version: 1,
                identity: "secure-sql".into(),
            },
            tables: logical,
            views: Vec::new(),
            assertions: Vec::new(),
            restrictions: Vec::new(),
            roles: Vec::new(),
        };
        let typed = Typed::with_schema(publisher, schema);
        let scopes = typed
            .schema
            .tables
            .iter()
            .map(|table| {
                (
                    table.sql_name.clone(),
                    ResourceScope {
                        domain: typed.domain,
                        encryption: rocky_core::commitment(
                            "secure-sql.readers",
                            table.sql_name.as_bytes(),
                        ),
                        table: typed.schema.table_id(table),
                    },
                )
            })
            .collect();
        Self { typed, scopes }
    }
    fn grants(&self) -> Vec<ResourceGrant> {
        self.scopes
            .iter()
            .map(|(name, scope)| self.typed.writer(*scope, name))
            .collect()
    }
    async fn open(
        &self,
        path: &std::path::Path,
        node: &PrivateKey,
    ) -> (EncryptedReplica<TypedRows>, CredentialChain) {
        let credentials = self.typed.credentials(node, self.grants());
        let config = SecureConfig {
            publisher: self.typed.publisher.public_key(),
            manifest: self.typed.manifest.clone(),
            revocations: self.typed.policy.clone(),
            node: node.clone(),
            credentials: credentials.clone(),
            keys: self
                .scopes
                .iter()
                .enumerate()
                .map(|(index, (_, scope))| KeyMaterial::new(*scope, 1, [index as u8 + 1; 32]))
                .collect(),
        };
        let replica = EncryptedReplica::open(path, self.typed.app(), config)
            .await
            .unwrap();
        replica
            .install_tables(
                self.typed.schema.clone(),
                self.typed.domain,
                self.scopes
                    .iter()
                    .map(|(name, scope)| (name.clone(), scope.encryption))
                    .collect(),
            )
            .await
            .unwrap();
        (replica, credentials)
    }
}

#[derive(Clone, Copy)]
struct Shape {
    tables: usize,
    shared_statements: usize,
    dialer_only_statements: usize,
}

impl Shape {
    const SMALL: Self = Self {
        tables: 4,
        shared_statements: 0,
        dialer_only_statements: 0,
    };
}

async fn publish_bookmarks(
    replicas: &[&EncryptedReplica<TypedRows>],
    wide: &Wide,
    names: std::ops::Range<usize>,
) {
    use rocky_credentials::{BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, SignedBookmarkMove};
    let tip = replicas[0].followed_tip().await;
    let statements: Vec<_> = names
        .map(|index| {
            TipStatement::Bookmark(
                SignedBookmarkMove::sign(
                    BookmarkMoveStatement {
                        format: BOOKMARK_MOVE_FORMAT,
                        scope: wide.typed.domain,
                        name: format!("b{index}"),
                        from: None,
                        to: Some(tip),
                    },
                    &wide.typed.publisher,
                )
                .unwrap(),
            )
        })
        .collect();
    for replica in replicas {
        for page in statements.chunks(32) {
            replica.receive_tip_statements(page).await.unwrap();
        }
    }
}

async fn admission_acquisitions(shape: Shape) -> (usize, usize) {
    let wide = Wide::new(shape.tables);
    let dir = Scratch::new().await;
    let (dialer, acceptor) = (PrivateKey::new(), PrivateKey::new());
    let (dialing, dialer_chain) = wide.open(&dir.path().join("dialer.db"), &dialer).await;
    let (accepting, acceptor_chain) = wide.open(&dir.path().join("acceptor.db"), &acceptor).await;
    let shared = shape.shared_statements;
    publish_bookmarks(&[&dialing, &accepting], &wide, 0..shared).await;
    publish_bookmarks(
        &[&dialing],
        &wide,
        shared..shared + shape.dialer_only_statements,
    )
    .await;
    for setup_leaves_nothing_to_flush in [&dialing, &accepting] {
        setup_leaves_nothing_to_flush.flush().await.unwrap();
    }
    let measured = [dialing.lock_measurements(), accepting.lock_measurements()];
    for measurements in &measured {
        measurements.start();
    }
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let (dialed, accepted) = testing::links(
        near,
        far,
        (&dialing, dialer, dialer_chain),
        (&accepting, acceptor, acceptor_chain),
    )
    .await;
    let [dialer_count, acceptor_count] = measured.map(|measurements| {
        measurements
            .stop()
            .holders
            .values()
            .map(|holder| holder.wait_us.len())
            .sum::<usize>()
    });
    let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
    assert_eq!(
        dialed.held.len(),
        shape.tables,
        "every granted scope is linked"
    );
    assert_eq!(
        accepted.held.len(),
        shape.tables,
        "every granted scope is linked"
    );
    for (link, replica) in [(&dialed, &dialing), (&accepted, &accepting)] {
        assert!(link.local_states.keys().eq(link.held.iter()));
        for (scope, state) in &link.local_states {
            assert_eq!(
                state.frontier,
                replica.frontier(*scope).await.unwrap(),
                "a link carries the frontier its scope token was read with"
            );
        }
    }
    assert_eq!(
        all_tip_statements(&accepting).await.len(),
        all_tip_statements(&dialing).await.len(),
        "the handshake reconciled the tip graphs"
    );
    (dialer_count, acceptor_count)
}

#[tokio::test(flavor = "current_thread")]
async fn link_admission_takes_the_replica_lock_independently_of_the_scope_count() {
    let few = admission_acquisitions(Shape::SMALL).await;
    let many = admission_acquisitions(Shape {
        tables: 48,
        ..Shape::SMALL
    })
    .await;
    eprintln!(
        "replica lock acquisitions per admission (dialer, acceptor): 4 scopes {few:?}, 48 scopes {many:?}"
    );
    assert_eq!(
        few, many,
        "admitting a link batches its per-scope reads under the replica lock"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn link_admission_reads_the_tip_graph_once_whatever_its_size() {
    let small = admission_acquisitions(Shape {
        dialer_only_statements: 1,
        ..Shape::SMALL
    })
    .await;
    let large = admission_acquisitions(Shape {
        shared_statements: 160,
        dialer_only_statements: 40,
        ..Shape::SMALL
    })
    .await;
    eprintln!(
        "replica lock acquisitions per admission (dialer, acceptor): 1 differing statement {small:?}, 160 shared and 40 differing statements {large:?}"
    );
    assert_eq!(
        small, large,
        "a handshake reads its tip graph snapshot once and reconciles against it"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_authority_change_while_the_tip_graph_flushes_does_not_fail_admission() {
    let wide = Wide::new(2);
    let dir = Scratch::new().await;
    let (dialer, acceptor) = (PrivateKey::new(), PrivateKey::new());
    let (dialing, dialer_chain) = wide.open(&dir.path().join("dialer.db"), &dialer).await;
    let (accepting, acceptor_chain) = wide.open(&dir.path().join("acceptor.db"), &acceptor).await;
    let (_, items) = wide
        .scopes
        .iter()
        .find(|(name, _)| name == "items")
        .unwrap();
    let sql = buffered(&dialing, *items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    let (entered, resume) = dialing.pause_flush().await;
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let admission = testing::links(
        near,
        far,
        (&dialing, dialer, dialer_chain),
        (&accepting, acceptor, acceptor_chain),
    );
    tokio::pin!(admission);
    tokio::select! {
        biased;
        _ = &mut admission => panic!("admission finished without waiting for the pending flush"),
        result = entered => result.unwrap(),
    }
    dialing.bump_authority_for_test().await;
    resume.send(()).unwrap();
    let (dialed, accepted) = admission.await;
    assert!(
        dialed.is_ok() && accepted.is_ok(),
        "the tip graph is read again under the new authority instead of failing the handshake: {:?} {:?}",
        dialed.err(),
        accepted.err()
    );
}

fn revoking(wide: &Wide, node: PublicKey) -> RevocationSet {
    let publisher = wide.typed.publisher.public_key();
    let statement = rocky_credentials::Revocation {
        app: wide.typed.domain.app,
        issuer: publisher,
        time: now().unwrap(),
        nodes: [rocky_credentials::PeerId::of(node)].into(),
        identities: BTreeSet::new(),
        capabilities: BTreeSet::new(),
        cut: Default::default(),
        mode: rocky_credentials::RevocationMode::Lost,
    };
    let signed = SignedRevocation::sign_in(
        statement,
        &wide.typed.publisher,
        &CredentialChain::default(),
        rocky_credentials::DatabaseContext {
            publisher,
            scope: wide.typed.domain,
        },
    )
    .unwrap();
    RevocationSet::try_from(vec![signed]).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn a_peer_revoked_while_the_tip_graph_flushes_receives_no_tip_metadata() {
    let wide = Wide::new(2);
    let dir = Scratch::new().await;
    let (dialer, acceptor) = (PrivateKey::new(), PrivateKey::new());
    let (dialing, dialer_chain) = wide.open(&dir.path().join("dialer.db"), &dialer).await;
    let (accepting, acceptor_chain) = wide.open(&dir.path().join("acceptor.db"), &acceptor).await;
    publish_bookmarks(&[&dialing], &wide, 0..4).await;
    let known_to_the_acceptor = all_tip_statements(&accepting).await.len();
    let (_, items) = wide
        .scopes
        .iter()
        .find(|(name, _)| name == "items")
        .unwrap();
    let sql = buffered(&dialing, *items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    let (entered, resume) = dialing.pause_flush().await;
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let admission = testing::links(
        near,
        far,
        (&dialing, dialer, dialer_chain),
        (&accepting, acceptor.clone(), acceptor_chain),
    );
    tokio::pin!(admission);
    tokio::select! {
        biased;
        _ = &mut admission => panic!("admission finished without waiting for the pending flush"),
        result = entered => result.unwrap(),
    }
    resume.send(()).unwrap();
    dialing
        .learn_revocations(&revoking(&wide, acceptor.public_key()))
        .await
        .unwrap();
    let (dialed, accepted) = admission.await;
    assert_eq!(
        all_tip_statements(&accepting).await.len(),
        known_to_the_acceptor,
        "a peer revoked while the tip graph flushed learns none of it"
    );
    match dialed {
        Err(Error::Rejected(message)) => assert_eq!(message, crate::network::PEER_REVOKED),
        other => panic!(
            "expected the revoked peer to be refused, got {:?}",
            other.err()
        ),
    }
    assert!(accepted.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn a_peer_revoked_during_the_digest_exchange_receives_no_tip_differences() {
    let wide = Wide::new(2);
    let dir = Scratch::new().await;
    let (dialer, acceptor) = (PrivateKey::new(), PrivateKey::new());
    let (dialing, dialer_chain) = wide.open(&dir.path().join("dialer.db"), &dialer).await;
    let (accepting, acceptor_chain) = wide.open(&dir.path().join("acceptor.db"), &acceptor).await;
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let (met, met_back) = testing::links(
        near,
        far,
        (&dialing, dialer.clone(), dialer_chain.clone()),
        (&accepting, acceptor.clone(), acceptor_chain.clone()),
    )
    .await;
    drop((met.unwrap(), met_back.unwrap()));
    publish_bookmarks(&[&dialing], &wide, 0..4).await;
    let known_to_the_acceptor = all_tip_statements(&accepting).await.len();
    let (_, items) = wide
        .scopes
        .iter()
        .find(|(name, _)| name == "items")
        .unwrap();
    let sql = buffered(&accepting, *items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    dialing.flush().await.unwrap();
    let (entered, resume) = accepting.pause_flush().await;
    let dialer_locks = dialing.lock_measurements();
    dialer_locks.start();
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let admission = testing::links(
        near,
        far,
        (&dialing, dialer, dialer_chain),
        (&accepting, acceptor.clone(), acceptor_chain),
    );
    tokio::pin!(admission);
    tokio::select! {
        biased;
        _ = &mut admission => panic!("admission finished without waiting for the acceptor's flush"),
        result = entered => result.unwrap(),
    }
    let mut dialer_snapshot_taken = false;
    while !dialer_snapshot_taken {
        tokio::select! {
            biased;
            _ = &mut admission => panic!("admission finished while the acceptor's flush was paused"),
            () = tokio::task::yield_now() => {
                dialer_snapshot_taken = dialer_locks
                    .take()
                    .holders
                    .keys()
                    .any(|(site, _)| site.contains("replica/tips.rs"));
            }
        }
    }
    dialer_locks.stop();
    dialing
        .learn_revocations(&revoking(&wide, acceptor.public_key()))
        .await
        .unwrap();
    resume.send(()).unwrap();
    let (dialed, accepted) = admission.await;
    assert_eq!(
        all_tip_statements(&accepting).await.len(),
        known_to_the_acceptor,
        "a peer revoked after the dialer's snapshot learns none of its differences"
    );
    match dialed {
        Err(Error::Rejected(message)) => assert_eq!(message, crate::network::PEER_REVOKED),
        other => panic!(
            "expected the revoked peer to be refused, got {:?}",
            other.err()
        ),
    }
    assert!(accepted.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn a_revocation_learned_after_the_handshake_still_reaches_the_peer() {
    let wide = Wide::new(2);
    let dir = Scratch::new().await;
    let (dialer, acceptor) = (PrivateKey::new(), PrivateKey::new());
    let (dialing, dialer_chain) = wide.open(&dir.path().join("dialer.db"), &dialer).await;
    let (accepting, acceptor_chain) = wide.open(&dir.path().join("acceptor.db"), &acceptor).await;
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let (dialed, accepted) = testing::links(
        near,
        far,
        (&dialing, dialer, dialer_chain),
        (&accepting, acceptor, acceptor_chain),
    )
    .await;
    let links = testing::greeted((dialed.unwrap(), &dialing), (accepted.unwrap(), &accepting));
    let (near, far) = links.await.unwrap();
    let comparison = near.comparison.clone();
    let (mut client, mut server) = testing::opened(near, far).await.unwrap();
    dialing
        .learn_revocations(&revoking(&wide, PrivateKey::new().public_key()))
        .await
        .unwrap();
    let (served, ()) = tokio::join!(server.serve_to_end(&accepting), async {
        client
            .refresh_revocations_since(&dialing, &comparison)
            .await
            .unwrap();
        client.close().await.unwrap();
    });
    served.unwrap();
    let time = now().unwrap();
    assert_eq!(
        accepting.revocations().await.exchange_digest(time).unwrap(),
        dialing.revocations().await.exchange_digest(time).unwrap()
    );
}
