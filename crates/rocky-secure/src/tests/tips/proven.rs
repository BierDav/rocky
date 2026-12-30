use super::missing_cut::{Lane, after};
use super::*;
use crate::replica::tips::{
    CHECKED_AGAIN_PER_OPENING, HistoryProver, RULES, STATEMENTS_PER_BLOCK, STORED_IDS,
    blocks_signed_by,
};
use crate::sqlite;
use rocky_core::Commitment;
use std::path::PathBuf;

type Blocks = Vec<(String, Vec<u8>)>;

fn raw(path: &Path) -> sqlite::Connection {
    sqlite::Connection::open(path).unwrap()
}

fn blocks(path: &Path) -> Blocks {
    raw(path)
        .rows(
            "SELECT key,value FROM secure_authority_state WHERE key LIKE 'proven-history/%' ORDER BY key",
            (),
        )
        .unwrap()
        .into_iter()
        .map(|row| match row.as_slice() {
            [sqlite::Value::Text(key), sqlite::Value::Blob(value)] => (key.clone(), value.clone()),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn replace_blocks(path: &Path, blocks: &Blocks) {
    let conn = raw(path);
    conn.run_now("DELETE FROM secure_authority_state WHERE key LIKE 'proven-history/%'")
        .unwrap();
    for (key, value) in blocks {
        conn.rows(
            "INSERT INTO secure_authority_state VALUES(?,?,0)",
            vec![
                sqlite::Value::Text(key.clone()),
                sqlite::Value::Blob(value.clone()),
            ],
        )
        .unwrap();
    }
}

fn statement_count(path: &Path) -> usize {
    raw(path)
        .rows("SELECT digest FROM secure_tip_statements", ())
        .unwrap()
        .len()
}

fn statement_ids(path: &Path) -> Vec<Commitment> {
    raw(path)
        .rows(
            "SELECT digest FROM secure_tip_statements ORDER BY digest",
            (),
        )
        .unwrap()
        .iter()
        .map(|row| match row.as_slice() {
            [sqlite::Value::Blob(id)] => Commitment::try_from(id.as_slice()).unwrap(),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn stored_statements(path: &Path) -> Vec<TipStatement> {
    raw(path)
        .rows(
            "SELECT statement FROM secure_tip_statements ORDER BY digest",
            (),
        )
        .unwrap()
        .iter()
        .map(|row| match row.as_slice() {
            [sqlite::Value::Blob(bytes)] => {
                rocky_credentials::decode_bounded(bytes, 256 * 1024).unwrap()
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

fn store_statement(path: &Path, digest: Commitment, bytes: Vec<u8>) {
    raw(path)
        .rows(
            "INSERT OR REPLACE INTO secure_tip_statements(digest,statement) VALUES(?,?)",
            vec![
                sqlite::Value::Blob(digest.to_vec()),
                sqlite::Value::Blob(bytes),
            ],
        )
        .unwrap();
}

fn stored_bytes(path: &Path, digest: Commitment) -> Vec<u8> {
    match raw(path)
        .rows(
            "SELECT statement FROM secure_tip_statements WHERE digest=?",
            [digest.to_vec()],
        )
        .unwrap()
        .as_slice()
    {
        [row] => match row.as_slice() {
            [sqlite::Value::Blob(bytes)] => bytes.clone(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

struct Device {
    f: Fixture,
    dir: Scratch,
    key: PrivateKey,
    path: PathBuf,
    genesis: TipId,
}

impl Device {
    async fn with(f: Fixture, key: PrivateKey, moves: usize) -> Self {
        let dir = Scratch::new().await;
        let path = dir.path().join("history.db");
        let replica = open(&f, &path, &key).await;
        main(&f, &replica).await;
        let genesis = replica.followed_tip().await;
        let device = Self {
            f,
            dir,
            key,
            path,
            genesis,
        };
        replica
            .receive_tip_statements(&device.moves("first", moves))
            .await
            .unwrap();
        replica.close().await;
        device
    }

    async fn new(moves: usize) -> Self {
        Self::with(Fixture::new(), PrivateKey::new(), moves).await
    }

    fn moves(&self, name: &str, count: usize) -> Vec<TipStatement> {
        (0..count)
            .map(|n| bookmark(&self.f, &format!("{name}-{n}"), None, Some(self.genesis)))
            .collect()
    }

    fn prover(&self) -> HistoryProver {
        HistoryProver {
            device: self.key.public_key(),
            publisher: self.f.publisher.public_key(),
            database: self.f.public.domain,
            genesis: self.f.app().definition().hash(),
        }
    }

    async fn try_open(&self) -> Result<(Replica, HistoryCost), Error> {
        HistoryCost::take();
        let config = self.f.config(&self.key, self.f.full(), &[self.f.public]);
        let replica = EncryptedReplica::open(&self.path, self.f.app(), config).await?;
        Ok((replica, HistoryCost::take()))
    }

    async fn reopen(&self) -> Result<HistoryCost, Error> {
        let (replica, cost) = self.try_open().await?;
        replica.close().await;
        Ok(cost)
    }

    fn forged(&self) -> TipStatement {
        let TipStatement::Bookmark(genuine) = bookmark(&self.f, "forged", None, Some(self.genesis))
        else {
            unreachable!()
        };
        TipStatement::Bookmark(
            SignedBookmarkMove::sign(genuine.into_statement(), &PrivateKey::new()).unwrap(),
        )
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_verified_history_is_read_once_and_partly_checked_at_each_opening() {
    let device = Device::new(600).await;
    let stored = blocks(&device.path);
    assert_eq!(stored.len(), 601_usize.div_ceil(STATEMENTS_PER_BLOCK));
    let bytes: usize = stored_statements(&device.path)
        .iter()
        .map(|statement| encode(statement).unwrap().len())
        .sum();
    for _ in 0..2 {
        let cost = device.reopen().await.unwrap();
        assert_eq!(cost.raw_scans, 0);
        assert_eq!(cost.stored_decodes, CHECKED_AGAIN_PER_OPENING);
        assert_eq!(cost.historic_checks, CHECKED_AGAIN_PER_OPENING);
        assert_eq!(cost.blocks_read, stored.len());
        assert_eq!(cost.block_signatures, 1);
        assert!(
            cost.block_bytes < 2 * bytes,
            "{} bytes for {bytes}",
            cost.block_bytes
        );
        assert_eq!(blocks(&device.path), stored);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn another_connection_sees_writes_made_after_a_checked_opening() {
    let device = Device::new(10).await;
    let file = ReplicaFile::check(&device.path).await.unwrap();
    file.installed_tip_schema(
        device.f.public.domain,
        device.f.publisher.public_key(),
        device.key.public_key(),
        None,
    )
    .await
    .unwrap();
    let config = device
        .f
        .config(&device.key, device.f.full(), &[device.f.public]);
    let replica = EncryptedReplica::open_checked(file, device.f.app(), config, None)
        .await
        .unwrap();
    replica
        .receive_tip_statements(&device.moves("second", 5))
        .await
        .unwrap();
    replica.flush().await.unwrap();
    assert_eq!(
        statement_count(&device.path),
        16,
        "the reader's cleanup must leave the owner's write-ahead log in place"
    );
    replica.close().await;
    assert_eq!(statement_count(&device.path), 16);
}

#[cfg(not(target_family = "wasm"))]
fn log_length(path: &Path) -> Option<u64> {
    let mut log = path.as_os_str().to_owned();
    log.push("-wal");
    std::fs::metadata(log).ok().map(|log| log.len())
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn a_reader_that_never_owned_the_file_leaves_the_log_of_the_running_database() {
    for loses_the_opening in [true, false] {
        let device = Device::new(10).await;
        let config = || {
            device
                .f
                .config(&device.key, device.f.full(), &[device.f.public])
        };
        assert_eq!(log_length(&device.path), None);
        let reader = ReplicaFile::check(&device.path).await.unwrap();
        let owner = EncryptedReplica::open(&device.path, device.f.app(), config())
            .await
            .unwrap();
        raw(&device.path)
            .rows("PRAGMA wal_checkpoint(TRUNCATE)", ())
            .unwrap();
        assert_eq!(log_length(&device.path), Some(0));
        if loses_the_opening {
            let refused = EncryptedReplica::open_checked(reader, device.f.app(), config(), None)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(refused.contains("already open"), "{refused}");
        } else {
            drop(reader);
        }
        assert_eq!(log_length(&device.path), Some(0));
        owner
            .receive_tip_statements(&device.moves("second", 5))
            .await
            .unwrap();
        owner.flush().await.unwrap();
        assert_eq!(statement_count(&device.path), 16);
        owner.close().await;
        assert_eq!(statement_count(&device.path), 16);
        assert_eq!(log_length(&device.path), None);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_file_replaced_during_the_opening_is_read_again() {
    let device = Device::new(10).await;
    let older = device.dir.path().join("older.db");
    std::fs::copy(&device.path, &older).unwrap();
    let (replica, _) = device.try_open().await.unwrap();
    replica
        .receive_tip_statements(&device.moves("second", 5))
        .await
        .unwrap();
    replica.close().await;
    let file = ReplicaFile::check(&device.path).await.unwrap();
    file.installed_tip_schema(
        device.f.public.domain,
        device.f.publisher.public_key(),
        device.key.public_key(),
        None,
    )
    .await
    .unwrap();
    std::fs::rename(&older, &device.path).unwrap();
    let config = device
        .f
        .config(&device.key, device.f.full(), &[device.f.public]);
    let replica = EncryptedReplica::open_checked(file, device.f.app(), config, None)
        .await
        .unwrap();
    assert_eq!(statement_count(&device.path), 11);
    assert_eq!(
        replica
            .tip_graph(device.f.public.domain)
            .await
            .unwrap()
            .moves()
            .len(),
        11,
        "the graph comes from the file that is open"
    );
    replica.close().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn unusable_blocks_lead_to_a_full_check_and_new_blocks() {
    let device = Device::new(600).await;
    let intact = blocks(&device.path);
    let last = intact.len() - 1;
    let flipped = |block: usize, at: fn(usize) -> usize| {
        let mut changed = intact.clone();
        let value = &mut changed[block].1;
        let at = at(value.len());
        value[at] ^= 1;
        changed
    };
    let mut cases = vec![
        ("no blocks", Vec::new(), 601),
        ("first missing", intact[1..].to_vec(), 601),
        (
            "middle missing",
            [intact[..1].to_vec(), intact[2..].to_vec()].concat(),
            601,
        ),
        (
            "last missing",
            intact[..last].to_vec(),
            601 - last * STATEMENTS_PER_BLOCK + CHECKED_AGAIN_PER_OPENING,
        ),
        (
            "swapped",
            [
                vec![
                    (intact[0].0.clone(), intact[1].1.clone()),
                    (intact[1].0.clone(), intact[0].1.clone()),
                ],
                intact[2..].to_vec(),
            ]
            .concat(),
            601,
        ),
        (
            "another key",
            [
                intact.clone(),
                vec![("proven-history/zz".into(), intact[last].1.clone())],
            ]
            .concat(),
            601,
        ),
        (
            "too large",
            [
                intact[..last].to_vec(),
                vec![(intact[last].0.clone(), vec![0; 1024 * 1024])],
            ]
            .concat(),
            601,
        ),
        (
            "cut short",
            [
                intact[..last].to_vec(),
                vec![(intact[last].0.clone(), intact[last].1[..100].to_vec())],
            ]
            .concat(),
            601,
        ),
    ];
    for block in [0, last / 2, last] {
        cases.push(("changed start", flipped(block, |_| 0), 601));
        cases.push(("changed id", flipped(block, |len| len / 2), 601));
        cases.push(("changed signature", flipped(block, |len| len - 1), 601));
    }
    for (name, damaged, checks) in cases {
        replace_blocks(&device.path, &damaged);
        let cost = device.reopen().await.unwrap();
        assert_eq!(cost.historic_checks, checks, "{name}");
        assert_eq!(cost.raw_scans, usize::from(checks == 601), "{name}");
        let cost = device.reopen().await.unwrap();
        assert_eq!(cost.historic_checks, CHECKED_AGAIN_PER_OPENING, "{name}");
        assert_eq!(blocks(&device.path).len(), intact.len(), "{name}");
    }
    raw(&device.path)
        .run_now("UPDATE secure_authority_state SET value='text' WHERE key LIKE 'proven-history/%'")
        .unwrap();
    assert_eq!(device.reopen().await.unwrap().historic_checks, 601);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn blocks_of_another_device_or_database_are_not_trusted() {
    let device = Device::new(100).await;
    let twin = Device::with(
        Fixture::with_publisher(device.f.publisher.clone()),
        PrivateKey::new(),
        100,
    )
    .await;
    let other = Device::with(Fixture::new(), device.key.clone(), 100).await;
    for foreign in [&twin, &other] {
        replace_blocks(&device.path, &blocks(&foreign.path));
        assert_eq!(device.reopen().await.unwrap().historic_checks, 101);
        assert_eq!(
            device.reopen().await.unwrap().historic_checks,
            CHECKED_AGAIN_PER_OPENING
        );
    }
}

const RECORDED_RULES: [(u32, &str); 1] = [(
    1,
    "ecb56a94197402e3dd83912ff9798f5733ecd6bee4f83d01a6487dd98d41a7bd",
)];

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn changed_checks_of_a_stored_history_need_a_new_number() {
    let sources = [
        include_str!("../../replica/tips.rs"),
        include_str!("../../replica/tips/opening.rs"),
    ];
    rocky_credentials::testing::SourceRules {
        functions: &sources,
        constants: &[
            sources[0],
            sources[1],
            include_str!("../../replica.rs"),
            include_str!("../../lib.rs"),
        ],
        entry_points: &["verify_history", "check_store", "read_row"],
        needed: &["verify", "record"],
    }
    .check_recorded(&RECORDED_RULES);
}

const RECORDED_FORMAT: [(u32, &str); 1] = [(
    1,
    "fb1c995c8c2708f04eaa3ad90acbd31d8a222f96df1497367f3062078b14dd1e",
)];

fn fixed_blocks() -> Blocks {
    let [owner, member, device] = [1, 2, 3].map(|byte| PrivateKey::from_bytes(&[byte; 32]));
    let scope = rocky_core::Scope {
        mesh: rocky_core::MeshId([4; 16]),
        app: rocky_core::AppId([5; 16]),
        domain: rocky_core::DomainId([6; 16]),
    };
    let database = rocky_credentials::DatabaseContext {
        publisher: owner.public_key(),
        scope,
    };
    let chain = CredentialChain(vec![
        Authority::owner_in(&owner, database)
            .unwrap()
            .issue_trusted(member.public_key(), scope, 1_800_000_000)
            .unwrap(),
    ]);
    let node = chain.clone().certify(&member, &member).unwrap();
    let genesis = rocky_credentials::genesis_tip([7; 32]);
    let seal = SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope,
            tip: genesis,
            advances: vec![AuthorMark {
                author: rocky_core::WriterId::from_bytes([8; 32]),
                sequence: 9,
            }],
            abandoned: Vec::new(),
            action: SealAction::Close,
        },
        &owner,
    )
    .unwrap();
    let opening = SignedTipOpening::sign(
        TipOpeningStatement {
            format: TIP_OPENING_FORMAT,
            scope,
            schema: [10; 32],
            seal: seal.id().unwrap(),
        },
        &owner,
    )
    .unwrap();
    let record = rocky_credentials::SignedCheckpointRecord::sign(
        rocky_credentials::CheckpointRecordStatement {
            format: rocky_credentials::CHECKPOINT_RECORD_FORMAT,
            scope,
            seal: seal.id().unwrap(),
            table: rocky_core::ResourceScope {
                domain: scope,
                encryption: [11; 32],
                table: [14; 32],
            },
            checkpoint: [12; 32],
            signer: owner.public_key(),
            rows: 13,
        },
        &owner,
    )
    .unwrap();
    let movement = SignedBookmarkMove::endorse_linked(
        BookmarkMoveStatement {
            format: BOOKMARK_MOVE_FORMAT,
            scope,
            name: "main".into(),
            from: None,
            to: Some(genesis),
        },
        rocky_credentials::Signer::node(&member, &node).unwrap(),
        &chain,
        Some(rocky_credentials::ChainLink::first(member.public_key())),
    )
    .unwrap();
    blocks_signed_by(
        &device,
        HistoryProver {
            device: device.public_key(),
            publisher: owner.public_key(),
            database: scope,
            genesis: [7; 32],
        },
        &[
            TipStatement::Seal(seal),
            TipStatement::Opening(opening),
            TipStatement::Checkpoint(Box::new(record)),
            TipStatement::Bookmark(movement),
        ],
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_changed_block_format_needs_a_new_number() {
    let blocks = fixed_blocks();
    assert_eq!(blocks, fixed_blocks());
    let current: String = rocky_core::commitment("rocky.history-format", &encode(&blocks).unwrap())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        RECORDED_FORMAT.last(),
        Some(&(rocky_credentials::HISTORY_RULES, current.as_str())),
        "the bytes of a signed block changed: raise HISTORY_RULES, so that no device reads its earlier blocks as proof, and record the new number with {current}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn other_verification_rules_check_the_whole_history_again() {
    let device = Device::new(100).await;
    for rules in [
        rocky_credentials::HISTORY_RULES + 1,
        rocky_credentials::HISTORY_RULES,
    ] {
        RULES.set(rules);
        assert_eq!(device.reopen().await.unwrap().historic_checks, 101);
        assert_eq!(
            device.reopen().await.unwrap().historic_checks,
            CHECKED_AGAIN_PER_OPENING
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_forged_statement_with_forged_blocks_is_refused() {
    let device = Device::new(100).await;
    let genuine = blocks(&device.path);
    let checked_again = statement_ids(&device.path)[..CHECKED_AGAIN_PER_OPENING].to_vec();
    let forged = std::iter::repeat_with(|| device.forged())
        .find(|forged| forged.id().unwrap() > *checked_again.last().unwrap())
        .unwrap();
    let id = forged.id().unwrap();
    store_statement(&device.path, id, encode(&forged).unwrap());
    let statements = stored_statements(&device.path);
    let thief = PrivateKey::new();
    let own_name = HistoryProver {
        device: thief.public_key(),
        ..device.prover()
    };
    for blocks in [
        genuine,
        Vec::new(),
        blocks_signed_by(&thief, device.prover(), &statements),
        blocks_signed_by(&thief, own_name, &statements),
    ] {
        replace_blocks(&device.path, &blocks);
        assert!(matches!(device.reopen().await, Err(Error::Rejected(_))));
    }
    replace_blocks(
        &device.path,
        &blocks_signed_by(&device.key, device.prover(), &statements),
    );
    assert!(
        device.reopen().await.is_ok(),
        "only the block's signature decides here, the check in turn has not reached the forgery"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn own_blocks_made_for_another_database_are_not_trusted() {
    let device = Device::new(100).await;
    let statements = stored_statements(&device.path);
    let prover = device.prover();
    let another_scope = rocky_core::Scope {
        domain: rocky_core::DomainId([77; 16]),
        ..prover.database
    };
    for (another, checks) in [
        (
            HistoryProver {
                publisher: PrivateKey::new().public_key(),
                ..prover
            },
            101,
        ),
        (
            HistoryProver {
                database: another_scope,
                ..prover
            },
            101,
        ),
        (
            HistoryProver {
                genesis: [77; 32],
                ..prover
            },
            101,
        ),
        (prover, CHECKED_AGAIN_PER_OPENING),
    ] {
        replace_blocks(
            &device.path,
            &blocks_signed_by(&device.key, another, &statements),
        );
        assert_eq!(device.reopen().await.unwrap().historic_checks, checks);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_statement_accepted_by_mistake_is_found_within_one_round_of_openings() {
    let device = Device::new(300).await;
    let last_of_the_first_turn = statement_ids(&device.path)[CHECKED_AGAIN_PER_OPENING];
    let forged = std::iter::repeat_with(|| device.forged())
        .find(|forged| forged.id().unwrap() > last_of_the_first_turn)
        .unwrap();
    store_statement(&device.path, forged.id().unwrap(), encode(&forged).unwrap());
    let mut statements = vec![forged];
    statements.extend(device.moves("first", 300));
    replace_blocks(
        &device.path,
        &blocks_signed_by(&device.key, device.prover(), &statements),
    );
    raw(&device.path)
        .run_now("DELETE FROM secure_authority_state WHERE key='proven-history-turn'")
        .unwrap();
    device.reopen().await.unwrap();
    let round = statement_count(&device.path).div_ceil(CHECKED_AGAIN_PER_OPENING);
    for _ in 1..round {
        if let Err(error) = device.reopen().await {
            assert!(matches!(error, Error::Rejected(_)));
            return;
        }
    }
    panic!("{round} openings checked every statement except the forged one");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_proven_id_never_vouches_for_other_bytes() {
    let device = Device::new(100).await;
    let moves = device.moves("first", 100);
    let id = moves[7].id().unwrap();
    let genuine = encode(&moves[7]).unwrap();
    let mut another_signature = genuine.clone();
    *another_signature.last_mut().unwrap() ^= 1;
    let changed: TipStatement =
        rocky_credentials::decode_bounded(&another_signature, 64 * 1024).unwrap();
    assert_ne!(changed.id().unwrap(), id);
    let round = 101_usize.div_ceil(CHECKED_AGAIN_PER_OPENING);
    for bytes in [
        encode(&moves[8]).unwrap(),
        another_signature.clone(),
        vec![0; genuine.len()],
        Vec::new(),
        vec![0; 1024 * 1024],
    ] {
        store_statement(&device.path, id, bytes);
        for _ in 0..round {
            let (replica, cost) = device.try_open().await.unwrap();
            assert_eq!(cost.historic_checks, CHECKED_AGAIN_PER_OPENING);
            let graph = replica.tip_graph(device.f.public.domain).await.unwrap();
            assert!(graph.moves().iter().any(|held| held.id().unwrap() == id
                && encode(&TipStatement::Bookmark(held.clone())).unwrap() == genuine));
            replica.close().await;
        }
        assert_eq!(stored_bytes(&device.path, id), genuine);
    }
    raw(&device.path)
        .rows(
            "DELETE FROM secure_tip_statements WHERE digest=?",
            [id.to_vec()],
        )
        .unwrap();
    store_statement(&device.path, changed.id().unwrap(), another_signature);
    assert!(matches!(device.reopen().await, Err(Error::Rejected(_))));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_damaged_statement_is_restored_from_blocks_with_older_rules() {
    let device = Device::new(100).await;
    let moves = device.moves("first", 100);
    let id = moves[7].id().unwrap();
    store_statement(&device.path, id, vec![0; 9]);
    RULES.set(rocky_credentials::HISTORY_RULES + 1);
    assert_eq!(device.reopen().await.unwrap().historic_checks, 101);
    assert_eq!(stored_bytes(&device.path, id), encode(&moves[7]).unwrap());
    assert_eq!(
        device.reopen().await.unwrap().historic_checks,
        CHECKED_AGAIN_PER_OPENING
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_damaged_statement_without_a_genuine_copy_is_refused() {
    let device = Device::new(100).await;
    let moves = device.moves("first", 100);
    let id = moves[7].id().unwrap();
    let mut flipped = blocks(&device.path);
    *flipped[0].1.last_mut().unwrap() ^= 1;
    for (bytes, unusable) in [
        (vec![0; 9], Vec::new()),
        (encode(&moves[8]).unwrap(), Vec::new()),
        (encode(&moves[8]).unwrap(), flipped),
    ] {
        store_statement(&device.path, id, bytes.clone());
        replace_blocks(&device.path, &unusable);
        for _ in 0..2 {
            assert!(device.reopen().await.is_err());
        }
        assert_eq!(stored_bytes(&device.path, id), bytes);
        assert_eq!(blocks(&device.path), unusable);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failed_opening_keeps_the_damaged_statement_for_the_next_one() {
    let device = Device::new(10).await;
    let moves = device.moves("first", 10);
    let id = moves[7].id().unwrap();
    store_statement(&device.path, id, vec![0; 9]);
    raw(&device.path)
        .run_now("CREATE TRIGGER refuse BEFORE UPDATE ON secure_tip_statements BEGIN SELECT RAISE(ABORT,'refused'); END")
        .unwrap();
    assert!(device.reopen().await.is_err());
    assert_eq!(stored_bytes(&device.path, id), vec![0; 9]);
    raw(&device.path).run_now("DROP TRIGGER refuse").unwrap();
    device.reopen().await.unwrap();
    assert_eq!(stored_bytes(&device.path, id), encode(&moves[7]).unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_history_read_from_blocks_keeps_every_signed_byte() {
    use crate::replica::tips::TipRecord;
    let device = Device::new(300).await;
    let f = &device.f;
    let admin = Lane::new(f);
    let (replica, _) = device.try_open().await.unwrap();
    replica
        .receive_tip_statements(&admin.moves_after(f, "lane", device.genesis, 70, admin.first()))
        .await
        .unwrap();
    let sealed = advance(f, &replica).await;
    let TipStatement::Seal(seal) = &sealed[0] else {
        panic!("{sealed:?}")
    };
    replica
        .receive_tip_statements(&branch(f, seal).1)
        .await
        .unwrap();
    let listing = rocky_credentials::SignedCheckpointRecord::sign(
        rocky_credentials::CheckpointRecordStatement {
            format: rocky_credentials::CHECKPOINT_RECORD_FORMAT,
            scope: f.public.domain,
            seal: seal.id().unwrap(),
            table: f.public,
            checkpoint: [7; 32],
            signer: f.publisher.public_key(),
            rows: 3,
        },
        &f.publisher,
    )
    .unwrap();
    replica
        .receive_tip_statements(&[TipStatement::Checkpoint(Box::new(listing))])
        .await
        .unwrap();
    replica.close().await;
    let stored = stored_statements(&device.path);
    let bytes = |statements: &[TipStatement]| {
        statements
            .iter()
            .map(|statement| {
                let bytes = encode(statement).unwrap();
                let fresh: TipStatement =
                    rocky_credentials::decode_bounded(&bytes, 256 * 1024).unwrap();
                assert_eq!(fresh.id().unwrap(), statement.id().unwrap());
                bytes
            })
            .collect::<Vec<_>>()
    };
    for _ in 0..2 {
        let (replica, cost) = device.try_open().await.unwrap();
        assert_eq!(cost.stored_decodes, CHECKED_AGAIN_PER_OPENING);
        let graph = replica.tip_graph(f.public.domain).await.unwrap();
        assert_eq!(graph.openings().len(), 1);
        assert_eq!(graph.checkpoints().len(), 1);
        let mut held: Vec<_> = TipRecord::all(&graph).map(TipRecord::statement).collect();
        held.sort_by_key(|statement| statement.id().unwrap());
        assert_eq!(bytes(&held), bytes(&stored));
        replica.close().await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn listing_the_stored_ids_reads_no_statement() {
    let device = Device::new(10).await;
    let plan = raw(&device.path)
        .rows(&format!("EXPLAIN QUERY PLAN {STORED_IDS}"), ())
        .unwrap();
    assert!(
        format!("{plan:?}").contains("COVERING INDEX secure_listed_tips"),
        "{plan:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_statement_missing_from_the_table_leads_to_a_full_check() {
    let device = Device::new(100).await;
    let lost = device.moves("first", 100)[7].id().unwrap();
    raw(&device.path)
        .rows(
            "DELETE FROM secure_tip_statements WHERE digest=?",
            [lost.to_vec()],
        )
        .unwrap();
    let (replica, cost) = device.try_open().await.unwrap();
    assert_eq!(cost.historic_checks, 100);
    let graph = replica.tip_graph(device.f.public.domain).await.unwrap();
    assert_eq!(graph.bookmark("first-7").unwrap(), None);
    replica.close().await;
    assert_eq!(
        device.reopen().await.unwrap().historic_checks,
        CHECKED_AGAIN_PER_OPENING
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn statements_missing_in_older_blocks_are_checked_and_added() {
    let device = Device::new(100).await;
    let older = blocks(&device.path);
    let (replica, _) = device.try_open().await.unwrap();
    replica
        .receive_tip_statements(&device.moves("second", 40))
        .await
        .unwrap();
    replica.close().await;
    replace_blocks(&device.path, &older);
    let cost = device.reopen().await.unwrap();
    assert_eq!(cost.historic_checks, CHECKED_AGAIN_PER_OPENING + 40);
    let cost = device.reopen().await.unwrap();
    assert_eq!(cost.historic_checks, CHECKED_AGAIN_PER_OPENING);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failure_at_any_block_keeps_neither_statements_nor_blocks() {
    let device = Device::new(100).await;
    let before = blocks(&device.path);
    let batch = device.moves("second", 600);
    for block in [1, 5, 10] {
        let (replica, _) = device.try_open().await.unwrap();
        replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn
            .execute(
                format!("CREATE TEMP TRIGGER stop BEFORE INSERT ON secure_authority_state WHEN NEW.key='proven-history/{block:016x}' BEGIN SELECT RAISE(ABORT,'stopped'); END"),
                (),
            )
            .await
            .unwrap();
        assert!(replica.receive_tip_statements(&batch).await.is_err());
        replica.close().await;
        assert_eq!(statement_count(&device.path), 101);
        assert_eq!(blocks(&device.path), before);
    }
    let (replica, _) = device.try_open().await.unwrap();
    replica.fail_publication_after(3).await;
    assert!(replica.receive_tip_statements(&batch).await.is_err());
    assert_eq!(replica.receive_tip_statements(&batch).await.unwrap(), 600);
    replica.close().await;
    assert_eq!(
        blocks(&device.path).len(),
        701_usize.div_ceil(STATEMENTS_PER_BLOCK)
    );
    assert_eq!(
        device.reopen().await.unwrap().historic_checks,
        CHECKED_AGAIN_PER_OPENING
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_first_opening_stopped_at_any_block_starts_over() {
    let device = Device::new(600).await;
    replace_blocks(&device.path, &Vec::new());
    for block in [0, 4, 9] {
        raw(&device.path)
            .run_now(&format!("CREATE TRIGGER stop BEFORE INSERT ON secure_authority_state WHEN NEW.key='proven-history/{block:016x}' BEGIN SELECT RAISE(ABORT,'stopped'); END"))
            .unwrap();
        assert!(device.reopen().await.is_err());
        assert!(blocks(&device.path).is_empty());
        raw(&device.path).run_now("DROP TRIGGER stop").unwrap();
    }
    assert_eq!(device.reopen().await.unwrap().historic_checks, 601);
    assert_eq!(
        device.reopen().await.unwrap().historic_checks,
        CHECKED_AGAIN_PER_OPENING
    );
}

async fn answers(device: &Device, replica: &Replica) -> String {
    let domain = device.f.public.domain;
    let graph = replica.tip_graph(domain).await.unwrap();
    let path = graph.bookmark_path("main").unwrap();
    let mut described = format!(
        "tip {:?}\npath {path:?}\nrevoked {:?}\npast cut {:?}\nequivocations {:?}\n",
        replica.followed_tip().await,
        graph.revoked(),
        graph.past_cut,
        graph.equivocations,
    );
    for (tip, _) in &path {
        described += &format!("schema {:?}\n", graph.schema(*tip).ok());
        if let Some(seal) = graph.seal(*tip).unwrap() {
            described += &format!(
                "marks {:?} {:?}\n",
                graph.seal_frontier(seal).unwrap(),
                graph.abandoned_writes(seal).unwrap()
            );
        }
    }
    described
        + &format!(
            "rows {:?}\nheld {:?}\nblockers {:?}\ncompaction {:?}\nstatements {:?}",
            replica.snapshot(device.f.public).await.unwrap().rows,
            replica.held_changes().await.unwrap(),
            replica.blockers().await.unwrap(),
            replica.compaction_status(domain).await.unwrap(),
            graph,
        )
}

async fn check_same_answers_without_blocks(device: &Device, step: usize) {
    let statements = statement_count(&device.path);
    let mut described = Vec::new();
    for with_blocks in [true, false] {
        let path = device.dir.path().join(format!("{step}-{with_blocks}.db"));
        rocky_platform::fs::copy(&device.path, &path).unwrap();
        if !with_blocks {
            replace_blocks(&path, &Vec::new());
        }
        HistoryCost::take();
        let replica = open(&device.f, &path, &device.key).await;
        let checks = HistoryCost::take().historic_checks;
        let expected = match with_blocks {
            true => CHECKED_AGAIN_PER_OPENING,
            false => statements,
        };
        assert_eq!(checks, expected);
        described.push(answers(device, &replica).await);
        replica.close().await;
    }
    assert_eq!(described[0], described[1], "step {step}");
}

struct Admin {
    lane: Lane,
    last: Option<TipStatement>,
    withheld: Vec<TipStatement>,
    removed: bool,
}

async fn random_history(seed: u32) -> [usize; 3] {
    let device = Device::new(150).await;
    let f = &device.f;
    let mut random = seed;
    let mut draw = |below: u32| {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (random >> 16) % below
    };
    let mut admins: Vec<Admin> = Vec::new();
    let mut seen = [0; 3];
    let (mut replica, _) = device.try_open().await.unwrap();
    for step in 0..32 {
        let genesis = device.genesis;
        match draw(8) {
            0 => {
                insert(f, &replica, step as u8 + 1, "row").await;
            }
            1 => {
                advance(f, &replica).await;
            }
            2 => {
                let winning = seal(f, &replica).await;
                let losing = line_authors::issuer_endorsed(f, winning.statement.clone());
                replica
                    .receive_tip_statements(&line_authors::moved_to(f, &losing))
                    .await
                    .unwrap();
                insert(f, &replica, step as u8 + 1, "on a lost seal").await;
                replica
                    .receive_tip_statements(&line_authors::moved_to(f, &winning))
                    .await
                    .unwrap();
                seen[0] += 1;
            }
            3 => admins.push(Admin {
                lane: Lane::new(f),
                last: None,
                withheld: Vec::new(),
                removed: false,
            }),
            4 | 5 => {
                let count = 1 + draw(4) as usize;
                let kept_back = draw(3) as usize;
                let which = draw(admins.len().max(1) as u32) as usize;
                if let Some(admin) = admins.get_mut(which).filter(|admin| !admin.removed) {
                    let link = admin.last.as_ref().map_or(admin.lane.first(), after);
                    let mut moves =
                        admin
                            .lane
                            .moves_after(f, &format!("lane-{step}"), genesis, count, link);
                    if draw(2) == 0 && admin.withheld.is_empty() {
                        moves = admin.lane.seal_and_follow(f, &replica, link).await.into();
                    }
                    admin.last = moves.last().cloned();
                    let mut arriving = std::mem::take(&mut admin.withheld);
                    arriving.append(&mut moves);
                    admin.withheld = arriving.split_off(arriving.len().saturating_sub(kept_back));
                    replica.receive_tip_statements(&arriving).await.unwrap();
                }
            }
            6 => {
                if let Some(admin) = admins
                    .iter_mut()
                    .find(|admin| !admin.removed && admin.last.is_some())
                {
                    let removal = admin.lane.cut(f, admin.last.as_ref().unwrap());
                    replica.learn_revocations(&removal).await.unwrap();
                    admin.removed = true;
                    seen[1] += 1;
                    seen[2] += usize::from(!admin.withheld.is_empty());
                }
            }
            _ => {
                for admin in &mut admins {
                    let arriving = std::mem::take(&mut admin.withheld);
                    replica.receive_tip_statements(&arriving).await.unwrap();
                }
            }
        }
        if step % 8 == 7 {
            replica.close().await;
            check_same_answers_without_blocks(&device, step).await;
            (replica, _) = device.try_open().await.unwrap();
        }
    }
    replica.close().await;
    check_same_answers_without_blocks(&device, 32).await;
    seen
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn random_histories_answer_the_same_with_and_without_blocks() {
    let mut seen = [0; 3];
    for seed in 1..=6 {
        for (total, count) in seen.iter_mut().zip(random_history(seed).await) {
            *total += count;
        }
    }
    let [lost_seals, removals, removals_before_their_lane] = seen;
    println!(
        "proven random lost={lost_seals} removals={removals} early={removals_before_their_lane}"
    );
    assert!(lost_seals > 0 && removals > 0 && removals_before_their_lane > 0);
}
