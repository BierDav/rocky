use super::*;
use rocky_core::SqlValue;

struct Writer {
    fixture: Fixture,
    replica: EncryptedReplica<Employees>,
    next: u8,
    _dir: Scratch,
}
impl Writer {
    async fn open(grants: impl FnOnce(&Fixture) -> Vec<ResourceGrant>) -> (Self, PrivateKey) {
        let fixture = Fixture::new();
        let dir = Scratch::new().await;
        let node = PrivateKey::new();
        let config = fixture.config(&node, grants(&fixture), &[fixture.public, fixture.private]);
        let replica = EncryptedReplica::open(dir.path().join("writer.db"), fixture.app(), config)
            .await
            .unwrap();
        (
            Self {
                fixture,
                replica,
                next: 1,
                _dir: dir,
            },
            node,
        )
    }
    async fn insert(&mut self, scope: ResourceScope) -> Result<(), Error> {
        let row = self.next;
        self.next += 1;
        self.replica
            .author(
                [row; 32],
                vec![change(
                    scope,
                    row,
                    None,
                    Some(if scope == self.fixture.private {
                        self.fixture.app().salary("100")
                    } else {
                        self.fixture.app().name("One")
                    }),
                )],
                vec![],
            )
            .await
            .map(drop)
    }
    fn app(&self) -> rocky_core::AppId {
        self.fixture.app().definition().app
    }
    async fn admission_columns(&self) -> Vec<SqlValue> {
        crate::storage::rows(
            &self
                .replica
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .conn,
            "SELECT context,signature,head,head_signature FROM secure_admission_context WHERE id=1",
        )
        .await
        .unwrap()
        .remove(0)
    }
    async fn store_admission_columns(&self, columns: &[SqlValue]) {
        let blobs: Vec<Vec<u8>> = columns
            .iter()
            .map(|column| match column {
                SqlValue::Blob(bytes) => bytes.clone(),
                other => panic!("an admission column is a blob, not {other:?}"),
            })
            .collect();
        let [context, signature, head, head_signature]: [Vec<u8>; 4] = blobs.try_into().unwrap();
        self.replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn
            .execute(
                "UPDATE secure_admission_context SET context=?,signature=?,head=?,head_signature=? WHERE id=1",
                [context, signature, head, head_signature],
            )
            .await
            .unwrap();
    }
}
fn public_without_insert(fixture: &Fixture) -> Vec<ResourceGrant> {
    let mut grants = fixture.full();
    for grant in &mut grants {
        if grant.scope == fixture.public {
            grant.rights.remove(&Right::Insert);
        }
    }
    grants
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_revocation_refuses_the_next_write_after_the_chain_was_decoded_and_verified() {
    let (mut writer, _) = Writer::open(Fixture::full).await;
    let root = writer
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .credentials
        .0[0]
        .id()
        .unwrap();
    for _ in 0..3 {
        writer.insert(writer.fixture.public).await.unwrap();
    }
    let unrelated = revoking(
        &writer.fixture.publisher,
        writer.app(),
        &[PrivateKey::new().public_key()],
        &[],
    );
    writer.replica.learn_revocations(&unrelated).await.unwrap();
    writer.insert(writer.fixture.public).await.unwrap();
    let ended = revoking(&writer.fixture.publisher, writer.app(), &[], &[root]);
    writer.replica.learn_revocations(&ended).await.unwrap();
    assert!(
        writer.insert(writer.fixture.public).await.is_err(),
        "the write right after the revocation is refused"
    );
    assert!(writer.insert(writer.fixture.private).await.is_err());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_renewed_chain_grants_and_withdraws_writes_at_once() {
    let (mut writer, node) = Writer::open(public_without_insert).await;
    writer.insert(writer.fixture.private).await.unwrap();
    assert!(writer.insert(writer.fixture.public).await.is_err());
    let full = writer.fixture.credentials(&node, writer.fixture.full());
    writer.replica.renew_credentials(full).await.unwrap();
    writer.insert(writer.fixture.public).await.unwrap();
    let narrowed = writer
        .fixture
        .credentials(&node, public_without_insert(&writer.fixture));
    writer.replica.renew_credentials(narrowed).await.unwrap();
    assert!(
        writer.insert(writer.fixture.public).await.is_err(),
        "a withdrawn grant refuses the next write"
    );
    writer.insert(writer.fixture.private).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rotated_identity_is_judged_by_its_own_chain_and_revocation() {
    let (mut writer, node) = Writer::open(Fixture::full).await;
    writer.insert(writer.fixture.public).await.unwrap();
    let old_identity = identity_of(&node).public_key();
    let rotated = PrivateKey::new();
    let chain = writer.fixture.chain_under(
        &node,
        writer.fixture.full(),
        &writer.fixture.publisher,
        &rotated,
        lifetime(),
    );
    writer.replica.renew_credentials(chain).await.unwrap();
    writer.insert(writer.fixture.public).await.unwrap();
    let old_revoked = revoking(
        &writer.fixture.publisher,
        writer.app(),
        &[old_identity],
        &[],
    );
    writer
        .replica
        .learn_revocations(&old_revoked)
        .await
        .unwrap();
    writer.insert(writer.fixture.public).await.unwrap();
    let rotated_revoked = revoking(
        &writer.fixture.publisher,
        writer.app(),
        &[rotated.public_key()],
        &[],
    );
    writer
        .replica
        .learn_revocations(&rotated_revoked)
        .await
        .unwrap();
    assert!(writer.insert(writer.fixture.public).await.is_err());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn admission_evidence_changed_after_its_signatures_verified_is_refused() {
    let (mut writer, _) = Writer::open(Fixture::full).await;
    for _ in 0..2 {
        writer.insert(writer.fixture.public).await.unwrap();
    }
    let genuine = writer.admission_columns().await;
    for column in 0..genuine.len() {
        let mut tampered = genuine.clone();
        let SqlValue::Blob(bytes) = &mut tampered[column] else {
            panic!("an admission column is a blob");
        };
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        writer.store_admission_columns(&tampered).await;
        assert!(
            matches!(
                writer.insert(writer.fixture.public).await,
                Err(Error::Corrupt(_))
            ),
            "admission column {column} changed after it verified"
        );
        assert_eq!(
            writer.admission_columns().await,
            tampered,
            "the refused write rolled back"
        );
        writer.store_admission_columns(&genuine).await;
    }
    writer.insert(writer.fixture.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_commit_verifies_no_admission_signature_this_node_just_signed() {
    use rocky_credentials::testing::signature_verifications_on_this_thread;
    let (mut writer, _) = Writer::open(Fixture::full).await;
    for _ in 0..2 {
        writer.insert(writer.fixture.public).await.unwrap();
    }
    let context = writer.admission_columns().await;
    let before = signature_verifications_on_this_thread();
    for _ in 0..3 {
        writer.insert(writer.fixture.public).await.unwrap();
    }
    assert_eq!(
        signature_verifications_on_this_thread(),
        before,
        "a commit trusts the admission head it signed itself"
    );
    let after = writer.admission_columns().await;
    assert_eq!(
        after[..2],
        context[..2],
        "a commit keeps the signed context as stored"
    );
    assert_ne!(after[2..], context[2..], "a commit signs a new head");
    for column in 2..4 {
        let mut tampered = after.clone();
        let SqlValue::Blob(bytes) = &mut tampered[column] else {
            panic!("an admission column is a blob");
        };
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        writer.store_admission_columns(&tampered).await;
        assert!(
            matches!(
                writer.insert(writer.fixture.public).await,
                Err(Error::Corrupt(_))
            ),
            "a stored head unlike the one this node signed is refused, column {column}"
        );
    }
    writer.store_admission_columns(&after).await;
    writer.insert(writer.fixture.public).await.unwrap();
}
