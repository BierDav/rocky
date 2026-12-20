use crate::common::{self, Device, Failure};
use rocky_sdk::{
    Access, Configuration, Enrollment, ErrorKind, IdentityKey, Installation, JoinError, Network,
    PersonId, transport::memory::Hub,
};
use std::{path::Path, sync::Arc};

fn network(hub: &Arc<Hub>, name: &str) -> Network {
    Network::Owned(hub.connector(name))
}

fn client(path: &Path, hub: &Arc<Hub>, person: &Arc<IdentityKey>) -> Configuration {
    common::configuration(
        path,
        common::parsed_schema(),
        None,
        Some(person.clone()),
        Some(network(hub, &path.to_string_lossy())),
    )
}

async fn enroll(owner: &Device, person: &Arc<IdentityKey>) -> Result<Enrollment, Failure> {
    Ok(owner
        .database
        .enroll(Installation::new(PersonId::of(&**person)?, Access::Full).label("worker"))
        .await?)
}

fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for item in std::fs::read_dir(from)? {
        let item = item?;
        let path = to.join(item.file_name());
        if item.file_type()?.is_dir() {
            copy(&item.path(), &path)?;
        } else {
            std::fs::copy(item.path(), path)?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_keeps_the_device_and_a_wipe_keeps_the_person() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(&dir.path().join("owner"), Some(network(&hub, "owner"))).await?;
    owner.add(1, "first").await;
    let person = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &person).await?;
    let text = grant.to_string();
    assert!(!format!("{grant:?}").contains(text.trim_start_matches("rocky://enrollment/")));
    let parsed = text.parse::<Enrollment>()?;
    assert_eq!(parsed.id(), grant.id());
    assert_eq!(
        parsed.id().to_string().parse::<rocky_sdk::EnrollmentId>()?,
        grant.id()
    );
    assert!("aabb".parse::<rocky_sdk::EnrollmentId>().is_err());
    let path = dir.path().join("worker");
    let config = client(&path, &hub, &person);
    let worker = Device::new(config.open_managed(&parsed).await?)?;
    assert_eq!(worker.titles().await, ["first"]);
    let first = worker.database.me().await?;
    assert_eq!(first.person, grant.person());
    assert!(matches!(
        config
            .open_managed(&grant)
            .await
            .err()
            .map(|e| e.kind().clone()),
        Some(ErrorKind::Busy)
    ));
    worker.add(2, "second").await;
    worker.database.sync_now().await?;
    worker.close().await;
    let reopened = config.open_managed(&grant).await?;
    assert_eq!(reopened.me().await?.device, first.device);
    reopened.close().await?;
    std::fs::remove_dir_all(&path)?;
    let rebuilt = Device::new(config.open_managed(&grant).await?)?;
    let current = rebuilt.database.me().await?;
    assert_eq!(current.person, first.person);
    assert_ne!(current.device, first.device);
    assert_eq!(rebuilt.titles().await, ["first", "second"]);
    rebuilt.add(3, "third").await;
    rebuilt.database.sync_now().await?;
    assert_eq!(owner.titles().await, ["first", "second", "third"]);
    rebuilt.close().await;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_directory_copy_cannot_resume_an_already_used_generation() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner_path = dir.path().join("owner");
    let owner = Device::create(&owner_path, Some(network(&hub, "owner"))).await?;
    let person = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &person).await?;
    let original = dir.path().join("original");
    let restored = dir.path().join("restored");
    let config = client(&original, &hub, &person);
    let first = config.open_managed(&grant).await?;
    let device = first.me().await?.device;
    first.close().await?;
    copy(&original, &restored)?;
    let active = Device::new(config.open_managed(&grant).await?)?;
    active.add(1, "after backup").await;
    active.database.sync_now().await?;
    active.close().await;
    owner.close().await;
    let owner = Device::open(&owner_path, Some(network(&hub, "owner"))).await?;
    let replacement = Device::new(
        client(&restored, &hub, &person)
            .open_managed(&grant)
            .await?,
    )?;
    assert_ne!(replacement.database.me().await?.device, device);
    assert_eq!(replacement.titles().await, ["after backup"]);
    assert!(
        replacement
            .database
            .previous_replica()
            .is_some_and(|path| path.join("rocky.sqlite").is_file())
    );
    assert_eq!(
        std::fs::read_dir(&restored)?
            .flatten()
            .filter(|e| e.path().is_dir())
            .count(),
        2
    );
    replacement.close().await;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn incorrect_identity_and_revoked_grants_fail_closed() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(&dir.path().join("owner"), Some(network(&hub, "owner"))).await?;
    let person = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &person).await?;
    let path = dir.path().join("member");
    let wrong = client(&path, &hub, &Arc::new(IdentityKey::generate()));
    assert_eq!(
        wrong
            .open_managed(&grant)
            .await
            .err()
            .ok_or("accepted another signer")?
            .kind(),
        &ErrorKind::Join(JoinError::OtherIdentity)
    );
    assert!(!path.exists());
    let config = client(&path, &hub, &person);
    config.open_managed(&grant).await?.close().await?;
    let selector = std::fs::read(path.join("rocky.managed"))?;
    owner.database.revoke_enrollment(grant.id()).await?;
    owner.database.revoke_enrollment(grant.id()).await?;
    assert_eq!(
        config
            .open_managed(&grant)
            .await
            .err()
            .ok_or("accepted revoked grant")?
            .kind(),
        &ErrorKind::Removed
    );
    assert_eq!(std::fs::read(path.join("rocky.managed"))?, selector);
    for entry in std::fs::read_dir(&path)? {
        let child = entry?.path();
        if child.is_dir() {
            assert!(client(&child, &hub, &person).open().await.is_err());
        }
    }
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn unlinking_the_current_device_blocks_both_resume_and_replacement() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(&dir.path().join("owner"), Some(network(&hub, "owner"))).await?;
    let person = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &person).await?;
    let config = client(&dir.path().join("worker"), &hub, &person);
    let worker = config.open_managed(&grant).await?;
    let device = worker.me().await?.device;
    worker.close().await?;
    owner.database.unlink(device).await?;
    for path in ["worker", "empty"] {
        let error = client(&dir.path().join(path), &hub, &person)
            .open_managed(&grant)
            .await
            .err()
            .ok_or("reopened an unlinked device")?;
        assert_eq!(error.kind(), &ErrorKind::Removed);
    }
    owner.database.revoke_enrollment(grant.id()).await?;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn simultaneous_copies_cannot_both_claim_the_same_writer() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(&dir.path().join("owner"), Some(network(&hub, "owner"))).await?;
    let person = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &person).await?;
    let a = dir.path().join("first");
    let b = dir.path().join("second");
    let first = client(&a, &hub, &person);
    let second = client(&b, &hub, &person);
    let worker = first.open_managed(&grant).await?;
    let device = worker.me().await?.device;
    worker.close().await?;
    copy(&a, &b)?;
    let (a, b) = tokio::join!(first.open_managed(&grant), second.open_managed(&grant));
    let (winner, error) = match (a, b) {
        (Ok(db), Err(error)) | (Err(error), Ok(db)) => (db, error),
        _ => return Err("exactly one copy must own the generation".into()),
    };
    assert!(error.retryable(), "{error}");
    assert_eq!(winner.me().await?.device, device);
    winner.close().await?;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn replacement_preserves_root_authorized_administration() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(&dir.path().join("owner"), Some(network(&hub, "owner"))).await?;
    let person = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &person).await?;
    let worker = client(&dir.path().join("first"), &hub, &person)
        .open_managed(&grant)
        .await?;
    owner
        .database
        .make_admin(grant.person(), owner.root())
        .await?;
    worker.sync_now().await?;
    assert!(worker.me().await?.admin);
    worker.close().await?;
    let replacement = client(&dir.path().join("replacement"), &hub, &person)
        .open_managed(&grant)
        .await?;
    assert!(replacement.me().await?.admin);
    assert!(!replacement.me().await?.owner);
    assert_eq!(
        replacement.status().await?.readiness(),
        rocky_sdk::Readiness::Ready
    );
    replacement.close().await?;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_durable_write_survives_losing_the_writer_and_restarting_the_issuer()
-> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner_path = dir.path().join("owner");
    let owner = Device::create(&owner_path, Some(network(&hub, "owner"))).await?;
    let person = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &person).await?;
    let path = dir.path().join("member");
    let config = client(&path, &hub, &person);
    let worker = config.open_managed(&grant).await?;
    let token = worker
        .write(async |tx| {
            tx.execute(
                "INSERT INTO items(key,title,completed) VALUES('a','sent',0)",
                rocky_sdk::params![],
            )
            .await?;
            Ok::<_, rocky_sdk::Error>(tx.token())
        })
        .await?;
    for _ in 0..2 {
        assert_eq!(
            worker.await_durable(token).await?,
            rocky_sdk::TransactionOutcome::Applied { sealed: true }
        );
    }
    assert!(owner.database.await_durable(token).await.is_err());
    worker.close().await?;
    std::fs::remove_dir_all(&path)?;
    owner.close().await;
    let owner = Device::open(&owner_path, Some(network(&hub, "owner"))).await?;
    let new = Device::new(config.open_managed(&grant).await?)?;
    assert_eq!(new.titles().await, ["sent"]);
    let status = new.database.status().await?;
    assert_eq!(
        status.readiness_for("ITEMS"),
        Some(rocky_sdk::Readiness::Ready)
    );
    assert_eq!(status.readiness_for("other"), None);
    new.database.set_sync(rocky_sdk::SyncMode::Off).await?;
    let status = new.database.status().await?;
    assert_eq!(status.readiness(), rocky_sdk::Readiness::Ready);
    assert_eq!(status.convergence(), rocky_sdk::Convergence::Unknown);
    new.close().await;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_root_signed_installation_is_an_admin_on_first_join() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(&dir.path().join("owner"), Some(network(&hub, "owner"))).await?;
    let key = Arc::new(IdentityKey::generate());
    let person = PersonId::of(&*key)?;
    let wrong = Arc::new(rocky_sdk::RootKey::generate());
    assert!(
        owner
            .database
            .enroll(Installation::admin(person, wrong))
            .await
            .is_err()
    );
    let grant = owner
        .database
        .enroll(Installation::admin(person, owner.root()))
        .await?;
    for name in ["first", "replacement"] {
        let config = client(&dir.path().join(name), &hub, &key);
        let db = config.open_managed(&grant).await?;
        assert!(db.me().await?.admin);
        assert!(db.people().await?.iter().any(|member| member.id == person));
        let next = Installation::new(PersonId::of(&IdentityKey::generate())?, Access::Full);
        let error = db
            .enroll(next)
            .await
            .err()
            .ok_or("issued a disposable local enrollment")?;
        assert_eq!(error.kind(), &ErrorKind::Rejected);
        assert!(error.to_string().contains("coordinate enrollments"));
        db.close().await?;
    }
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_issuer_does_not_accumulate_staging_directories() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner_path = dir.path().join("owner");
    let owner = Device::create(&owner_path, Some(network(&hub, "owner"))).await?;
    let key = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &key).await?;
    owner.close().await;
    let path = dir.path().join("member");
    let config = client(&path, &hub, &key);
    for _ in 0..3 {
        assert!(config.open_managed(&grant).await.is_err());
    }
    let replicas = || -> Result<Vec<_>, Failure> {
        Ok(std::fs::read_dir(&path)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|p| p.is_dir())
            .collect())
    };
    let waiting = replicas()?;
    assert_eq!(waiting.len(), 1);
    let owner = Device::open(&owner_path, Some(network(&hub, "owner"))).await?;
    let db = config.open_managed(&grant).await?;
    assert_eq!(db.me().await?.person, grant.person());
    assert_eq!(replicas()?, waiting);
    db.close().await?;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn replacements_release_the_membership_slot_and_leave_other_installations_alone()
-> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(&dir.path().join("owner"), Some(network(&hub, "owner"))).await?;
    let key = Arc::new(IdentityKey::generate());
    let grant = enroll(&owner, &key).await?;
    let sibling_grant = enroll(&owner, &key).await?;
    let sibling = client(&dir.path().join("sibling"), &hub, &key);
    let sibling_db = sibling.open_managed(&sibling_grant).await?;
    let stable = sibling_db.me().await?.device;
    sibling_db.close().await?;
    let path = dir.path().join("worker");
    let worker = client(&path, &hub, &key);
    let mut devices = std::collections::BTreeSet::new();
    for _ in 0..=rocky_credentials::MAX_MEMBERSHIP_NODES {
        let db = worker.open_managed(&grant).await?;
        assert!(devices.insert(db.me().await?.device));
        db.close().await?;
        std::fs::remove_dir_all(&path)?;
    }
    let current = sibling.open_managed(&sibling_grant).await?;
    assert_eq!(current.me().await?.device, stable);
    current.close().await?;
    let person = owner
        .database
        .people()
        .await?
        .into_iter()
        .find(|p| p.id == grant.person())
        .ok_or("person missing")?;
    assert_eq!(person.devices.len(), 2);
    owner.close().await;
    Ok(())
}
