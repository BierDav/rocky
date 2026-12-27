use super::*;
use rocky_core::Commitment;
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Meter {
    pages: std::sync::Mutex<Vec<Vec<Commitment>>>,
    inventory: std::sync::Mutex<Vec<u64>>,
    interrupt_inventory: AtomicBool,
    interrupt: AtomicBool,
    active: AtomicU64,
    peak: AtomicU64,
}

impl Meter {
    pub(super) fn inventory(&self, offset: u64) -> Result<(), Failure> {
        if offset != 0 && self.interrupt_inventory.load(Ordering::SeqCst) {
            return Err("interrupted inventory".into());
        }
        self.inventory.lock().unwrap().push(offset);
        Ok(())
    }

    pub(super) fn returned(&self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }

    pub(super) fn page(
        &self,
        scope: rocky_core::Scope,
        request: &rocky_credentials::TipStatementsRequest,
    ) -> Result<(), Failure> {
        let ids = request.verify(scope)?;
        let mut pages = self.pages.lock().unwrap();
        if self.interrupt.load(Ordering::SeqCst) && pages.len() >= 8 {
            return Err("interrupted enrollment transfer".into());
        }
        pages.push(ids);
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        Ok(())
    }
}

async fn publish(node: &Node, start: usize, n: usize) -> Result<(), Failure> {
    let scope = node.domain().scope;
    let tip = node.replica.followed_tip().await;
    let signer = node
        .hold_chain(node.tip_signer(scope).await?, scope)
        .await?;
    let records = (start..start + n)
        .map(|i| Node::bookmark_move(&signer, scope, &format!("saved-{i}"), None, Some(tip)))
        .collect::<Result<Vec<_>, _>>()?;
    drop(signer);
    node.replica.publish_tip_statements(&records).await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn authorized_progress_keeps_a_long_enrollment_alive() -> Result<(), Failure> {
    download(false).await
}

#[tokio::test(start_paused = true)]
async fn a_new_grant_after_giver_restart_reuses_verified_enrollment_statements()
-> Result<(), Failure> {
    download(true).await
}

async fn download(interrupt: bool) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::seeded(53));
            let key = Arc::new(crate::RootKey::generate());
            let identity: Arc<dyn crate::IdentityProvider> = Arc::new(key.identity());
            let owner_config = configuration(&root.path().join("owner"), &hub, "owner")?
                .identity(identity.clone());
            let hosted = Database::host(
                &owner_config,
                Install::create(key.clone(), identity.clone()),
                Arc::default(),
            )
            .await?;
            let mut owner = Owner {
                hosted,
                root: key,
                identity,
            };
            let mut giver = running(&owner.hosted)?;
            let scope = giver.domain().scope;
            publish(&giver, 0, 2048).await?;
            let meter = Arc::new(Meter::default());
            let mut joiner = Joiner::start(root.path(), &hub, None, None).await?;
            joiner.configuration =
                joiner
                    .configuration
                    .network(Network::Borrowed(Arc::new(Intercepted {
                        inner: joiner.started.transport.clone(),
                        observed: Some(meter.clone()),
                        pages: None,
                        before_link_enroll: None,
                    })));
            let mut pending = owner
                .approved_link_over(joiner.configuration.clone())
                .await?;
            let confirm = async |pending: &crate::PendingLink| {
                Database::host(
                    &pending.configuration,
                    Install::Identity {
                        contact: pending.contact.clone(),
                        confirmed: Some(pending.awaiting.clone()),
                    },
                    Arc::default(),
                )
                .await
            };
            let mut saved = BTreeSet::new();
            if interrupt {
                meter.interrupt_inventory.store(true, Ordering::SeqCst);
                let error = confirm(&pending)
                    .await
                    .err()
                    .ok_or("inventory ran past the cut")?;
                assert!(
                    error.to_string().contains("interrupted inventory"),
                    "{error}"
                );
                assert!(!joiner.installed().await?);
                assert_eq!(*meter.inventory.lock().unwrap(), [0]);
                meter.interrupt_inventory.store(false, Ordering::SeqCst);
                meter.interrupt.store(true, Ordering::SeqCst);
                let error = confirm(&pending)
                    .await
                    .err()
                    .ok_or("transfer ran past the cut")?;
                assert!(
                    error
                        .to_string()
                        .contains("interrupted enrollment transfer"),
                    "{error}"
                );
                assert!(!joiner.installed().await?);
                assert_eq!(*meter.inventory.lock().unwrap(), [0, 1024, 2048]);
                let pages = std::mem::take(&mut *meter.pages.lock().unwrap());
                assert_eq!(pages.len(), 8);
                saved.extend(pages.into_iter().flatten());
                drop(giver);
                owner.hosted.database.close().await?;
                owner.hosted =
                    Database::host(&owner_config, Install::Installed, Arc::default()).await?;
                giver = running(&owner.hosted)?;
                publish(&giver, 2048, 7).await?;
                meter.interrupt.store(false, Ordering::SeqCst);
                pending = owner
                    .approved_link_over(joiner.configuration.clone())
                    .await?;
            } else {
                giver.listed_statements.lock().unwrap().idle_limit = Some(Duration::from_secs(2));
                hub.set_distance("linked", "owner", Duration::from_millis(160), None);
            }
            let expected =
                crate::tip_schemas::statement_ids(&giver.replica.tip_graph(scope).await?)?
                    .into_iter()
                    .collect::<BTreeSet<_>>();
            let linked = confirm(&pending).await;
            let pages = std::mem::take(&mut *meter.pages.lock().unwrap());
            let repeated = pages
                .iter()
                .flatten()
                .filter(|id| saved.contains(*id))
                .count();
            eprintln!(
                "interrupt={interrupt} saved={} pages={} repeated={repeated} parallel={}",
                saved.len(),
                pages.len(),
                meter.peak.load(Ordering::SeqCst)
            );
            let linked = linked?;
            if !interrupt {
                assert_eq!(meter.peak.load(Ordering::SeqCst), 4);
            }
            assert!(!rocky_platform::fs::exists(
                joiner.directory.join("identity.join.v1")
            ));
            assert_eq!(repeated, 0, "verified statements were requested again");
            let installed = running(&linked)?;
            let actual =
                crate::tip_schemas::statement_ids(&installed.replica.tip_graph(scope).await?)?
                    .into_iter()
                    .collect::<BTreeSet<_>>();
            assert_eq!(actual, expected);
            drop((installed, giver));
            linked.database.close().await?;
            joiner.started.close().await;
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_new_unapproved_link_request_withdraws_the_previous_page_grant() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let giver = running(&owner.hosted)?;
            publish(&giver, 0, 320).await?;
            let joiner = Joiner::start(root.path(), &hub, None, None).await?;
            let meter = Arc::new(Meter::default());
            meter.interrupt.store(true, Ordering::SeqCst);
            let config = joiner
                .configuration
                .clone()
                .network(Network::Borrowed(Arc::new(Intercepted {
                    inner: joiner.started.transport.clone(),
                    observed: Some(meter.clone()),
                    pages: None,
                    before_link_enroll: None,
                })))
                .identity(owner.identity.clone());
            let pending = owner.approved_link_over(config.clone()).await?;
            assert!(pending.confirm().await.is_err());
            let prepared = Settings::prepare_identity(
                &joiner.directory.join(crate::enrollment::REPLICA_FILE),
                config.secrets.as_ref().ok_or("keys")?,
                &owner.identity,
                &pending.contact,
            )?;
            let key = Settings::node_key(&prepared.vault)?;
            let ids = meter.pages.lock().unwrap()[0].clone();
            let request =
                rocky_credentials::TipStatementsRequest::sign(giver.domain().scope, &ids, &key)?;
            assert_eq!(
                giver.listed_statement_page(&request).await?.items().len(),
                ids.len()
            );
            let replacement = config.link(&pending.contact).await?;
            assert_eq!(replacement.device(), pending.device());
            assert!(
                giver.listed_statement_page(&request).await.is_err(),
                "an unconfirmed replacement retained the previous approval"
            );
            drop(giver);
            joiner.started.close().await;
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}
