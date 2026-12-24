use super::*;
use crate::test_snapshot as snap;
use rocky_credentials::Authority;
use rocky_secure::network::link::Link;

async fn greeted(
    admitted: rocky_secure::network::link::Admitted,
    replica: &EncryptedReplica<TypedRows>,
) -> Result<Link, rocky_secure::Error> {
    let (mut link, _) = admitted.ready(replica, &Default::default()).await?;
    link.writer.flush().await?;
    Ok(link)
}

#[tokio::test]
async fn credentialed_strangers_over_the_link_budget_are_refused_and_a_configured_peer_syncs_after()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let writer = crate::Access::Full;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, writer.clone())),
            )
            .await?;
            let issuer_node = PrivateKey::from_bytes(&a.vault.get("node")?);
            let granted = a.domain().compile(&writer, &Default::default())?;
            let issuer_links = a.settings.lock().await.issuer_links();
            let credentials = a.settings.lock().await.credentials.clone();
            let authority = Authority::issuer(&issuer_node, &credentials)?;
            let strangers = (0..64)
                .map(|_| {
                    let (user, node) = (PrivateKey::new(), PrivateKey::new());
                    let capability = authority.issue_person(
                        user.public_key(),
                        granted.clone(),
                        rocky_credentials::Validity {
                            issued_at: now()?,
                            lifetime: std::time::Duration::from_secs(
                                crate::enrollment::DEFAULT_TTL,
                            ),
                            clock_skew: std::time::Duration::from_secs(300),
                        },
                    )?;
                    let mut chain = issuer_links.clone();
                    chain.0.push(capability);
                    Ok((node.clone(), chain.complete(&user, &node)?))
                })
                .collect::<Result<Vec<_>, Failure>>()?;
            let mut config = a.settings.lock().await.config(&a.vault, &a.domain())?;
            (config.node, config.credentials) = strangers.first().cloned().ok_or("no stranger")?;
            config.keys.clear();
            let config =
                config.with_table_scopes(a.domain().scopes().map(|(_, scope)| scope).collect());
            let replica = EncryptedReplica::open(
                root.path().join("strangers.sqlite"),
                a.domain().app.clone(),
                config,
            )
            .await?;
            let dialer = hub.connector("strangers").start(false, [7; 32]).await?;
            let own = rocky_secure::PeerId::of(
                PrivateKey::from_bytes(&a.vault.get("node")?).public_key(),
            );
            let link = a.current().ok_or("link")?;
            let (served, refused) = (
                link.served.load(Ordering::Relaxed),
                link.refused.load(Ordering::Relaxed),
            );
            let mut links = Vec::new();
            for (node, chain) in strangers {
                let stream = dialer.connect("memory:a", Protocol::Link, None).await?;
                let admitted = Link::open(stream, &replica, node, chain, Some(own)).await?;
                links.push(greeted(admitted, &replica).await);
            }
            let refusals: Vec<_> = links
                .iter()
                .filter_map(|link| link.as_ref().err())
                .collect();
            assert_eq!(
                refusals.len(),
                32,
                "only links over the budget are refused: {refusals:?}"
            );
            for refused in links.iter().skip(32) {
                let Err(rocky_secure::Error::Application(cause)) = refused else {
                    return Err("an over-budget link was not refused".into());
                };
                assert!(cause.is::<rocky_secure::network::link::Busy>());
            }
            assert_eq!(link.served.load(Ordering::Relaxed), served + 64);
            assert_eq!(link.refused.load(Ordering::Relaxed), refused + 32);
            assert_eq!(
                link.live_budget.available_permits(),
                0,
                "each admitted link holds its slot"
            );
            let peers = a.observed_peers().await;
            assert_eq!(
                peers.iter().filter(|peer| !peer.is_configured).count(),
                32,
                "`peers` lists the served strangers, met without a contact"
            );
            drop(links);
            while link.live_budget.available_permits() < live_links::BUDGET {
                tokio::task::yield_now().await;
            }
            let synced = snap::value(b.sync_once()).await?;
            assert_eq!(
                completed_peers(&synced),
                1,
                "a configured peer syncs afterwards"
            );
            assert!(link.served.load(Ordering::Relaxed) > served + 64);
            assert_eq!(link.refused.load(Ordering::Relaxed), refused + 32);
            dialer.close().await;
            b.detach().await;
            a.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_transport_secret_identifies_a_route_never_authority() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let writer = crate::Access::Full;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer))).await?;
            let route_secret = Settings::route_secret(&b.vault)?;
            let node = PrivateKey::from_bytes(&b.vault.get("node")?);
            assert_ne!(
                &route_secret,
                node.as_bytes(),
                "the transport secret is its own vault role, never the node key"
            );
            let chain = b.settings.lock().await.credentials.clone();
            let replica = EncryptedReplica::open(
                root.path().join("impostor.sqlite"),
                b.domain().app.clone(),
                b.settings.lock().await.open_config(&b.vault, &b.domain())?,
            )
            .await?;
            let impostor = hub.connector("impostor").start(false, route_secret).await?;
            let own = rocky_secure::PeerId::of(
                PrivateKey::from_bytes(&a.vault.get("node")?).public_key(),
            );
            let stream = impostor.connect("memory:a", Protocol::Link, None).await?;
            let presented = match Link::open(
                stream,
                &replica,
                PrivateKey::from_bytes(&route_secret),
                chain.clone(),
                Some(own),
            )
            .await
            {
                Ok(admitted) => greeted(admitted, &replica).await,
                Err(error) => Err(error),
            };
            assert!(
                presented.is_err(),
                "b's transport secret with b's own chain signs as no member"
            );
            let stream = impostor.connect("memory:a", Protocol::Link, None).await?;
            let admitted = Link::open(stream, &replica, node, chain, Some(own)).await?;
            drop(greeted(admitted, &replica).await?);
            impostor.close().await;
            b.detach().await;
            a.detach().await;
            Ok(())
        })
        .await
}
