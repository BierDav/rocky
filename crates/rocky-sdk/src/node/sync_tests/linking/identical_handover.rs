use super::*;

#[tokio::test]
async fn an_identical_handover_keeps_the_second_saved_contact_in_the_same_pass()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let joined = async |name: &str| -> Result<(Configuration, Hosted), Failure> {
                let config = configuration(&root.path().join(name), &hub, name)?
                    .identity(Arc::new(crate::IdentityKey::generate()));
                let invitation = owner
                    .hosted
                    .database
                    .invite(crate::Invite::new(crate::Access::Full))
                    .await?;
                let device = Database::host(
                    &config,
                    Install::Invited {
                        code: invitation.code.clone(),
                    },
                    Arc::default(),
                )
                .await?;
                device.database.first_pull_result().await?;
                Ok((config, device))
            };
            let (_, writer) = joined("writer").await?;
            let (config, reader) = joined("reader").await?;
            let mut contacts = Vec::new();
            for host in [&owner.hosted, &writer] {
                let uri = host.database.contact().await?.uri;
                reader.database.add_peer(&uri).await?;
                let node = running(host)?;
                let key = Settings::node_key(&node.vault)?.public_key();
                contacts.push((rocky_secure::PeerId::of(key), key, uri, host));
            }
            contacts.sort_by_key(|contact| contact.0);
            let [(first, _, _, a), (second, c_key, route, c)] = contacts.as_slice() else {
                return Err("two contacts required".into());
            };
            reader.database.close().await?;
            a.database.add_peer(route).await?;
            let relay = running(a)?;
            let source = running(c)?;
            let (_, contact) = super::super::listing::contact_of(&relay, &source).await?;
            super::super::listing::exchange(&relay, (*c_key, &contact)).await?;
            assert!(relay.handover.lock().unwrap().contains(c_key));
            write_items(&c.database, 9..=9).await?;
            assert!(read_rows(&relay, "SELECT key FROM items").await?.is_empty());
            let reopened = Database::host(&config, Install::Installed, Arc::default()).await?;
            reopened.database.first_pull_result().await?;
            let node = running(&reopened)?;
            let saved = node.settings.lock().await.unresolved_contacts();
            assert_eq!(
                saved.iter().map(|(id, _)| id).collect::<Vec<_>>(),
                [first, second]
            );
            let report = reopened.database.sync_now().await?;
            assert_eq!(
                report.contact_resolutions.len(),
                1,
                "the handover resolved the second contact"
            );
            assert_eq!(node.settings.lock().await.peers.get(c_key), Some(&contact));
            assert_eq!(
                read_rows(&node, "SELECT key FROM items").await?,
                vec![vec![SqlValue::Text("9".into())]],
                "the queued contact did not reach its known attempt: {report:?}"
            );
            drop((node, source, relay));
            reopened.database.close().await?;
            writer.database.close().await?;
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}
