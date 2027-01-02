use super::*;

#[tokio::test]
async fn a_removal_heard_from_the_first_contact_does_not_keep_the_pass_from_the_second()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let joined = |name| joined_fully(&owner, root.path(), &hub, name);
            let (_, removed) = joined("removed").await?;
            let (_, writer) = joined("writer").await?;
            let (config, reader) = joined("reader").await?;
            for host in [&owner.hosted, &writer] {
                let uri = host.database.contact().await?.uri;
                reader.database.add_peer(&uri).await?;
            }
            reader.database.close().await?;
            let person = removed.database.me().await?.person;
            removed.database.close().await?;
            owner.hosted.database.remove(person).await?;
            writer.database.sync_now().await?;
            write_items(&owner.hosted.database, 8..=8).await?;
            write_items(&writer.database, 9..=9).await?;

            let reopened = Database::host(&config, Install::Installed, Arc::default()).await?;
            reopened.database.first_pull_result().await?;
            let node = running(&reopened)?;
            assert!(node.settings.lock().await.unresolved_contacts().len() > 1);
            let authority = node.replica.observe_authority().await;
            let report = reopened.database.sync_now().await?;
            assert!(authority.has_changed()?, "the pass brought no removal");
            assert_eq!(
                read_rows(&node, "SELECT key FROM items ORDER BY key").await?,
                ["8", "9"].map(|key| vec![SqlValue::Text(key.into())]),
                "one contact was left out: {report:?}"
            );
            drop(node);
            for host in [&reopened, &writer, &owner.hosted] {
                host.database.close().await?;
            }
            Ok(())
        })
        .await
}
