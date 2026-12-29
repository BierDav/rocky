use super::*;
use rocky_credentials::{
    CHECKPOINT_RECORD_FORMAT, CheckpointRecordStatement, SignedCheckpointRecord,
};

#[tokio::test(start_paused = true)]
async fn retained_listings_just_below_the_window_reach_a_distant_peer() -> Result<(), Failure> {
    let trips = distant_peer(512, 4000).await?;
    assert!(trips <= 20, "{trips} round trips");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retained_listings_at_the_window_reach_a_distant_peer() -> Result<(), Failure> {
    let trips = distant_peer(512, 4096).await?;
    assert!(trips <= 20, "{trips} round trips");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn ten_thousand_missing_listings_and_a_queued_write_take_at_most_twenty_round_trips()
-> Result<(), Failure> {
    let trips = distant_peer(512, 10_000).await?;
    assert!(trips <= 20, "{trips} round trips");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_few_scattered_listings_are_found_in_a_long_shared_history() -> Result<(), Failure> {
    let short = distant_peer(512, 5).await?;
    let long = distant_peer(20_000, 5).await?;
    assert!(
        long <= short + 3,
        "{long} round trips in a long shared history, {short} in a short one"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn many_missing_listings_are_found_in_a_long_shared_history() -> Result<(), Failure> {
    let trips = distant_peer(13_000, 4000).await?;
    assert!(trips <= 20, "{trips} round trips");
    Ok(())
}

async fn distant_peer(shared: usize, count: usize) -> Result<usize, Failure> {
    tokio::task::LocalSet::new().run_until(async {
        let _random = rocky_platform::entropy::simulation::seed(52);
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::seeded(52));
        let (owner, giver, admin, cut) = owner_following_an_admin_s_bookmark(root.path(), &hub).await?;
        let scope = giver.domain().scope;
        giver.replica.follow_bookmark(scope, "main").await?;
        write_items(&owner.hosted.database, 1..=1).await?;
        giver.seal_followed(scope).await?;
        let seal = giver.replica.tip_graph(scope).await?.seals().last().ok_or("seal")?.id()?;
        let lister = running(&admin)?;
        copy_tip_statements(&giver, &lister).await?;
        let publish = async |node: &Node, indexes: std::ops::Range<usize>| -> Result<Vec<rocky_secure::TipStatement>, Failure> {
            let signer = node.hold_chain(node.tip_signer(scope).await?, scope).await?;
            let table = node.app_scopes()[0];
            let mut records = Vec::new();
            for index in indexes {
                let record = signer.endorse::<SignedCheckpointRecord>(CheckpointRecordStatement {
                    format: CHECKPOINT_RECORD_FORMAT, scope, seal, table,
                    checkpoint: rocky_core::commitment("rocky.test.retained", &index.to_le_bytes()),
                    signer: signer.node.public_key(), rows: 1,
                })?;
                records.push(rocky_secure::TipStatement::Checkpoint(Box::new(record)));
            }
            drop(signer);
            node.replica.publish_tip_statements(&records).await?;
            Ok(records)
        };
        for first in (0..shared).step_by(2000) {
            publish(&giver, first..shared.min(first + 2000)).await?;
        }
        let invitation = owner.hosted.database.invite(crate::Invite::new(crate::Access::Full)).await?;
        let config = configuration(&root.path().join("away"), &hub, "away")?.identity(Arc::new(crate::IdentityKey::generate()));
        let away = Database::host(&config, Install::Invited { code: invitation.code.clone() }, Arc::default()).await?;
        away.database.first_pull_result().await?;
        let b = running(&away)?;
        write_items(&away.database, 99..=99).await?;
        let mut listings = Vec::new();
        for first in (0..count).step_by(2000) {
            listings.extend(publish(&lister, first..count.min(first + 2000)).await?);
        }
        for chunk in listings.chunks(1000) {
            giver.replica.receive_tip_statements(chunk).await?;
        }
        drop(lister);
        admin.database.close().await?;
        revoke_before_the_side_move(&owner, &giver, cut).await?;
        b.replica.learn_revocations(&giver.replica.revocations().await).await?;
        for node in [&giver, &b] {
            node.absorb_revocations(None).await?;
        }
        let expected = giver.replica.tip_graph(scope).await?;
        assert_eq!(expected.checkpoints().len() - b.replica.tip_graph(scope).await?.checkpoints().len(), count);
        assert!(expected.revoked().contains(&listings.last().ok_or("listing")?.id()?));
        let (peer, contact) = super::super::listing::contact_of(&b, &giver).await?;
        let before = hub.protocol_dials("away", "owner", Protocol::Link);
        hub.set_distance("away", "owner", Duration::from_millis(175), None);
        let transport = b.current().ok_or("service")?.transport.clone();
        let result = b.reconcile(&*transport, peer, &contact, false).await;
        let flights = hub.flights.lock().unwrap().1;
        let trips = flights.div_ceil(2);
        let known = b.replica.tip_graph(scope).await?.checkpoints().len();
        let missing = expected.checkpoints().len() - known;
        let links = hub.protocol_dials("away", "owner", Protocol::Link) - before;
        eprintln!("shared={shared} retained={count} flights={flights} trips={trips} missing={missing} links={links} error={:?}", result.as_ref().err());
        result?;
        assert_eq!(missing, 0);
        assert_eq!(read_rows(&giver, "SELECT key FROM items WHERE key='99'").await?.len(), 1);
        assert_eq!(links, 1, "one link is enough for {count} missing listings");
        drop((b, giver));
        away.database.close().await?;
        owner.hosted.database.close().await?;
        Ok(trips)
    }).await
}
