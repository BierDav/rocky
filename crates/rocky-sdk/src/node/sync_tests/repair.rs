use super::{
    change_driven, line_nodes,
    listing::{contact_of, count, exchange, joined, promote},
    mesh::{contact, pass, writer},
    *,
};

const NOTHING_REQUIRES_FRAMES: rocky_secure::RetentionPolicy = rocky_secure::RetentionPolicy {
    required: std::collections::BTreeSet::new(),
    behind: std::collections::BTreeSet::new(),
    copies: 0,
    window: 0,
};

const KEYS: &str = "SELECT key FROM items ORDER BY key";

async fn compact_and_prune(node: &Node, scope: ResourceScope) -> Result<(), Failure> {
    node.replica
        .set_retention_policy(scope, NOTHING_REQUIRES_FRAMES)
        .await?;
    node.compact_tips(0).await?;
    assert!(
        !node
            .replica
            .checkpoint_status(scope)
            .await?
            .pruned_prefix
            .is_empty()
    );
    Ok(())
}

async fn trade(a: &Arc<Node>, b: &Arc<Node>) -> Result<(), Failure> {
    change_driven::targets(a, std::slice::from_ref(b)).await?;
    let (peer, contact) = contact_of(a, b).await?;
    for _ in 0..2 {
        exchange(a, (peer, &contact)).await?;
    }
    Ok(())
}

async fn loses_against(a: &Node, b: &Node) -> Result<bool, Failure> {
    let mut combined = a.replica.tip_graph(a.domain().scope).await?;
    for statement in b.replica.tip_statements(None, 32).await? {
        statement.append(&mut combined);
    }
    let winning = combined.bookmark("main")?.ok_or("main")?;
    Ok(winning == b.replica.followed_tip().await)
}

#[tokio::test]
async fn a_device_is_repaired_with_the_older_base_it_signed_when_the_winner_is_gone()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let race = line_nodes::lose_a_seal_race().await?;
            let (a, b) = (&race.loser, &race.winner);
            let domain = a.domain().scope;
            let items = a.app_scopes()[0];
            race.hub.set_down("owner-a", "owner-b", false);
            trade(a, b).await?;
            add(b, 2).await?;
            b.seal_followed(domain).await?;
            trade(a, b).await?;
            compact_and_prune(a, items).await?;
            compact_and_prune(b, items).await?;
            trade(a, b).await?;
            let shared = a.replica.followed_tip().await;
            assert_eq!(b.replica.followed_tip().await, shared);

            race.hub.set_down("owner-a", "owner-b", true);
            add(a, 3).await?;
            add(b, 4).await?;
            a.seal_followed(domain).await?;
            b.seal_followed(domain).await?;
            let (device, winner) = match loses_against(a, b).await? {
                true => (a, b),
                false => (b, a),
            };
            assert_ne!(
                device.replica.followed_tip().await,
                winner.replica.followed_tip().await
            );

            let root = tempfile::tempdir()?;
            let other = enrolled(
                root.path(),
                &race.hub,
                "other",
                Some((device, crate::Access::Full)),
            )
            .await?;
            joined(&other, device).await?;
            trade(&other, device).await?;
            trade(&other, winner).await?;
            assert_eq!(
                other.replica.followed_tip().await,
                winner.replica.followed_tip().await
            );
            let held = other
                .replica
                .checkpoint_status(items)
                .await?
                .checkpoint
                .ok_or("the base before the race")?;
            let device_key = PrivateKey::from_bytes(&device.vault.get("node")?).public_key();
            assert_eq!(held.signer(), device_key);
            compact_and_prune(device, items).await?;
            winner.detach().await;

            change_driven::targets(device, std::slice::from_ref(&other)).await?;
            let (peer, contact) = contact_of(device, &other).await?;
            for _ in 0..3 {
                exchange(device, (peer, &contact)).await?;
            }
            assert_eq!(
                device.replica.seal_rebootstraps(domain).await?,
                Vec::new(),
                "{:?}",
                device.replica.blockers().await?
            );
            add(device, 5).await?;
            exchange(device, (peer, &contact)).await?;
            assert_eq!(
                read_rows(device, KEYS).await?,
                read_rows(&other, KEYS).await?
            );
            assert_eq!(
                count(device, "items").await?,
                vec![vec![SqlValue::Integer(5)]]
            );
            device.detach().await;
            other.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_nearby_peer_with_every_table_does_not_hide_the_replacement_of_a_lost_base()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let race = line_nodes::lose_a_seal_race().await?;
            let (lost, source) = (&race.loser, &race.winner);
            let domain = source.domain().scope;
            let items = source.app_scopes()[0];
            let root = tempfile::tempdir()?;
            let mut followers = Vec::new();
            for name in ["device", "nearby"] {
                race.hub.set_down(name, race.winner_name, true);
                let follower = enrolled(
                    &root.path().join(name),
                    &race.hub,
                    name,
                    Some((lost, writer())),
                )
                .await?;
                joined(&follower, lost).await?;
                pass(&follower).await?;
                followers.push(follower);
            }
            let (device, nearby) = (&followers[0], &followers[1]);
            promote(lost, &race.root_key, nearby).await?;
            for follower in [device, nearby] {
                compact_and_prune(follower, items).await?;
            }
            lost.detach().await;
            source.compact_tips(0).await?;
            for follower in [device, nearby] {
                joined(follower, source).await?;
                assert!(
                    !follower.replica.seal_rebootstraps(domain).await?.is_empty(),
                    "both lost their base with the losing seal"
                );
            }
            race.hub.set_down("device", race.winner_name, false);
            contact(device, source).await?;
            let key = contact(device, nearby).await?;
            device
                .configure(|settings| {
                    settings.contact_meta.get_mut(&key).ok_or("meta")?.local = true;
                    Ok(())
                })
                .await?;
            let first = pass(device).await?;
            assert_eq!(
                device.replica.seal_rebootstraps(domain).await?,
                Vec::new(),
                "{:?}: {first}",
                device.replica.blockers().await?
            );
            assert_eq!(
                read_rows(device, KEYS).await?,
                read_rows(source, KEYS).await?
            );
            add(device, 3).await?;
            let dials = race.hub.dials_to(race.winner_name);
            let waiting = device.replica.blockers().await?;
            let report = pass(device).await?;
            assert_eq!(
                race.hub.dials_to(race.winner_name),
                dials,
                "a device that waits for nothing asks its nearby peer alone: {waiting:?}, then {:?}: {report}",
                device.replica.blockers().await?
            );
            for node in [device, source, nearby] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
