mod slow_link;

use super::cluster::{Member, SCHEMA};
use crate::{
    Failure,
    transport::{Protocol, memory::Hub},
};
use std::{sync::Arc, time::Duration};

const WATCH: &str = "watch";
const PHONE: &str = "phone";
const ONE_WAY_FAR_ABOVE_ANY_LOCAL_WAIT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Spent {
    links: usize,
    requests: usize,
    one_way_trips: u128,
}
impl Spent {
    fn over_one_link(one_way_trips: u128) -> Self {
        Self {
            links: 1,
            requests: 0,
            one_way_trips,
        }
    }
}

struct Pair {
    hub: Arc<Hub>,
    phone: Member,
    watch: Member,
    written: u64,
}
impl Pair {
    async fn paired(root: &std::path::Path) -> Result<Self, Failure> {
        let hub = Arc::new(Hub::seeded(1));
        let mut phone = Member::new(root, PHONE, SCHEMA);
        phone.create(&hub).await?;
        let invitation = phone
            .database()?
            .invite(crate::Invite::new(crate::Access::Full))
            .await?
            .code;
        let mut watch = Member::new(root, WATCH, SCHEMA);
        watch.join(&hub, &invitation).await?;
        watch.sync().await?;
        watch.close().await?;
        let mut pair = Self {
            hub,
            phone,
            watch,
            written: 0,
        };
        pair.open_sync_and_close(&[PHONE]).await?;
        Ok(pair)
    }
    async fn open_sync_and_close(&mut self, writers: &[&str]) -> Result<Spent, Failure> {
        self.watch.open(&self.hub).await?;
        for writer in writers {
            self.written += 1;
            let member = match *writer {
                WATCH => &self.watch,
                _ => &self.phone,
            };
            member
                .write(&format!("row{}", self.written), self.written)
                .await?;
        }
        let dials = || {
            [Protocol::Link, Protocol::Rpc]
                .map(|protocol| self.hub.protocol_dials(WATCH, PHONE, protocol))
        };
        let ([links, requests], started) = (dials(), tokio::time::Instant::now());
        assert_eq!(self.watch.sync().await?.peers, 1);
        let synced = started.elapsed();
        assert_eq!(self.watch.keys().await?, self.phone.keys().await?);
        let [links_after, requests_after] = dials();
        self.watch.close().await?;
        Ok(Spent {
            links: links_after - links,
            requests: requests_after - requests,
            one_way_trips: synced.as_millis() / ONE_WAY_FAR_ABOVE_ANY_LOCAL_WAIT.as_millis(),
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_reopened_device_syncs_over_one_link_and_asks_only_for_what_differs()
-> Result<(), Failure> {
    let _repeats_every_run = rocky_platform::entropy::simulation::seed(1);
    let root = tempfile::tempdir()?;
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut pair = Pair::paired(root.path()).await?;
            pair.hub
                .set_distance(WATCH, PHONE, ONE_WAY_FAR_ABOVE_ANY_LOCAL_WAIT, None);
            let mut spent = Vec::new();
            for writers in [&[][..], &[PHONE], &[WATCH], &[WATCH, PHONE]] {
                spent.push(pair.open_sync_and_close(writers).await?);
            }
            pair.phone.close().await?;
            assert_eq!(
                spent,
                [4, 6, 6, 6].map(Spent::over_one_link),
                "nothing new, a change on the phone, on the watch, and on both"
            );
            Ok(())
        })
        .await
}

const FAR_MORE_SEALS_THAN_ONE_PASS_FINALIZES: u64 = 40;
const OUTLASTS_A_LOADED_CI_HOST: Duration = Duration::from_secs(60);

impl Pair {
    async fn phone_seals_while_the_watch_is_away() -> Result<(tempfile::TempDir, Self), Failure> {
        let root = tempfile::tempdir()?;
        let mut pair = Self::paired(root.path()).await?;
        for seal in 0..FAR_MORE_SEALS_THAN_ONE_PASS_FINALIZES {
            pair.phone.write(&format!("restock{seal}"), seal).await?;
            assert!(pair.phone.database()?.seal().await?);
        }
        pair.watch.open(&pair.hub).await?;
        Ok((root, pair))
    }
    async fn watch_reaches_the_phones_final_seal(&self) -> Result<(), Failure> {
        let latest = self.phone.database()?.compaction().await?.finalized;
        assert!(latest.is_some());
        tokio::time::timeout(OUTLASTS_A_LOADED_CI_HOST, async {
            while self.watch.database()?.compaction().await?.finalized != latest {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Ok::<_, Failure>(())
        })
        .await
        .map_err(|_| "the watch stopped before the phone's final seal")??;
        assert_eq!(self.watch.keys().await?, self.phone.keys().await?);
        Ok(())
    }
}

#[tokio::test]
async fn one_sync_is_enough_to_finalize_every_missed_seal() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_root, mut pair) = Pair::phone_seals_while_the_watch_is_away().await?;
            pair.watch.sync().await?;
            pair.watch_reaches_the_phones_final_seal().await?;
            pair.watch.close().await?;
            pair.phone.close().await
        })
        .await
}

#[tokio::test]
async fn a_device_closes_cleanly_while_missed_seals_are_finalized_and_has_them_after_reopening()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_root, mut pair) = Pair::phone_seals_while_the_watch_is_away().await?;
            pair.watch.sync().await?;
            pair.watch.close().await?;
            pair.watch.open(&pair.hub).await?;
            pair.watch.sync().await?;
            pair.watch_reaches_the_phones_final_seal().await?;
            pair.watch.close().await?;
            pair.phone.close().await
        })
        .await
}
