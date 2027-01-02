use super::*;

const A_WHILE: Duration = Duration::from_secs(1200);
const PAUSES_THAT_GROW_TO_A_MINUTE: u64 = 6;
const SHORTEST_FULL_PAUSE: u64 = 45;
const LONGEST_FULL_PAUSE: u64 = 75;
const LONGEST_PASS: u64 = 45;
const MOST_PAUSES: u64 = PAUSES_THAT_GROW_TO_A_MINUTE + A_WHILE.as_secs() / SHORTEST_FULL_PAUSE;
const FEWEST_PAUSES: u64 = A_WHILE.as_secs() / (LONGEST_FULL_PAUSE + LONGEST_PASS);
const ADMINS_ASKED: u64 = 2;
const PASSES_PER_PAUSE: u64 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Passes {
    EndBeforeThePause,
    OutlastTheFirstPause,
}

async fn keeps_asking(passes_last: Passes) -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let mut household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        household
            .reader_has_the_writes_but_reaches_only_an_admin_without_the_key()
            .await?;
        household.reader.close().await?;
        household.reader.open(&household.hub).await?;
        household.reader_node()?.peers_never_retry();
        let hub = &household.hub;
        if passes_last == Passes::OutlastTheFirstPause {
            hub.set_distance("reader", "relay", Duration::from_secs(2), None);
        }
        let asked = || hub.protocol_dials("reader", "first", Protocol::Rpc);
        let before = asked();
        let passes = household.passes_of_the_reader_alone_in(A_WHILE).await?;
        let times = u64::try_from(asked() - before)?;
        assert!(
            (FEWEST_PAUSES..=MOST_PAUSES).contains(&times),
            "asked {times} times in {passes} passes"
        );
        assert!(
            passes <= ADMINS_ASKED * PASSES_PER_PAUSE * MOST_PAUSES,
            "{passes} passes, asked {times} times"
        );
        assert!(household.reader.keys().await.is_err());
        hub.set_down("first", "second", false);
        rounds(&[&household.first]).await;
        assert_eq!(household.first.keys().await?, NEW);
        household.reads_without_being_asked().await?;
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_device_asks_for_a_key_though_nothing_else_wakes_it() -> Result<(), Failure> {
    keeps_asking(Passes::EndBeforeThePause).await
}

#[tokio::test(start_paused = true)]
async fn a_pause_that_ends_during_a_pass_leads_to_another_request() -> Result<(), Failure> {
    keeps_asking(Passes::OutlastTheFirstPause).await
}
