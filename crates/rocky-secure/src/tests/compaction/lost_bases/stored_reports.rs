use super::super::revoked_signers::node_revocation;
use super::safe_seal::{AUTHOR, AWAY, EVERYONE, PEER};
use super::*;
use rocky_credentials::{
    DAY, LIFETIME_SKEW, MAX_CHAIN_LIFETIME, PeerId, Revocation, RevocationMode, RevocationSet,
    SignedRevocation, Signer,
};

const STORED: &str = "SELECT COUNT(*) FROM secure_follow_reports";
const SAFE: &str = "SELECT COUNT(*) FROM secure_authority_state WHERE key LIKE 'safe-seal/%'";
const NO_REPORT_IS_STORED: &str = "CREATE TEMP TRIGGER stop BEFORE INSERT ON secure_follow_reports BEGIN SELECT RAISE(ABORT,'stopped'); END";
const NO_SEAL_BECOMES_SAFE: &str = "CREATE TEMP TRIGGER stop BEFORE INSERT ON secure_authority_state WHEN NEW.key LIKE 'safe-seal/%' BEGIN SELECT RAISE(ABORT,'stopped'); END";
const NO_REPORT_IS_DELETED: &str = "CREATE TEMP TRIGGER stop BEFORE DELETE ON secure_follow_reports BEGIN SELECT RAISE(ABORT,'stopped'); END";

impl Devices {
    async fn run_at(&self, device: usize, sql: &str) {
        let inner = self
            .at(device)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        inner.conn.execute(sql, ()).await.unwrap();
    }
    async fn reports_of(&self, device: usize) -> i64 {
        let peer = PeerId::of(self.keys[device].public_key());
        let peer: String = peer
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        scalar(self.at(AUTHOR), &format!("{STORED} WHERE peer=x'{peer}'")).await
    }
    async fn compact_and_count(&self) -> i64 {
        self.compact(AUTHOR).await;
        self.entries_of(AUTHOR, AUTHOR).await
    }
    async fn restart_author(&mut self) {
        self.restart(AUTHOR).await;
        self.report_frontiers(PEER, AUTHOR).await;
    }
    async fn contact(&self, device: usize) {
        let end = |device: usize| {
            let key = self.keys[device].clone();
            let credentials = self.lineage.credentials(3, &key);
            (self.at(device), key, credentials)
        };
        let sessions = crate::network::link::testing::sessions(end(device), end(AUTHOR));
        drop(sessions.await.unwrap());
    }
}

#[tokio::test]
async fn devices_met_one_after_the_other_with_a_restart_in_between_all_count() {
    let mut devices = Devices::sealed_while_one_is_away().await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    assert_eq!(devices.compact_and_count().await, written);
    devices.restart_author().await;
    devices.meet(&[PEER, AWAY]).await;
    devices.report_what_they_follow(&[AWAY], AUTHOR).await;
    assert_eq!(devices.compact_and_count().await, 0);
}

#[tokio::test]
async fn a_contact_without_news_writes_nothing() {
    let mut devices = Devices::sealed_while_one_is_away().await;
    let forgotten = "DELETE FROM secure_follow_reports";
    devices.run_at(AUTHOR, forgotten).await;
    devices.restart(AUTHOR).await;
    devices.contact(PEER).await;
    assert_eq!(devices.reports_of(PEER).await, 1);
    let changes = "SELECT total_changes()";
    let before = scalar(devices.at(AUTHOR), changes).await;
    for _ in 0..3 {
        devices.contact(PEER).await;
    }
    assert_eq!(scalar(devices.at(AUTHOR), changes).await, before);

    devices.restart(AUTHOR).await;
    let before = scalar(devices.at(AUTHOR), changes).await;
    devices.contact(PEER).await;
    assert_eq!(scalar(devices.at(AUTHOR), changes).await, before);
}

#[tokio::test]
async fn a_crash_before_a_report_is_stored_leaves_its_seal_unsafe() {
    let mut devices = Devices::sealed_while_one_is_away().await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    devices.meet(&[PEER, AWAY]).await;
    let tip = devices.at(AWAY).followed_tip().await;
    devices.run_at(AUTHOR, NO_REPORT_IS_STORED).await;
    assert!(devices.report(AWAY, tip, AUTHOR).await.is_err());
    devices.restart_author().await;
    assert_eq!(devices.compact_and_count().await, written);
    devices.report(AWAY, tip, AUTHOR).await.unwrap();
    assert_eq!(devices.compact_and_count().await, 0);
}

#[tokio::test]
async fn a_crash_after_a_report_is_stored_only_delays_the_safe_seal() {
    let mut devices = Devices::sealed_while_one_is_away().await;
    devices.meet(&[PEER, AWAY]).await;
    let tip = devices.at(AWAY).followed_tip().await;
    devices.run_at(AUTHOR, NO_SEAL_BECOMES_SAFE).await;
    assert!(devices.report(AWAY, tip, AUTHOR).await.is_err());
    devices.restart_author().await;
    assert_eq!(scalar(devices.at(AUTHOR), SAFE).await, 0);
    assert_eq!(devices.compact_and_count().await, 0);
    assert_eq!(scalar(devices.at(AUTHOR), SAFE).await, 1);
}

#[derive(Clone, Copy, Debug)]
enum Returns {
    WithAnOlderTip,
    OnAnotherLine,
}

#[derive(Clone, Copy, Debug)]
enum Session {
    Breaks,
    Ends,
}

impl Devices {
    async fn author_knows_a_rival_that_lost() -> (Self, TipId) {
        for _ in 0..PAIRS {
            let devices = Self::sealed_while_one_is_away().await;
            let tip = devices.at(AUTHOR).followed_tip().await;
            let domain = devices.lineage.domain;
            let graph = devices.at(AUTHOR).tip_graph(domain).await.unwrap();
            let won = graph.parent_seal(tip).unwrap().unwrap().id().unwrap();
            devices.append(AWAY, &["items"], "<away>", "rival").await;
            if devices.seal(AWAY).await.id().unwrap() < won {
                continue;
            }
            let rival = devices.at(AWAY).followed_tip().await;
            let statements = crate::tests::all_tip_statements(devices.at(AWAY)).await;
            let told = devices.at(AUTHOR).receive_tip_statements(&statements).await;
            told.unwrap();
            assert_eq!(devices.at(AUTHOR).followed_tip().await, tip);
            devices.meet(&EVERYONE).await;
            return (devices, rival);
        }
        unreachable!("half of all pairs rank either way");
    }
}

#[tokio::test]
async fn a_device_that_returns_with_less_has_not_followed_until_it_catches_up() {
    for returns in [Returns::WithAnOlderTip, Returns::OnAnotherLine] {
        for session in [Session::Breaks, Session::Ends] {
            let (mut devices, rival) = Devices::author_knows_a_rival_that_lost().await;
            let context = format!("{returns:?}, its session {session:?}");
            let followed = devices.at(PEER).followed_tip().await;
            let returned = match returns {
                Returns::WithAnOlderTip => {
                    let domain = devices.lineage.domain;
                    let graph = devices.at(AUTHOR).tip_graph(domain).await.unwrap();
                    graph.parent_seal(followed).unwrap().unwrap().statement.tip
                }
                Returns::OnAnotherLine => rival,
            };
            let written = devices.entries_of(AUTHOR, AUTHOR).await;
            match session {
                Session::Breaks => devices.greet(PEER, returned, AUTHOR).await.unwrap(),
                Session::Ends => devices.report(PEER, returned, AUTHOR).await.unwrap(),
            }
            devices.restart_author().await;
            devices.report_what_they_follow(&[AWAY], AUTHOR).await;
            assert_eq!(devices.compact_and_count().await, written, "{context}");

            devices.report(PEER, followed, AUTHOR).await.unwrap();
            assert_eq!(devices.compact_and_count().await, 0, "{context}");
            devices.report(PEER, returned, AUTHOR).await.unwrap();
            assert_eq!(scalar(devices.at(AUTHOR), SAFE).await, 1, "{context}");
        }
    }
}

#[tokio::test]
async fn an_old_signature_does_not_confirm_a_seal_after_a_restore() {
    let mut devices = Devices::sealed_while_one_is_away().await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    let current = devices.at(PEER).followed_tip().await;
    let older = devices.at(AWAY).followed_tip().await;
    assert_ne!(older, current);
    devices.meet(&[PEER, AWAY]).await;
    devices.list_a_checkpoint(PEER).await;
    devices.exchange_statements(PEER, AUTHOR).await;
    devices.report(PEER, older, AUTHOR).await.unwrap();
    devices.restart_author().await;
    devices.report_what_they_follow(&[AWAY], AUTHOR).await;
    assert_eq!(devices.compact_and_count().await, written);
    devices.report(PEER, current, AUTHOR).await.unwrap();
    assert_eq!(devices.compact_and_count().await, 0);
}

#[tokio::test]
async fn the_report_of_a_device_goes_in_the_transaction_that_removes_it() {
    let devices = Devices::sealed_while_one_is_away().await;
    assert_eq!(devices.reports_of(AWAY).await, 1);
    let key = &devices.keys[AWAY];
    let removal = node_revocation(&devices.lineage, key, RevocationMode::Lost, Vec::new());
    devices.run_at(AUTHOR, NO_REPORT_IS_DELETED).await;
    let author = devices.at(AUTHOR);
    assert!(author.learn_revocations(&removal).await.is_err());
    assert!(!author.revocations().await.revokes(&key.public_key()));
    assert_eq!(devices.reports_of(AWAY).await, 1);

    devices.run_at(AUTHOR, "DROP TRIGGER stop").await;
    author.learn_revocations(&removal).await.unwrap();
    assert!(author.revocations().await.revokes(&key.public_key()));
    assert_eq!(devices.reports_of(AWAY).await, 0);
    assert_eq!(devices.reports_of(PEER).await, 1);
}

#[derive(Clone, Copy, Debug)]
enum Names {
    Person,
    Device,
}

impl Devices {
    fn removal_of_the_absent_device(&self, names: Names) -> RevocationSet {
        let [admin, absent] = [PEER, AWAY].map(|device| &self.keys[device]);
        let person = |key: &PrivateKey| {
            let credentials = self.lineage.admin_credentials(key, None);
            credentials.capabilities().0[0].capability.subject
        };
        let statement = Revocation {
            app: self.lineage.domain.app,
            issuer: person(admin),
            time: now().unwrap(),
            mode: RevocationMode::Lost,
            nodes: match names {
                Names::Person => Default::default(),
                Names::Device => [PeerId::of(absent.public_key())].into(),
            },
            identities: match names {
                Names::Person => [person(absent)].into(),
                Names::Device => Default::default(),
            },
            capabilities: Default::default(),
            cut: Vec::new(),
        };
        let mut credentials = self.lineage.admin_credentials(admin, None);
        let mut capability = credentials.0[0].capability.clone();
        let issues = rocky_credentials::Extended {
            issues: true,
            ..capability.extended().unwrap()
        };
        capability.extension = rocky_credentials::Extension::new(issues).unwrap();
        credentials.0[0] =
            rocky_credentials::SignedCapability::sign(capability, self.lineage.publisher())
                .unwrap();
        let signed = SignedRevocation::sign(
            statement,
            Signer::node(admin, &credentials).unwrap(),
            &credentials.capabilities(),
        );
        RevocationSet::try_from(vec![signed.unwrap()]).unwrap()
    }
    async fn a_device_that_joins_later_learns_the_removal(&self) {
        let known = self.at(AUTHOR).revocations().await;
        assert!(known.has_revocations());
        let later = now().unwrap() + MAX_CHAIN_LIFETIME + LIFETIME_SKEW + DAY;
        let publisher = self.lineage.publisher().public_key();
        let mut joining = RevocationSet::new();
        let learned = joining.merge(&known, publisher, self.lineage.domain.app, later);
        learned.unwrap();
        assert_eq!(joining, known);
    }
    async fn long_after_the_removal(&self) {
        let later = MAX_CHAIN_LIFETIME + LIFETIME_SKEW + DAY;
        let previous = crate::CLOCK_SKEW.with(|skew| skew.replace(later));
        let mut learned = Vec::new();
        for device in [AUTHOR, PEER] {
            let nothing_new = RevocationSet::new();
            learned.push(self.at(device).learn_revocations(&nothing_new).await);
        }
        crate::CLOCK_SKEW.with(|skew| skew.set(previous));
        for learned in learned {
            learned.unwrap();
        }
    }
}

#[tokio::test]
async fn a_removed_device_holds_back_nobody_now_or_after_its_removal_expired() {
    for names in [Names::Person, Names::Device] {
        for expired in [false, true] {
            let mut devices = Devices::sealed_while_one_is_away().await;
            let context = format!("the removal names the {names:?}, expired {expired}");
            let written = devices.entries_of(AUTHOR, AUTHOR).await;
            assert_eq!(devices.compact_and_count().await, written, "{context}");
            let removal = devices.removal_of_the_absent_device(names);
            for device in [AUTHOR, PEER] {
                let learns = devices.at(device).learn_revocations(&removal).await;
                learns.unwrap();
            }
            if expired {
                devices.long_after_the_removal().await;
                devices.restart_author().await;
                devices.a_device_that_joins_later_learns_the_removal().await;
            }
            devices.report_what_they_follow(&[PEER], AUTHOR).await;
            assert_eq!(devices.compact_and_count().await, 0, "{context}");
        }
    }
}

#[tokio::test]
async fn an_expired_removal_comes_from_an_admin_and_never_from_a_session() {
    let devices = Devices::sealed_while_one_is_away().await;
    let removal = devices.removal_of_the_absent_device(Names::Device);
    let statements: Vec<_> = removal.statements().cloned().collect();
    let author = devices.at(AUTHOR);
    let own = devices.lineage.credentials(3, &devices.keys[AUTHOR]);
    let later = MAX_CHAIN_LIFETIME + LIFETIME_SKEW + DAY;
    let previous = crate::CLOCK_SKEW.with(|skew| skew.replace(later));
    let in_a_session = author
        .learn_session_revocations(statements.clone(), &own)
        .await;
    let after_the_session = author.revocations().await;
    let from_an_admin = author.learn_revocations(&removal).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(previous));
    assert!(in_a_session.unwrap().is_none());
    assert!(!after_the_session.has_revocations());
    assert_eq!(from_an_admin.unwrap(), statements);
}

#[tokio::test]
async fn a_device_ahead_on_the_same_line_keeps_its_report() {
    let mut devices = Devices::sealed_while_one_is_away().await;
    devices.meet(&[PEER, AWAY]).await;
    devices
        .append(PEER, &["items"], "<peer>", "after the seal")
        .await;
    devices.seal(PEER).await;
    let ahead = devices.at(PEER).followed_tip().await;
    let statements = crate::tests::all_tip_statements(devices.at(PEER)).await;
    let not_followed_yet: Vec<_> = statements
        .into_iter()
        .filter(|statement| {
            !matches!(statement, TipStatement::Bookmark(moved) if moved.statement.to == Some(ahead))
        })
        .collect();
    let author = devices.at(AUTHOR);
    let told = author.receive_tip_statements(&not_followed_yet).await;
    told.unwrap();
    assert_ne!(author.followed_tip().await, ahead);
    devices.report(PEER, ahead, AUTHOR).await.unwrap();
    devices.restart_author().await;
    devices.report_what_they_follow(&[AWAY], AUTHOR).await;
    assert_eq!(devices.compact_and_count().await, 0);
}

#[tokio::test]
async fn a_warning_names_the_time_of_the_last_report_of_each_device() {
    let devices = Devices::sealed_while_one_is_away().await;
    devices.limit(AUTHOR, |used| used * 2).await;
    let awaited = async || {
        let awaited = devices.at(AUTHOR).devices_holding_back_relief().await;
        awaited
            .unwrap()
            .iter()
            .map(|device| device.last_report)
            .collect::<Vec<_>>()
    };
    devices
        .run_at(AUTHOR, "UPDATE secure_follow_reports SET reported_at=7")
        .await;
    assert_eq!(awaited().await, [Some(7)]);
    devices
        .run_at(AUTHOR, "DELETE FROM secure_follow_reports")
        .await;
    assert!(awaited().await.contains(&None));
}
