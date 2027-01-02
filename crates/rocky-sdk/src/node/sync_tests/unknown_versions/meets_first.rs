use super::*;
use rocky_core::TipId;
use std::sync::atomic::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OtherAdmin {
    Answers,
    CannotBeReached,
    Stalls,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhoneHas {
    ANetwork,
    NoNetwork,
}

struct ReturningPhone {
    root: tempfile::TempDir,
    hub: Arc<Hub>,
    people: [Arc<dyn crate::IdentityProvider>; 2],
    desk: Hosted,
    phone: Option<Hosted>,
    shared_tip: TipId,
}

const DESK: usize = FIRST;
const PHONE: usize = SECOND;

impl ReturningPhone {
    async fn whose_desk_sealed_meanwhile() -> Result<Self, Failure> {
        Self::that_also_knows(None).await
    }
    async fn that_also_knows(tablet: Option<&str>) -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let key = Arc::new(RootKey::generate());
        let people: [Arc<dyn crate::IdentityProvider>; 2] =
            [Arc::new(key.identity()), Arc::new(IdentityKey::generate())];
        let version_1 = Schema::parse(VERSION_1)?;
        let on = |admin: usize| -> Result<Configuration, Failure> {
            let configuration = Configuration::new(root.path().join(NAMES[admin]), &version_1)?;
            Ok(configuration
                .identity(people[admin].clone())
                .network(Network::Owned(hub.connector(NAMES[admin])))
                .sync(SyncMode::Manual))
        };
        let creates = Install::create(key.clone(), people[DESK].clone());
        let desk = Database::host(&on(DESK)?, creates, Arc::default()).await?;
        let invite = crate::Invite::new(crate::Access::Full);
        let joins = Install::Invited {
            code: desk.database.invite(invite).await?.code,
        };
        let phone = Database::host(&on(PHONE)?, joins, Arc::default()).await?;
        let person = phone.database.me().await?.person;
        desk.database.make_admin(person, key).await?;
        node_of(&phone)?.renew_now().await?;
        insert(&desk, "common").await?;
        for _ in ["the write", "its seal", "and the acknowledgement"] {
            phone.database.sync_now().await?;
            desk.database.sync_now().await?;
        }
        let shared_tip = node_of(&phone)?.replica.followed_tip().await;
        assert_eq!(node_of(&desk)?.replica.followed_tip().await, shared_tip);

        insert(&phone, "phone before").await?;
        if let Some(name) = tablet {
            let configuration = Configuration::new(root.path().join(name), &version_1)?
                .identity(Arc::new(IdentityKey::generate()))
                .network(Network::Owned(hub.connector(name)))
                .sync(SyncMode::Manual);
            let invite = crate::Invite::new(crate::Access::Full);
            let joins = Install::Invited {
                code: desk.database.invite(invite).await?.code,
            };
            let tablet = Database::host(&configuration, joins, Arc::default()).await?;
            let contact = tablet.database.contact().await?;
            phone.database.add_peer(&contact.uri).await?;
            tablet.database.close().await?;
        }
        phone.database.close().await?;
        insert(&desk, "desk").await?;
        assert!(node_of(&desk)?.seal_written().await?);
        Ok(Self {
            root,
            hub,
            people,
            desk,
            phone: None,
            shared_tip,
        })
    }
    async fn opens_a_new_version(
        &mut self,
        has: PhoneHas,
        other: OtherAdmin,
    ) -> Result<u64, Failure> {
        let apart = other == OtherAdmin::CannotBeReached;
        self.hub.set_down(NAMES[DESK], NAMES[PHONE], apart);
        self.hub
            .stall_peer(NAMES[DESK], other == OtherAdmin::Stalls);
        let passes = self.opens(Adds::Field.version_2()?, has).await?;
        write(&self.phone()?.database, TO_THE_FIELD).await?;
        self.hub.set_down(NAMES[DESK], NAMES[PHONE], false);
        self.hub.stall_peer(NAMES[DESK], false);
        Ok(passes)
    }
    async fn opens(&mut self, version: Schema, has: PhoneHas) -> Result<u64, Failure> {
        if let Some(open) = self.phone.take() {
            open.database.close().await?;
        }
        let configuration = self.configuration(&version, has)?;
        let opened = Database::host(&configuration, Install::Installed, Arc::default()).await?;
        let passes = node_of(&opened)?.passes_started.load(Ordering::SeqCst);
        self.phone = Some(opened);
        Ok(passes)
    }
    fn configuration(&self, version: &Schema, has: PhoneHas) -> Result<Configuration, Failure> {
        let configuration = Configuration::new(self.root.path().join(NAMES[PHONE]), version)?
            .identity(self.people[PHONE].clone())
            .sync(SyncMode::Manual);
        Ok(match has {
            PhoneHas::ANetwork => {
                configuration.network(Network::Owned(self.hub.connector(NAMES[PHONE])))
            }
            PhoneHas::NoNetwork => configuration,
        })
    }
    fn phone(&self) -> Result<&Hosted, Failure> {
        self.phone.as_ref().ok_or_else(|| "closed".into())
    }
    async fn seals_of_the_shared_tip(&self, admin: &Hosted) -> Result<usize, Failure> {
        let node = node_of(admin)?;
        let graph = node.replica.shared_tip_graph(node.domain().scope).await?;
        let seals = graph.seals().iter();
        Ok(seals
            .filter(|seal| seal.statement.tip == self.shared_tip)
            .count())
    }
    async fn close(mut self) -> Result<(), Failure> {
        if let Some(phone) = self.phone.take() {
            phone.database.close().await?;
        }
        self.desk.database.close().await?;
        Ok(())
    }
}

async fn insert(admin: &Hosted, key: &str) -> Result<(), Failure> {
    let insert = format!("INSERT INTO items(key,title) VALUES('{key}','t')");
    write(&admin.database, &insert).await
}

async fn keys(admin: &Hosted) -> Result<Vec<String>, Failure> {
    let sql = "SELECT key FROM items ORDER BY key";
    let rows = admin.database.query(sql, Vec::new()).await?;
    let rows = rows.collect().await?;
    rows.iter().map(|row| Ok(row.get_at(0)?)).collect()
}

async fn in_a_local_set(
    test: impl std::future::Future<Output = Result<(), Failure>>,
) -> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(test).await
}

#[tokio::test]
async fn a_returning_phone_publishes_its_version_on_top_of_what_the_others_sealed()
-> Result<(), Failure> {
    in_a_local_set(async {
        let mut pair = ReturningPhone::whose_desk_sealed_meanwhile().await?;
        let passes = pair
            .opens_a_new_version(PhoneHas::ANetwork, OtherAdmin::Answers)
            .await?;
        for _ in ["the version", "the writes", "and what follows from them"] {
            pair.phone()?.database.sync_now().await?;
            pair.desk.database.sync_now().await?;
        }
        for admin in [&pair.desk, pair.phone()?] {
            assert_eq!(pair.seals_of_the_shared_tip(admin).await?, 1);
            assert_eq!(admin.database.held_changes().await?.len(), 0);
            let expected = ["common", "desk", "first", "phone before"];
            assert_eq!(keys(admin).await?, expected);
        }
        assert!(passes > 0);
        pair.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_phone_meets_the_desk_although_a_device_before_it_never_answers() -> Result<(), Failure> {
    const TABLET: &str = "tablet";
    in_a_local_set(async {
        let mut pair = loop {
            let pair = ReturningPhone::that_also_knows(Some(TABLET)).await?;
            let desk = rocky_secure::PeerId::of(node_of(&pair.desk)?.replica.node_key());
            let path = pair.root.path().join(NAMES[PHONE]);
            let file = rocky_secure::ReplicaFile::check(&path.join("rocky.sqlite")).await?;
            let contacts = Settings::load_from(&file)?.unresolved_contacts();
            drop(file);
            assert_eq!(contacts.len(), 2);
            if contacts[0].0 != desk {
                break pair;
            }
            pair.close().await?;
        };
        pair.hub.stall_peer(TABLET, true);
        pair.opens(Adds::Field.version_2()?, PhoneHas::ANetwork)
            .await?;
        write(&pair.phone()?.database, TO_THE_FIELD).await?;
        let expected = ["common", "desk", "first", "phone before"];
        assert_eq!(keys(pair.phone()?).await?, expected);
        assert_eq!(pair.seals_of_the_shared_tip(pair.phone()?).await?, 1);
        pair.close().await
    })
    .await
}

#[tokio::test]
async fn a_phone_publishes_only_after_a_running_check_of_missed_seals() -> Result<(), Failure> {
    const MORE_THAN_THE_MEETING_CHECKS: usize = 40;
    const LONGER_THAN_A_PUBLICATION_TAKES: usize = 200;
    in_a_local_set(async {
        let mut pair = ReturningPhone::whose_desk_sealed_meanwhile().await?;
        for number in 0..MORE_THAN_THE_MEETING_CHECKS {
            insert(&pair.desk, &format!("sealed {number}")).await?;
            assert!(node_of(&pair.desk)?.seal_written().await?);
        }
        let directory = pair.root.path().join(NAMES[PHONE]);
        let (mut publishing, publish) =
            crate::pause::arm(&directory, crate::pause::Point::PublishingSchema);
        let (checking, check) =
            crate::pause::arm(&directory, crate::pause::Point::CheckingMissedSeals);
        let version_2 = pair.configuration(&Adds::Field.version_2()?, PhoneHas::ANetwork)?;
        let opening = Database::host(&version_2, Install::Installed, Arc::default());
        let meanwhile = async {
            checking.await?;
            for number in 0..LONGER_THAN_A_PUBLICATION_TAKES {
                insert(&pair.desk, &format!("meanwhile {number}")).await?;
            }
            let published_during_the_check = publishing.try_recv().is_ok();
            check.send(()).map_err(|()| "the check stopped")?;
            if !published_during_the_check {
                publishing.await?;
            }
            publish.send(()).map_err(|()| "the phone stopped opening")?;
            Ok::<_, Failure>(published_during_the_check)
        };
        let (opened, published_during_the_check) = tokio::join!(opening, meanwhile);
        pair.phone = Some(opened?);
        assert!(!published_during_the_check?);
        pair.close().await
    })
    .await
}

#[tokio::test]
async fn nobody_reaches_a_phone_while_it_publishes_its_version() -> Result<(), Failure> {
    in_a_local_set(async {
        let mut pair = ReturningPhone::whose_desk_sealed_meanwhile().await?;
        let directory = pair.root.path().join(NAMES[PHONE]);
        let (publishing, publish) =
            crate::pause::arm(&directory, crate::pause::Point::PublishingSchema);
        let version_2 = pair.configuration(&Adds::Field.version_2()?, PhoneHas::ANetwork)?;
        let opening = Database::host(&version_2, Install::Installed, Arc::default());
        let meanwhile = async {
            publishing.await?;
            insert(&pair.desk, "meanwhile").await?;
            let reached = pair.desk.database.sync_now().await.is_ok();
            publish.send(()).map_err(|()| "the phone stopped opening")?;
            Ok::<_, Failure>(reached)
        };
        let (opened, reached) = tokio::join!(opening, meanwhile);
        pair.phone = Some(opened?);
        for _ in ["the version", "the writes", "and what follows from them"] {
            pair.phone()?.database.sync_now().await?;
            pair.desk.database.sync_now().await?;
        }
        for admin in [&pair.desk, pair.phone()?] {
            let expected = ["common", "desk", "meanwhile", "phone before"];
            assert_eq!(keys(admin).await?, expected);
            assert_eq!(admin.database.held_changes().await?.len(), 0);
        }
        assert!(!reached?);
        pair.close().await
    })
    .await
}

#[tokio::test]
async fn a_phone_publishes_its_version_alone_when_nobody_can_be_met() -> Result<(), Failure> {
    in_a_local_set(async {
        for (has, other) in [
            (PhoneHas::NoNetwork, OtherAdmin::Answers),
            (PhoneHas::ANetwork, OtherAdmin::CannotBeReached),
        ] {
            let mut pair = ReturningPhone::whose_desk_sealed_meanwhile().await?;
            let passes = pair.opens_a_new_version(has, other).await?;
            assert_eq!(passes > 0, has == PhoneHas::ANetwork, "{has:?}");
            let expected = ["common", "first", "phone before"];
            assert_eq!(keys(pair.phone()?).await?, expected, "{has:?}");
            pair.close().await?;
        }
        Ok(())
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_phone_stops_waiting_for_an_admin_that_stalls() -> Result<(), Failure> {
    in_a_local_set(async {
        let mut pair = ReturningPhone::whose_desk_sealed_meanwhile().await?;
        let passes = pair
            .opens_a_new_version(PhoneHas::ANetwork, OtherAdmin::Stalls)
            .await?;
        assert!(passes > 0);
        let expected = ["common", "first", "phone before"];
        assert_eq!(keys(pair.phone()?).await?, expected);
        pair.close().await
    })
    .await
}

#[tokio::test]
async fn an_opening_that_publishes_nothing_or_is_alone_meets_nobody() -> Result<(), Failure> {
    in_a_local_set(async {
        let mut pair = ReturningPhone::whose_desk_sealed_meanwhile().await?;
        let same = Schema::parse(VERSION_1)?;
        assert_eq!(pair.opens(same, PhoneHas::ANetwork).await?, 0);
        pair.close().await?;

        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let key = Arc::new(RootKey::generate());
        let owner: Arc<dyn crate::IdentityProvider> = Arc::new(key.identity());
        let on = |version: &Schema| -> Result<Configuration, Failure> {
            Ok(Configuration::new(root.path().join("alone"), version)?
                .identity(owner.clone())
                .network(Network::Owned(hub.connector("alone")))
                .sync(SyncMode::Manual))
        };
        let creates = Install::create(key, owner.clone());
        let version_1 = Schema::parse(VERSION_1)?;
        let created = Database::host(&on(&version_1)?, creates, Arc::default()).await?;
        created.database.close().await?;
        let version_2 = Adds::Field.version_2()?;
        let opened = Database::host(&on(&version_2)?, Install::Installed, Arc::default()).await?;
        assert_eq!(node_of(&opened)?.passes_started.load(Ordering::SeqCst), 0);
        write(&opened.database, TO_THE_FIELD).await?;
        opened.database.close().await?;
        Ok(())
    })
    .await
}
