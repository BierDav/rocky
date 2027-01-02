use super::*;
use crate::network::link::{Admitted, testing};
use crate::replica::Class;
use std::time::Duration;

type Replica = EncryptedReplica<Employees>;

const BUSY: Duration = Duration::from_secs(11);
const BACKLOG: u16 = 150;
const QUOTA: usize = MAX_SECURE_FRAME / 2;

async fn open(f: &Fixture, dir: &Scratch, node: &PrivateKey) -> Replica {
    EncryptedReplica::open(
        dir.path().join(format!("{}.db", node.public_key())),
        f.app(),
        f.config(node, f.full(), &[f.public, f.private]),
    )
    .await
    .unwrap()
}
async fn author(replica: &Replica, f: &Fixture, scope: ResourceScope, row: u16) {
    let mut id = [9; 32];
    id[..2].copy_from_slice(&row.to_be_bytes());
    id[2] = u8::from(scope == f.private);
    let after = if scope == f.private {
        f.app().salary(&row.to_string())
    } else {
        f.app().name(&format!("entry {row}"))
    };
    replica
        .author(
            id,
            vec![RowChange {
                scope,
                row: id,
                before: None,
                after: Some(after),
            }],
            vec![],
        )
        .await
        .unwrap();
}
async fn held(replica: &Replica, scope: ResourceScope) -> u64 {
    replica
        .frontier(scope)
        .await
        .unwrap()
        .logs
        .iter()
        .map(|log| log.held)
        .sum()
}
async fn keep_busy(replica: Replica, stop: tokio::sync::watch::Receiver<bool>) {
    while !*stop.borrow() {
        let held = replica.inner.lock(Class::Background).await;
        rocky_platform::time::sleep(BUSY).await;
        drop(held);
        tokio::task::yield_now().await;
    }
}
async fn admitted(
    (client, client_key): (&Replica, &PrivateKey),
    (server, server_key): (&Replica, &PrivateKey),
    f: &Fixture,
    attempts: usize,
) -> (Option<(Admitted, Admitted)>, Vec<String>) {
    let mut failures = Vec::new();
    for _ in 0..attempts {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (dialed, accepted) = testing::links(
            near,
            far,
            (
                client,
                client_key.clone(),
                f.credentials(client_key, f.full()),
            ),
            (
                server,
                server_key.clone(),
                f.credentials(server_key, f.full()),
            ),
        )
        .await;
        match (dialed, accepted) {
            (Ok(dialed), Ok(accepted)) => return (Some((dialed, accepted)), failures),
            (dialed, accepted) => {
                failures.push(format!(
                    "{:?} / {:?}",
                    dialed.err().map(|error| error.to_string()),
                    accepted.err().map(|error| error.to_string())
                ));
                rocky_platform::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    (None, failures)
}

#[tokio::test(start_paused = true)]
async fn a_backlog_reaches_a_peer_whose_storage_stays_busy_past_each_read_deadline() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (native, browser) = (PrivateKey::new(), PrivateKey::new());
    let device = open(&f, &dir, &native).await;
    let peer = open(&f, &dir, &browser).await;
    let scopes = [f.public, f.private];
    for scope in scopes {
        for row in 0..BACKLOG {
            author(&device, &f, scope, row).await;
        }
    }
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let busy = rocky_platform::task::spawn(keep_busy(peer.clone(), stopped));
    let (link, failures) = admitted((&device, &native), (&peer, &browser), &f, 8).await;
    let Some((dialed, accepted)) = link else {
        panic!("a busy but working peer never admitted the link: {failures:?}");
    };
    let (dialed, accepted) = testing::greeted((dialed, &device), (accepted, &peer))
        .await
        .unwrap();
    let handle = dialed.channels.handle.clone();
    let (served, mut incoming) = tokio::sync::mpsc::channel(4);
    rocky_platform::task::spawn(dialed.drive(tokio::sync::mpsc::channel(1).0));
    rocky_platform::task::spawn(accepted.drive(served));
    let serving = {
        let peer = peer.clone();
        rocky_platform::task::spawn(async move {
            while let Some(mut session) = incoming.recv().await {
                let peer = peer.clone();
                rocky_platform::task::spawn(async move {
                    let _ended_by_the_requester = session.serve_to_end(&peer).await;
                });
            }
        })
    };
    for scope in scopes {
        let mut reached = held(&peer, scope).await;
        for attempt in 0.. {
            assert!(attempt < 64, "the push of {scope:?} stalled at {reached}");
            let mut session = handle.open().await.unwrap();
            let pushed = session.push(&device, scope, QUOTA).await;
            let _closed_unless_the_request_already_ended_it = session.close().await;
            match pushed {
                Ok(pushed) if !pushed.exhausted => break,
                Ok(_) => {}
                Err(error) => assert!(
                    matches!(&error, Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut),
                    "only the request's lifetime ends it: {error}"
                ),
            }
            let now = held(&peer, scope).await;
            assert!(
                now > reached,
                "attempt {attempt} on {scope:?} left the peer at {reached}: the next one would resend the same page"
            );
            reached = now;
        }
    }
    stop.send_replace(true);
    busy.await.unwrap();
    serving.abort();
    for scope in scopes {
        let own = device.frontier(scope).await.unwrap();
        assert_eq!(
            peer.frontier(scope).await.unwrap(),
            own,
            "the peer holds the whole backlog of {scope:?}"
        );
        assert!(own.logs.iter().all(|log| log.applied == u64::from(BACKLOG)));
    }
}

const PAST_THE_HEARTBEAT: Duration = Duration::from_secs(5);

struct Ends {
    device: Replica,
    peer: Replica,
    handle: crate::network::link::channels::Handle,
    incoming: tokio::sync::mpsc::Receiver<crate::network::NativeSession>,
}

async fn linked(f: &Fixture, dir: &Scratch) -> Ends {
    let (near, far) = (PrivateKey::new(), PrivateKey::new());
    let device = open(f, dir, &near).await;
    let peer = open(f, dir, &far).await;
    let (link, failures) = admitted((&device, &near), (&peer, &far), f, 1).await;
    let Some((dialed, accepted)) = link else {
        panic!("two idle devices never admitted the link: {failures:?}");
    };
    let (dialed, accepted) = testing::greeted((dialed, &device), (accepted, &peer))
        .await
        .unwrap();
    let handle = dialed.channels.handle.clone();
    let (served, incoming) = tokio::sync::mpsc::channel(4);
    rocky_platform::task::spawn(dialed.drive(tokio::sync::mpsc::channel(1).0));
    rocky_platform::task::spawn(accepted.drive(served));
    Ends {
        device,
        peer,
        handle,
        incoming,
    }
}

impl Ends {
    async fn trade(&mut self, scope: ResourceScope) {
        let mut session = self.handle.open().await.unwrap();
        let exchange = async {
            session.trade(&self.device, scope, QUOTA).await.unwrap();
            session.close().await.unwrap();
        };
        let serve = async {
            let mut serving = self.incoming.recv().await.unwrap();
            serving.serve_to_end(&self.peer).await.unwrap();
        };
        tokio::join!(exchange, serve);
    }

    async fn trade_while_own_storage_is_busy(&mut self, scope: ResourceScope) {
        let Self {
            device,
            peer,
            handle,
            incoming,
        } = self;
        let mut session = handle.open().await.unwrap();
        let windows = testing::every_row_window(&session).await.unwrap();
        let trading = session.trade(device, scope, QUOTA);
        let waiting_for_storage = async {
            until_every_task_waits().await;
            let busy = device.inner.lock(Class::Background).await;
            drop(windows);
            rocky_platform::time::sleep(PAST_THE_HEARTBEAT).await;
            assert!(
                !handle.is_closed(),
                "a heartbeat ahead of its channel made the peer end the whole link"
            );
            let mut serving = incoming
                .try_recv()
                .expect("the peer learns of the channel while the request still waits for storage");
            let peer = peer.clone();
            rocky_platform::task::spawn(async move {
                let _ended_by_the_requester = serving.serve_to_end(&peer).await;
            });
            drop(busy);
        };
        let (traded, ()) = tokio::join!(trading, waiting_for_storage);
        assert!(!traded.unwrap().exhausted);
        session.close().await.unwrap();
        assert!(!handle.is_closed());
    }
}

async fn until_every_task_waits() {
    rocky_platform::time::sleep(Duration::from_millis(1)).await;
}

#[tokio::test(start_paused = true)]
async fn two_new_devices_keep_their_link_while_the_first_request_waits_for_storage() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let mut ends = linked(&f, &dir).await;
    author(&ends.peer, &f, f.public, 0).await;
    ends.trade_while_own_storage_is_busy(f.public).await;
    assert_eq!(held(&ends.device, f.public).await, 1);
}

#[tokio::test(start_paused = true)]
async fn known_devices_keep_their_link_while_a_later_request_waits_for_storage() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let mut ends = linked(&f, &dir).await;
    author(&ends.peer, &f, f.public, 0).await;
    ends.trade(f.public).await;
    assert_eq!(held(&ends.device, f.public).await, 1);
    author(&ends.peer, &f, f.public, 1).await;
    ends.trade_while_own_storage_is_busy(f.public).await;
    assert_eq!(held(&ends.device, f.public).await, 2);
}
