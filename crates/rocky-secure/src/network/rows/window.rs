use super::*;
use crate::network::link::channels::{ROW_WINDOW_BYTES, ROW_WINDOW_MESSAGES};

const PAGES: usize = 24;
const WEIGHT: usize = 2 * 1024 * 1024;

#[cfg(feature = "qualification")]
thread_local! {
    static PEAK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(feature = "qualification")]
pub fn take_row_window_peak() -> (usize, usize) {
    PEAK.with(|peak| peak.replace((0, 0)))
}

#[derive(Default)]
pub(super) struct Window {
    messages: usize,
    pages: usize,
    bytes: usize,
    weight: usize,
}

impl Window {
    pub(super) fn charge(&mut self, bytes: usize, page: Option<usize>) -> Result<(), Error> {
        self.messages += 1;
        self.bytes += bytes.next_multiple_of(4096);
        if let Some(weight) = page {
            self.pages += 1;
            self.weight = self.weight.saturating_add(weight);
        }
        if self.messages > ROW_WINDOW_MESSAGES
            || self.pages > PAGES
            || self.bytes > ROW_WINDOW_BYTES
            || self.weight > WEIGHT
        {
            return Err(denied("row window quota"));
        }
        Ok(())
    }

    pub(super) fn full(&self) -> bool {
        self.messages == ROW_WINDOW_MESSAGES
            || self.pages == PAGES
            || self.bytes + MAX_SECURE_FRAME > ROW_WINDOW_BYTES
            || self.weight + MAX_PAGE_BYTES > WEIGHT
    }
}

pub(super) enum Reply {
    Page(Box<RangePage>),
    Replan,
    Exhausted,
}

pub(super) struct Grant {
    start: usize,
    budget: usize,
    window: Window,
}

impl Grant {
    pub(super) fn new(session: &NativeSession, budget: usize) -> Self {
        Self {
            start: session.remaining,
            budget: budget.min(session.remaining),
            window: Window::default(),
        }
    }

    pub(super) fn remaining(&self, session: &NativeSession) -> usize {
        self.budget.saturating_sub(self.start - session.remaining)
    }

    pub(super) fn fits(
        &self,
        session: &NativeSession,
        chains: &[ChainMessage],
        page: &RangePage,
    ) -> Result<bool, Error> {
        let reserve = crate::replica::roles::MAX_SCOPE_FRONTIER_BYTES + 4096;
        let available = self.remaining(session).saturating_sub(reserve);
        if available >= (chains.len() + 1) * (MAX_SECURE_FRAME + 4096) {
            return Ok(true);
        }
        let mut required = encode(page)?.len() + 4096;
        for chain in chains {
            required += encode(chain)?.len() + 4096;
        }
        Ok(required <= available)
    }

    pub(super) async fn send(
        &mut self,
        session: &mut NativeSession,
        message: impl Into<Message>,
        page: Option<usize>,
        last: bool,
    ) -> Result<(), Error> {
        let before = session.remaining;
        session
            .dispatch(message.into(), QueueClass::RowWindow)
            .await?;
        self.window.charge(before - session.remaining, page)?;
        #[cfg(feature = "qualification")]
        PEAK.with(|peak| {
            let (pages, bytes) = peak.get();
            peak.set((pages.max(self.window.pages), bytes.max(self.window.bytes)));
        });
        if !last && self.window.full() {
            self.flush(session).await?;
        }
        Ok(())
    }

    pub(super) async fn flush(&mut self, session: &mut NativeSession) -> Result<(), Error> {
        if self.window.messages == 0 {
            return Ok(());
        }
        session.send(RowMessage::Flush).await?;
        match session.row_message().await? {
            Message::Rows(RowMessage::Credit { through }) if through == session.sent => {
                if self.window.pages > 0 {
                    session.transfer.advance();
                    if let SessionIo::Channel(io) = &session.stream {
                        io.record_peer_window_progress();
                    }
                }
                self.window = Window::default();
                Ok(())
            }
            _ => Err(denied("invalid row credit")),
        }
    }
}

impl NativeSession {
    pub(super) async fn range_reply<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        window: &mut Window,
        quota: usize,
    ) -> Result<Reply, Error> {
        loop {
            let before = self.remaining;
            let message = self.row_message().await?;
            if let SessionIo::Channel(io) = &self.stream {
                io.require_open()?;
            }
            let bytes = before - self.remaining;
            match message {
                Message::Chains(chains) => {
                    window.charge(bytes, None)?;
                    self.learn_chains(chains);
                    if self.carried_chain_bytes() > 2 * MAX_SECURE_FRAME {
                        return Err(denied("row chain quota"));
                    }
                }
                Message::Rows(RowMessage::Flush) if window.full() || window.pages > 0 => {
                    replica.flush().await?;
                    #[cfg(test)]
                    self.cut_at(RowCut::BeforeCredit)?;
                    self.send(RowMessage::Credit {
                        through: self.received,
                    })
                    .await?;
                    #[cfg(test)]
                    self.cut_at(RowCut::AfterCredit)?;
                    *window = Window::default();
                }
                Message::Rows(RowMessage::Replan) if window.messages == 0 => {
                    self.finish_oldest_request("changed");
                    return Ok(Reply::Replan);
                }
                Message::Rows(RowMessage::Stop) => {
                    self.chains.forget_received();
                    self.finish_oldest_request("exhausted");
                    return Ok(Reply::Exhausted);
                }
                Message::Rows(RowMessage::RangeFrames {
                    frontier,
                    frames,
                    voids,
                    next,
                    behind,
                    state,
                }) => {
                    let next = next.map(|cursor| *cursor);
                    let page = RangePage {
                        scope: frontier.scope,
                        frontier,
                        frames,
                        voids,
                        next,
                        behind,
                        state: state.map(|value| *value),
                    };
                    let weight = page.weight();
                    if weight > quota || page.frames.len() + page.voids.len() > MAX_SECURE_PAGE {
                        return Err(denied("native page quota"));
                    }
                    window.charge(bytes, Some(weight))?;
                    if next.is_none() {
                        self.finish_oldest_request("ok");
                    }
                    return Ok(Reply::Page(Box::new(page)));
                }
                Message::Refused { reason } => {
                    self.finish_oldest_request("refused");
                    return Err(Error::Application(Box::new(reason)));
                }
                Message::Close { reason } => return Err(link::refusal(reason)),
                _ => return Err(denied("unexpected range response")),
            }
        }
    }
}

impl RangePage {
    pub(super) fn weight(&self) -> usize {
        self.frames
            .iter()
            .map(EncryptedFrame::weight)
            .chain(self.voids.iter().map(SignedVoid::weight))
            .fold(0, usize::saturating_add)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn row_window_waiting_for_credit_times_out_on_a_silent_channel() {
        let channels = link::channels::tests::channels();
        let mut session = channels
            .accept(link::Frame {
                channel: 2,
                through: Vec::new(),
                direction: true,
                message: link::Message::Channel(link::channels::Packet::Open { generation: 0 }),
            })
            .unwrap()
            .unwrap();
        let mut grant = Grant::new(&session, MAX_SECURE_BYTES);
        for _ in 1..PAGES {
            grant.window.charge(1024, Some(1)).unwrap();
        }
        let result = grant
            .send(&mut session, RowMessage::Stop, Some(1), false)
            .await;
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        let SessionIo::Channel(io) = &session.stream else {
            panic!("channel")
        };
        assert!(io.require_open().is_err());
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn row_window_working_alone_cannot_replace_credit() {
        let channels = link::channels::tests::channels();
        let packet = |packet| link::Frame {
            channel: 2,
            through: Vec::new(),
            direction: true,
            message: link::Message::Channel(packet),
        };
        let mut session = channels
            .accept(packet(link::channels::Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let mut grant = Grant::new(&session, MAX_SECURE_BYTES);
        for _ in 1..PAGES {
            grant.window.charge(1024, Some(1)).unwrap();
        }
        let start = tokio::time::Instant::now();
        let _deadline = session.transfer.start();
        let working = async {
            loop {
                tokio::time::sleep(WORKING_INTERVAL).await;
                channels
                    .accept(packet(link::channels::Packet::Working { generation: 0 }))
                    .unwrap();
            }
        };
        let result = tokio::select! {
            biased;
            result = grant.send(&mut session, RowMessage::Stop, Some(1), false) => result,
            () = working => unreachable!(),
            () = tokio::time::sleep(REQUEST_LIMIT * 2) => panic!("credit wait never ended"),
        };
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), REQUEST_LIMIT);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn row_window_wait_before_pull_does_not_consume_the_transfer_deadline() {
        wait_for_window(false).await;
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn row_window_wait_before_upload_does_not_consume_either_transfer_deadline() {
        wait_for_window(true).await;
    }

    #[cfg(not(target_family = "wasm"))]
    struct Transfer {
        _root: rocky_platform::fs::Scratch,
        source: EncryptedReplica<crate::tests::employees_app::Employees>,
        target: EncryptedReplica<crate::tests::employees_app::Employees>,
        client: NativeSession,
        server: NativeSession,
        scope: ResourceScope,
        quota: usize,
    }

    #[cfg(not(target_family = "wasm"))]
    async fn transfer(upload: bool) -> Transfer {
        use crate::tests::{Fixture, change};

        let f = Fixture::new();
        let root = rocky_platform::fs::Scratch::new().await;
        let scope = f.public;
        let (writer, reader) = (PrivateKey::new(), PrivateKey::new());
        let source = EncryptedReplica::open(
            &root.path().join("source.db"),
            f.app(),
            f.config(&writer, f.full(), &[scope]),
        )
        .await
        .unwrap();
        let target = EncryptedReplica::open(
            &root.path().join("target.db"),
            f.app(),
            f.config(&reader, f.full(), &[scope]),
        )
        .await
        .unwrap();
        let mut quota = 0;
        for key in 1..=2 {
            let frame = source
                .author(
                    [key; 32],
                    vec![change(scope, key, None, Some(f.app().name("one")))],
                    vec![],
                )
                .await
                .unwrap();
            quota = quota.max(frame.weight());
        }
        let from = (&source, writer.clone(), f.credentials(&writer, f.full()));
        let to = (&target, reader.clone(), f.credentials(&reader, f.full()));
        let (caller, responder) = if upload { (from, to) } else { (to, from) };
        let (client, server) = link::testing::sessions(caller, responder).await.unwrap();
        Transfer {
            _root: root,
            source,
            target,
            client,
            server,
            scope,
            quota,
        }
    }

    #[cfg(not(target_family = "wasm"))]
    async fn occupy_windows(receiver: &NativeSession) -> [tokio::sync::OwnedSemaphorePermit; 2] {
        let SessionIo::Channel(io) = &receiver.stream else {
            panic!("channel")
        };
        [
            io.row_window().await.unwrap(),
            io.row_window().await.unwrap(),
        ]
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_queued_upload_has_time_to_prepare_its_range_after_the_window_is_free() {
        let mut pair = transfer(true).await;
        let held = occupy_windows(&pair.server).await;
        let delay = async {
            tokio::time::sleep(REQUEST_LIMIT + REQUEST_LIMIT / 2 - TIMEOUT).await;
            let storage = pair
                .target
                .inner
                .lock(crate::replica::Class::Background)
                .await;
            drop(held);
            tokio::time::sleep(TIMEOUT * 2).await;
            drop(storage);
        };
        let (pushed, served, ()) = tokio::join!(
            pair.client.upload(&pair.source, pair.scope, pair.quota),
            pair.server.serve_once(&pair.target),
            delay
        );
        assert_eq!(pushed.unwrap().frames, 2);
        served.unwrap();
        assert_eq!(
            pair.source.frontier(pair.scope).await.unwrap(),
            pair.target.frontier(pair.scope).await.unwrap()
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn an_abandoned_upload_releases_its_channel_before_a_window_is_free() {
        let mut pair = transfer(true).await;
        let held = occupy_windows(&pair.server).await;
        let cancel = async {
            pair.client
                .send(RowMessage::Upload {
                    scope: pair.scope,
                    quota: pair.quota,
                })
                .await
                .unwrap();
            assert!(matches!(
                pair.client.reply::<RowMessage>().await.unwrap(),
                RowMessage::Queued
            ));
            pair.client.close().await.unwrap();
        };
        let served = tokio::time::timeout(REQUEST_LIMIT, async {
            let mailbox = crate::tests::delivery::Port::default();
            let ((), served) =
                tokio::join!(cancel, pair.server.serve_all(&pair.target, &mailbox, None));
            served.expect("a caller that gave up is no failure of the link");
            pair.server.close().await.unwrap();
        })
        .await;
        assert!(served.is_ok(), "an ended upload kept waiting for a window");
        drop(held);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn other_transfers_cannot_keep_a_never_granted_upload_queued_forever() {
        let start = rocky_platform::time::Instant::now();
        let (advancing, progress) = tokio::sync::watch::channel(start);
        let queued = deadline::Limit::Queued {
            since: start,
            progress,
        };
        let maximum = TIMEOUT * (MAX_SECURE_BYTES / IO_CHUNK) as u32;
        let competing = async {
            loop {
                tokio::time::sleep(REQUEST_LIMIT / 2).await;
                advancing.send_replace(rocky_platform::time::Instant::now());
            }
        };
        tokio::select! {
            result = queued.run(std::future::pending::<Result<(), Error>>()) => assert!(result.is_err()),
            () = competing => unreachable!(),
            () = tokio::time::sleep(maximum + REQUEST_LIMIT) => panic!("a new transfer revived the queue"),
        }
        assert_eq!(start.elapsed(), maximum);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn repeated_queue_notices_cannot_postpone_an_upload_indefinitely() {
        let Transfer {
            mut client,
            mut server,
            scope,
            quota,
            source,
            _root,
            ..
        } = transfer(true).await;
        let parked = async {
            assert!(matches!(
                server.reply::<RowMessage>().await.unwrap(),
                RowMessage::Upload { .. }
            ));
            server.send(RowMessage::Queued).await.unwrap();
            server.send(RowMessage::Queued).await.unwrap();
        };
        let ((), result) = tokio::join!(parked, client.upload(&source, scope, quota));
        assert!(
            matches!(result, Err(Error::Rejected(reason)) if reason == "unexpected range request")
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn queued_upload_working_signals_do_not_replace_the_first_range() {
        let mut pair = transfer(true).await;
        let parked = async {
            assert!(matches!(
                pair.server.reply::<RowMessage>().await.unwrap(),
                RowMessage::Upload { .. }
            ));
            pair.server.send(RowMessage::Queued).await.unwrap();
            pair.server.working().await
        };
        let start = tokio::time::Instant::now();
        let result = tokio::select! {
            result = pair.client.upload(&pair.source, pair.scope, pair.quota) => result,
            result = parked => panic!("worker ended: {result:?}"),
            () = tokio::time::sleep(REQUEST_LIMIT * 2) => panic!("queue notice never expired"),
        };
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), REQUEST_LIMIT);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_granted_upload_still_needs_a_range_within_one_request_lifetime() {
        let mut pair = transfer(true).await;
        let parked = async {
            assert!(matches!(
                pair.server.reply::<RowMessage>().await.unwrap(),
                RowMessage::Upload { .. }
            ));
            pair.server.send(RowMessage::Queued).await.unwrap();
            let working = pair.server.working();
            let grant = async {
                tokio::time::sleep(REQUEST_LIMIT / 2).await;
                pair.server.send(RowMessage::Granted).await.unwrap();
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = grant => unreachable!(),
                result = working => panic!("worker ended: {result:?}"),
            }
        };
        let start = tokio::time::Instant::now();
        let result = tokio::select! {
            result = pair.client.upload(&pair.source, pair.scope, pair.quota) => result,
            () = parked => unreachable!(),
            () = tokio::time::sleep(REQUEST_LIMIT * 2) => panic!("missing range never expired"),
        };
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), REQUEST_LIMIT + REQUEST_LIMIT / 2);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn row_upload_reports_work_while_the_first_page_waits_for_storage() {
        let mut pair = transfer(true).await;
        let receive = async {
            let message = pair.server.answered_request().await.unwrap();
            assert!(matches!(&message, Message::Rows(RowMessage::Upload { .. })));
            let held = pair
                .source
                .inner
                .lock(crate::replica::Class::Background)
                .await;
            let release = async move {
                tokio::time::sleep(TIMEOUT + WORKING_INTERVAL).await;
                drop(held);
            };
            let (served, ()) = tokio::join!(
                pair.server.respond(&pair.target, message, None, None),
                release
            );
            served.unwrap();
        };
        let (pushed, ()) = tokio::join!(
            pair.client.upload(&pair.source, pair.scope, pair.quota),
            receive
        );
        assert_eq!(pushed.unwrap().frames, 2);
        assert_eq!(
            pair.source.frontier(pair.scope).await.unwrap(),
            pair.target.frontier(pair.scope).await.unwrap()
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn queued_upload_observes_a_completed_receipt_without_window_credit() {
        let mut pair = transfer(true).await;
        link::channels::tests::pace_fragments(&mut pair.server, TIMEOUT / 2);
        let SessionIo::Channel(io) = &pair.client.stream else {
            panic!("channel")
        };
        let start = tokio::time::Instant::now();
        let limit = deadline::Limit::Queued {
            since: start,
            progress: io.peer_window_progress(),
        };
        let transfer = async {
            tokio::time::sleep(REQUEST_LIMIT / 2).await;
            let (pushed, served) = tokio::join!(
                pair.client.upload(&pair.source, pair.scope, pair.quota),
                pair.server.serve_once(&pair.target)
            );
            assert_eq!(pushed.unwrap().frames, 2);
            served.unwrap();
            assert_eq!(pair.server.sent_counts.credits, 0);
            tokio::time::Instant::now()
        };
        let (expired, received) = tokio::join!(
            limit.run(std::future::pending::<Result<(), Error>>()),
            transfer
        );
        assert!(expired.is_err());
        assert_eq!(received.elapsed(), REQUEST_LIMIT);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn queued_upload_observes_credit_on_the_same_links_receive_windows() {
        let mut pair = transfer(true).await;
        let SessionIo::Channel(io) = &pair.client.stream else {
            panic!("channel")
        };
        let start = tokio::time::Instant::now();
        let limit = deadline::Limit::Queued {
            since: start,
            progress: io.peer_window_progress(),
        };
        let credit = async {
            tokio::time::sleep(REQUEST_LIMIT / 2).await;
            let mut grant = Grant::new(&pair.client, MAX_SECURE_BYTES);
            grant.window.charge(1024, Some(1)).unwrap();
            let reply = async {
                assert!(matches!(
                    pair.server.reply::<RowMessage>().await.unwrap(),
                    RowMessage::Flush
                ));
                pair.server
                    .send(RowMessage::Credit {
                        through: pair.server.received,
                    })
                    .await
                    .unwrap();
            };
            let (credited, ()) = tokio::join!(grant.flush(&mut pair.client), reply);
            credited.unwrap();
        };
        let (expired, ()) = tokio::join!(
            limit.run(std::future::pending::<Result<(), Error>>()),
            credit
        );
        assert!(expired.is_err());
        assert_eq!(start.elapsed(), REQUEST_LIMIT + REQUEST_LIMIT / 2);
    }

    #[cfg(not(target_family = "wasm"))]
    async fn wait_for_window(upload: bool) {
        let Transfer {
            mut client,
            mut server,
            source,
            target,
            scope,
            quota,
            _root,
        } = transfer(upload).await;
        let receiver = if upload { &server } else { &client };
        let held = occupy_windows(receiver).await;
        let wait = async {
            tokio::time::sleep(REQUEST_LIMIT + TIMEOUT).await;
            drop(held);
        };
        let request = async {
            if upload {
                assert_eq!(client.push(&source, scope, quota).await.unwrap().frames, 2);
            } else {
                assert_eq!(
                    client.catch_up(&target, scope, quota).await.unwrap().frames,
                    2
                );
            }
            client.close().await.unwrap();
        };
        let serving = server.serve_to_end(if upload { &target } else { &source });
        let ((), served, ()) = tokio::join!(request, serving, wait);
        served.unwrap();
        assert_eq!(
            target.frontier(scope).await.unwrap(),
            source.frontier(scope).await.unwrap()
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn row_stream_working_after_a_committed_page_cannot_extend_the_next_page_deadline() {
        let Transfer {
            mut client,
            mut server,
            source,
            target,
            scope,
            quota,
            _root,
        } = transfer(false).await;
        let start = tokio::time::Instant::now();
        let incomplete = async {
            let RowMessage::Range { frontier, .. } = server.reply::<RowMessage>().await.unwrap()
            else {
                panic!("range")
            };
            let mut page = source
                .range_page(server.peer, &server.credentials, &frontier, None, quota)
                .await
                .unwrap();
            assert!(page.next.is_some());
            let SessionIo::Channel(io) = &server.stream else {
                panic!("channel")
            };
            let working = io.progress();
            let first = async {
                tokio::time::sleep(REQUEST_LIMIT / 2).await;
                server.carry_chains(&mut page.frames).await.unwrap();
                server
                    .send(RowMessage::RangeFrames {
                        frontier: page.frontier,
                        frames: page.frames,
                        voids: page.voids,
                        next: page.next.map(Box::new),
                        behind: false,
                        state: None,
                    })
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = first => unreachable!(),
                result = working.run() => panic!("working ended: {result:?}"),
            }
        };
        let result = tokio::select! {
            biased;
            result = client.catch_up(&target, scope, quota) => result,
            () = incomplete => unreachable!(),
            () = tokio::time::sleep(REQUEST_LIMIT * 2) => panic!("page wait never ended"),
        };
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), REQUEST_LIMIT + REQUEST_LIMIT / 2);
        assert_eq!(target.frontier(scope).await.unwrap().logs[0].held, 1);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn row_window_peak_is_independent_of_the_gap() {
        let transfer = |gap: usize| {
            let mut window = Window::default();
            let mut peak = (0, 0);
            let mut refills = 0;
            window.charge(2500, None).unwrap();
            for start in (0..gap).step_by(MAX_SECURE_PAGE) {
                if window.full() {
                    window = Window::default();
                    refills += 1;
                }
                let frames = MAX_SECURE_PAGE.min(gap - start);
                window
                    .charge(400 + frames * 1080, Some(frames * 1100))
                    .unwrap();
                peak.0 = peak.0.max(window.pages);
                peak.1 = peak.1.max(window.bytes);
            }
            (peak, refills)
        };
        let (short, first) = transfer(1000);
        let (long, second) = transfer(10_000);
        assert_eq!(short, long);
        assert!(short.0 > 1 && short.0 <= PAGES);
        assert!(short.1 > MAX_SECURE_FRAME && short.1 <= ROW_WINDOW_BYTES);
        assert!(first > 0 && second > first && second + 3 <= 20);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn row_windows_charge_chain_messages_and_decoded_page_weight() {
        let mut chains = Window::default();
        for _ in 0..3 {
            chains.charge(MAX_SECURE_FRAME, None).unwrap();
        }
        assert!(chains.full());
        assert!(chains.charge(MAX_SECURE_FRAME, None).is_err());
        let mut expanded = Window::default();
        for _ in 0..WEIGHT / MAX_PAGE_BYTES {
            expanded.charge(1024, Some(MAX_PAGE_BYTES)).unwrap();
        }
        assert!(expanded.full());
        assert!(expanded.charge(1024, Some(1)).is_err());
        let mut pages = Window::default();
        for _ in 0..PAGES {
            pages.charge(1024, Some(1)).unwrap();
        }
        assert!(pages.full());
        assert!(pages.charge(1024, Some(1)).is_err());
    }
}
