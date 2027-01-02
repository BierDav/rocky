use super::*;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::sync::oneshot::{self, error::TryRecvError};
use web_time::Instant;

pub(super) const GROUP_REQUESTS: usize = 64;
pub(super) const GROUP_BYTES: usize = 4 * 1024 * 1024;
const STEP_REQUESTS: usize = 2;
pub(crate) const RECEIVE_REQUESTS: usize = 4;
const STEP_BYTES: usize = 32 * 1024;
pub(super) const SETTLE_REQUESTS: usize = 1;
pub(super) const APPLICATION_ROWS: u64 = 1;
pub(super) const WAL_CHECKPOINT_BYTES: u64 = 32 * 1024 * 1024;
pub(super) const WAL_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
const TRUNCATE_WAIT: std::time::Duration = std::time::Duration::from_millis(50);
const QUIET_TRUNCATE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
pub(crate) const RECLAIM_PAGES: i64 = 1024;
pub(crate) const RECLAIM_STEP: i64 = 4096;
#[cfg(target_os = "android")]
pub(crate) const CACHE_MIB: u16 = 8;
#[cfg(not(target_os = "android"))]
pub(crate) const CACHE_MIB: u16 = 32;

pub(super) enum Work {
    Author {
        handle: Commitment,
        input: Commitment,
        changes: Vec<RowChange>,
        dependencies: Vec<Hash>,
    },
    Bundle {
        handle: Commitment,
        input: Commitment,
        writes: Vec<RowWrite>,
        dependencies: Vec<Hash>,
        authority: Option<u64>,
    },
    Receive(EncryptedFrame),
}
pub(super) enum Done {
    Author(EncryptedFrame),
    Bundle(Vec<EncryptedFrame>),
    Pruned(Hash),
    Receive(ReceiveStatus),
}
enum Staged {
    Author(EncryptedFrame),
    Bundle(Vec<EncryptedFrame>),
    Handled(Hash),
    Covered,
    Duplicate,
    Stored(Hash),
}
type Reply = Result<(Done, u64), Error>;
pub(super) struct Request {
    work: Work,
    weight: usize,
    call_len: usize,
    exposed: bool,
    reply: oneshot::Sender<Reply>,
}
pub(super) type Queue = std::sync::Mutex<VecDeque<Request>>;

type OrderedFrames<'a> = BTreeMap<(Stamp, Hash), (Cow<'a, EncryptedFrame>, Option<incoming::Head>)>;

#[derive(Default)]
struct Arrivals<'a> {
    ordered: OrderedFrames<'a>,
    received: HashMap<Hash, &'a EncryptedFrame>,
}

#[derive(Default)]
struct Outcome {
    results: Vec<Result<Staged, Error>>,
    more: bool,
    rediscover: bool,
    rolled_back: bool,
    revision: u64,
    pass: Option<Error>,
}

#[cfg(test)]
#[cfg_attr(
    target_family = "wasm",
    expect(
        dead_code,
        reason = "Process-exiting faults are exercised only by native crash tests."
    )
)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum GroupFault {
    ExitAfterRequests(usize),
    ExitBeforeCommit,
    ExitAfterCommit,
    FailBeforeCommit,
    FailAfterCommits(usize),
    RefuseTail,
    SliceAfter(usize),
}

impl<A: RowApplication> EncryptedReplica<A> {
    #[cfg(test)]
    pub(crate) async fn stage_bundle_before_apply_for_test(
        &self,
        frames: &[EncryptedFrame],
    ) -> Result<(), Error> {
        let time = now()?;
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        transaction!(inner, |inner| {
            for frame in frames {
                assert!(matches!(
                    inner.receive_step(frame, time).await?,
                    Staged::Stored(_)
                ));
            }
            Ok(())
        })
    }
    pub(super) async fn submit(&self, work: Vec<(Work, usize)>, exposed: bool) -> Vec<Reply> {
        #[cfg(feature = "qualification")]
        let receive_limit = match crate::qualification_bound(
            "ROCKY_RECEIVE_REQUESTS",
            RECEIVE_REQUESTS,
            GROUP_REQUESTS,
        ) {
            Ok(limit) => limit,
            Err(error) => return work.iter().map(|_| Err(shared(&error))).collect(),
        };
        #[cfg(not(feature = "qualification"))]
        let receive_limit = RECEIVE_REQUESTS;
        let class = class_of(work.iter().map(|(work, _)| work));
        let mut pending = Vec::with_capacity(work.len());
        {
            let mut queue = self.queue();
            let mut call_len = work.len();
            for (work, weight) in work {
                let (reply, done) = oneshot::channel();
                queue.push_back(Request {
                    work,
                    weight,
                    call_len: std::mem::take(&mut call_len),
                    exposed,
                    reply,
                });
                pending.push(done);
            }
        }
        let mut results: Vec<Option<Reply>> = pending.iter().map(|_| None).collect();
        let (Some(last), Some(slot)) = (pending.last_mut(), results.last_mut()) else {
            return Vec::new();
        };
        let guard = tokio::select! {
            biased;
            result = last => {
                *slot = Some(result.unwrap_or(Err(Error::RetryExhausted)));
                None
            }
            guard = self.inner.lock(class) => Some(guard),
        };
        let mut guard = guard;
        let mut first = true;
        while !collect(&mut pending, &mut results) {
            let mut inner = match guard.take() {
                Some(guard) => guard,
                None => self.inner.lock(class).await,
            };
            if std::mem::take(&mut first) {
                drop(inner);
                rocky_platform::task::yield_now().await;
                inner = self.inner.lock(class).await;
            }
            let mut cohort: VecDeque<_> = self.drain(&inner).into();
            if cohort.is_empty() {
                break;
            }
            let mut exposed = None;
            let mut scopes = BTreeSet::new();
            let mut pending_replies = VecDeque::new();
            let mut settle_failure = None;
            let flusher = inner.flusher.clone();
            while !cohort.is_empty() {
                let group = step(&mut cohort, &inner, receive_limit);
                #[cfg(any(test, feature = "qualification"))]
                let row_bound = group.len() as u64 * APPLICATION_ROWS;
                #[cfg(any(test, feature = "qualification"))]
                {
                    inner.units("encoded_byte", group.iter().map(|r| r.weight as u64).sum());
                    if group.iter().all(|r| matches!(r.work, Work::Receive(_))) {
                        inner.units("received_frame", group.len() as u64);
                    }
                }
                #[cfg(any(test, feature = "qualification"))]
                let received_work = group
                    .iter()
                    .all(|request| matches!(request.work, Work::Receive(_)))
                    .then(|| {
                        (
                            inner.frames_written.load(Ordering::Relaxed),
                            inner.rows_written.load(Ordering::Relaxed),
                            inner.applied_frames,
                        )
                    });
                let (answers, written, settling) = inner.commit_group(group, &mut cohort).await;
                #[cfg(any(test, feature = "qualification"))]
                if let Some(before) = received_work {
                    let rows = inner.rows_written.load(Ordering::Relaxed) - before.1;
                    let frames = inner.frames_written.load(Ordering::Relaxed) - before.0;
                    let requests = inner.applied_frames - before.2;
                    inner.row_work(row_bound);
                    inner.units("applied_row", rows);
                    inner.units("applied_frame", frames);
                    inner.units("applied_request", requests);
                    if rows > row_bound {
                        inner.units("oversized_request", 1);
                    }
                }
                Exposed::append(&mut exposed, answers);
                scopes.extend(written);
                drop(inner);
                pending_replies.extend(settling);
                if !pending_replies.is_empty()
                    && cohort
                        .front()
                        .is_some_and(|r| !matches!(r.work, Work::Receive(_)))
                    && let Err(error) = self.settle_received().await
                {
                    settle_failure.get_or_insert(error);
                }
                rocky_platform::task::yield_now().await;
                let class = class.min(class_of(cohort.iter().map(|request| &request.work)));
                inner = self.inner.lock(class).await;
            }
            let mut last_commit = inner.locked_commit();
            drop(inner);
            if !pending_replies.is_empty() {
                if let Err(error) = self.settle_received().await {
                    settle_failure.get_or_insert(error);
                }
                while !pending_replies.is_empty() {
                    rocky_platform::task::yield_now().await;
                    let count = pending_replies.len().min(STEP_REQUESTS);
                    let replies = pending_replies.drain(..count).collect();
                    let inner = self.inner.lock(Class::Background).await;
                    last_commit = inner.locked_commit();
                    let settled = settle_failure
                        .as_ref()
                        .map_or(Ok(()), |error| Err(shared(error)));
                    Exposed::append(&mut exposed, inner.answer_settled(replies, settled).await);
                }
            }
            if let Some(mut exposed) = exposed {
                exposed.commit = last_commit;
                exposed.answer(flusher).await;
            }
            self.maintain_scopes(scopes).await;
            let mut inner = self.inner.lock(Class::Background).await;
            inner.checkpoint_if_due().await;
        }
        let mut answered = Vec::with_capacity(pending.len());
        for (receiver, result) in pending.into_iter().zip(results) {
            answered.push(match result {
                Some(result) => result,
                None => receiver.await.unwrap_or(Err(Error::RetryExhausted)),
            });
        }
        answered
    }
    fn queue(&self) -> std::sync::MutexGuard<'_, VecDeque<Request>> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn drain(&self, inner: &Inner<A>) -> Vec<Request> {
        let mut queue = self.queue();
        let mut group = Vec::new();
        let mut bytes = 0usize;
        while let Some(request) = queue.front() {
            if request.reply.is_closed() {
                queue.pop_front();
                continue;
            }
            let count = request.call_len;
            let replayed = |request: &Request| match &request.work {
                Work::Receive(frame) => {
                    frame.scope().is_ok_and(|scope| inner.replayed_scope(scope))
                }
                _ => false,
            };
            if count > 1 && count <= queue.len() && queue.iter().take(count).all(replayed) {
                if group.is_empty() {
                    return queue.drain(..count).collect();
                }
                break;
            }
            if !group.is_empty()
                && (group.len() == GROUP_REQUESTS
                    || bytes.saturating_add(request.weight) > GROUP_BYTES)
            {
                break;
            }
            bytes = bytes.saturating_add(request.weight);
            if let Some(mut request) = queue.pop_front() {
                request.call_len = 0;
                group.push(request);
            }
        }
        group
    }
}

fn class_of<'a>(mut work: impl Iterator<Item = &'a Work>) -> Class {
    if work.any(|work| matches!(work, Work::Author { .. } | Work::Bundle { .. })) {
        Class::Interactive
    } else {
        Class::Background
    }
}

fn step<A: RowApplication>(
    cohort: &mut VecDeque<Request>,
    inner: &Inner<A>,
    receive_limit: usize,
) -> Vec<Request> {
    if cohort.front().is_some_and(|request| request.call_len > 1) {
        return cohort.drain(..).collect();
    }
    let receiving = cohort
        .front()
        .is_some_and(|r| matches!(r.work, Work::Receive(_)));
    let limit = if receiving {
        receive_limit
    } else {
        STEP_REQUESTS
    };
    let mut group = Vec::new();
    let mut bytes = 0usize;
    while let Some(request) = cohort.front() {
        if !group.is_empty()
            && (group.len() == limit
                || bytes.saturating_add(request.weight) > STEP_BYTES
                || receiving != matches!(request.work, Work::Receive(_)))
        {
            break;
        }
        let indivisible = if let Work::Receive(frame) = &request.work {
            inner
                .open_payload(frame)
                .and_then(|opened| inner.decode_row_payload(frame, &opened.payload))
                .map_or(true, |payload| {
                    payload.membership().is_some()
                        || payload.writes().len() as u64 > APPLICATION_ROWS
                })
        } else {
            false
        };
        if !group.is_empty() && indivisible {
            break;
        }
        bytes = bytes.saturating_add(request.weight);
        if let Some(request) = cohort.pop_front() {
            group.push(request);
        }
        if indivisible {
            break;
        }
    }
    group
}

fn collect(pending: &mut [oneshot::Receiver<Reply>], results: &mut [Option<Reply>]) -> bool {
    for (receiver, slot) in pending.iter_mut().zip(results.iter_mut()) {
        if slot.is_none() {
            match receiver.try_recv() {
                Ok(result) => *slot = Some(result),
                Err(TryRecvError::Closed) => *slot = Some(Err(Error::RetryExhausted)),
                Err(TryRecvError::Empty) => {}
            }
        }
    }
    results.iter().all(Option::is_some)
}

enum PendingReply {
    Stored(Hash),
    Duplicate,
    Covered,
}
type Settling = Vec<(oneshot::Sender<Reply>, bool, PendingReply)>;

struct Exposed {
    replies: Vec<(oneshot::Sender<Reply>, Done)>,
    commit: LockedCommit,
}
impl Exposed {
    fn append(all: &mut Option<Self>, next: Option<Self>) {
        if let Some(mut next) = next {
            if let Some(all) = all {
                all.commit = all.commit.max(next.commit);
                all.replies.append(&mut next.replies);
            } else {
                *all = Some(next);
            }
        }
    }
    async fn answer(self, flusher: Arc<Flusher>) {
        let _ = rocky_platform::task::spawn_blocking(move || {
            let flushed = flusher.flush(self.commit);
            for (reply, done) in self.replies {
                let _ = reply.send(match &flushed {
                    Ok(()) => Ok((done, self.commit.count())),
                    Err(error) => Err(shared(error)),
                });
            }
        })
        .await;
    }
}

impl<A: RowApplication> Inner<A> {
    async fn commit_group(
        &mut self,
        group: Vec<Request>,
        cohort: &mut VecDeque<Request>,
    ) -> (Option<Exposed>, BTreeSet<ResourceScope>, Settling) {
        let batch = group.first().is_some_and(|request| request.call_len > 1);
        let mut works = Vec::with_capacity(group.len());
        let mut replies = Vec::with_capacity(group.len());
        let mut scopes = BTreeSet::new();
        for request in group {
            match &request.work {
                Work::Author { changes, .. } => scopes.extend(changes.first().map(|c| c.scope)),
                Work::Bundle { writes, .. } => {
                    scopes.extend(writes.iter().map(|write| write.change.scope));
                }
                Work::Receive(frame) => scopes.extend(frame.scope().ok()),
            }
            works.push(request.work);
            replies.push((request.reply, request.exposed));
        }
        let kept = self.pending_pass_current(self.commit);
        let receiving = works.iter().any(|work| matches!(work, Work::Receive(_)));
        let epoch = self.context_epoch.load(Ordering::Relaxed);
        let outcome = match now() {
            Ok(time) => transaction!(@without_wal_checkpoint self, |inner| inner.run_group(&works, time, batch).await)
                .map(|outcome| (outcome, time)),
            Err(error) => Err(error),
        };
        let (outcome, _) = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                for (reply, _) in replies {
                    let _ = reply.send(Err(shared(&error)));
                }
                return (None, BTreeSet::new(), Vec::new());
            }
        };
        let handled = outcome.results.len();
        if handled < works.len() {
            let remaining = works.len() - handled;
            for (work, (reply, exposed)) in works
                .into_iter()
                .skip(handled)
                .zip(replies.drain(handled..))
                .rev()
            {
                let weight = match &work {
                    Work::Receive(frame) => frame.weight(),
                    _ => 0,
                };
                cohort.push_front(Request {
                    work,
                    weight,
                    call_len: 0,
                    exposed,
                    reply,
                });
            }
            if let Some(first) = cohort.front_mut() {
                first.call_len = remaining;
            }
        }
        if kept && !receiving {
            self.keep_pending_pass();
        } else if kept
            && outcome.pass.is_none()
            && !outcome.rediscover
            && epoch == self.context_epoch.load(Ordering::Relaxed)
        {
            self.keep_received_pass();
        }
        #[cfg(any(test, feature = "qualification"))]
        if let Err(error) = self.crash_at(|point| point == super::CrashPoint::GroupAfterCommit) {
            for (reply, _) in replies {
                let _ = reply.send(Err(shared(&error)));
            }
            return (None, BTreeSet::new(), Vec::new());
        }
        #[cfg(test)]
        {
            if matches!(self.group_fault, Some(GroupFault::ExitAfterCommit)) {
                std::process::exit(77);
            }
            self.group_commits += 1;
        }
        if outcome.results.iter().any(|result| {
            matches!(
                result,
                Ok(Staged::Author(_) | Staged::Bundle(_) | Staged::Stored(_))
            )
        }) {
            self.frames.send_replace(());
        }
        self.revision = outcome.revision;
        let revision = outcome.revision;
        self.notifications.send_if_modified(|current| {
            let changed = *current != revision;
            *current = revision;
            changed
        });
        let more =
            (outcome.more || (receiving && self.last_copies.saved)) && outcome.pass.is_none();
        let mut exposed = Vec::new();
        let mut settling = Vec::new();
        for ((reply, flush), result) in replies.into_iter().zip(outcome.results) {
            let done = match result {
                Ok(Staged::Stored(hash)) if more => {
                    settling.push((reply, flush, PendingReply::Stored(hash)));
                    continue;
                }
                Ok(Staged::Duplicate) if more => {
                    settling.push((reply, flush, PendingReply::Duplicate));
                    continue;
                }
                Ok(Staged::Covered) if more => {
                    settling.push((reply, flush, PendingReply::Covered));
                    continue;
                }
                Ok(Staged::Author(frame)) => Ok(Done::Author(frame)),
                Ok(Staged::Bundle(frames)) => Ok(Done::Bundle(frames)),
                Ok(Staged::Handled(hash)) => Ok(Done::Pruned(hash)),
                Ok(Staged::Covered) => outcome
                    .pass
                    .as_ref()
                    .map_or(Ok(Done::Receive(ReceiveStatus::Pruned)), |error| {
                        Err(shared(error))
                    }),
                Ok(Staged::Duplicate) => outcome
                    .pass
                    .as_ref()
                    .map_or(Ok(Done::Receive(ReceiveStatus::Duplicate)), |error| {
                        Err(shared(error))
                    }),
                Ok(Staged::Stored(hash)) => match &outcome.pass {
                    Some(error) => Err(shared(error)),
                    None => self.status(hash).await.map(Done::Receive),
                },
                Err(error) => Err(error),
            };
            match done {
                Ok(done) if flush => exposed.push((reply, done)),
                done => {
                    let _ = reply.send(done.map(|done| (done, self.commit)));
                }
            }
        }
        let exposed = (!exposed.is_empty()).then_some(Exposed {
            replies: exposed,
            commit: self.locked_commit(),
        });
        (exposed, scopes, settling)
    }
    async fn answer_settled(
        &self,
        settling: Settling,
        settled: Result<(), Error>,
    ) -> Option<Exposed> {
        let mut exposed = Vec::new();
        for (reply, flush, pending) in settling {
            let done = match &settled {
                Ok(()) => match pending {
                    PendingReply::Stored(hash) => self.status(hash).await.map(Done::Receive),
                    PendingReply::Duplicate => Ok(Done::Receive(ReceiveStatus::Duplicate)),
                    PendingReply::Covered => Ok(Done::Receive(ReceiveStatus::Pruned)),
                },
                Err(error) => Err(shared(error)),
            };
            match done {
                Ok(done) if flush => exposed.push((reply, done)),
                done => {
                    let _ = reply.send(done.map(|done| (done, self.commit)));
                }
            }
        }
        (!exposed.is_empty()).then_some(Exposed {
            replies: exposed,
            commit: self.locked_commit(),
        })
    }
    async fn run_group(
        &mut self,
        works: &[Work],
        time: u64,
        batch: bool,
    ) -> Result<Outcome, Error> {
        let started = Instant::now();
        let mut outcome = Outcome::default();
        let mut arrivals = Vec::new();
        let mut unapplied = false;
        for work in works {
            let request_point = self.savepoint("request").await?;
            self.cause(match work {
                Work::Receive(_) => crate::observe::Cause::Sync,
                Work::Author { .. } | Work::Bundle { .. } => crate::observe::Cause::Local,
            });
            let result = match work {
                Work::Author {
                    handle,
                    input,
                    changes,
                    dependencies,
                } => match self.lookup_handle(*handle, *input).await {
                    Ok(Some(Ok(frame))) => Ok(Staged::Author(frame)),
                    Ok(Some(Err(hash))) => Ok(Staged::Handled(hash)),
                    Ok(None) => self
                        .author_transaction(*handle, *input, changes, dependencies, time)
                        .await
                        .map(Staged::Author),
                    Err(error) => Err(error),
                },
                Work::Bundle {
                    handle,
                    input,
                    writes,
                    dependencies,
                    authority,
                } => match self.lookup_bundle(*handle, *input).await {
                    Ok(Some(Ok(frames))) => Ok(Staged::Bundle(frames)),
                    Ok(Some(Err(hash))) => Ok(Staged::Handled(hash)),
                    Ok(None) => match self.check_authority(*authority) {
                        Ok(()) => self
                            .author_bundle(*handle, *input, writes, dependencies, time)
                            .await
                            .map(Staged::Bundle),
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(error),
                },
                Work::Receive(frame) => self.receive_step(frame, time).await,
            };
            match result {
                Err(error) if retryable(&error) => return Err(error),
                Err(error) => {
                    self.rollback_to(&request_point).await?;
                    self.invalidate_context();
                    self.conn.execute("RELEASE request", ()).await?;
                    if let Work::Receive(frame) = work {
                        self.keep_header_that_closes_a_gap(frame).await?;
                    }
                    outcome.results.push(Err(error));
                }
                Ok(staged) => {
                    unapplied |= matches!(
                        staged,
                        Staged::Stored(_) | Staged::Covered | Staged::Duplicate
                    );
                    self.conn.execute("RELEASE request", ()).await?;
                    if outcome.pass.is_none()
                        && matches!(staged, Staged::Stored(_) | Staged::Duplicate)
                        && let Work::Receive(frame) = work
                    {
                        if batch {
                            arrivals.push(frame);
                        } else {
                            self.apply_received_step(frame, time, None, &mut outcome)
                                .await?;
                        }
                    }
                    outcome.results.push(Ok(staged));
                }
            }
            #[cfg(test)]
            if let Some(GroupFault::ExitAfterRequests(count)) = self.group_fault
                && outcome.results.len() == count
            {
                std::process::exit(77);
            }
            if batch && self.slice_due(started, Duration::ZERO, outcome.results.len()) {
                break;
            }
        }
        if !arrivals.is_empty() {
            let mut queue = self.replay_heads(&arrivals).await?;
            self.apply_arrival_slice(&mut queue, time, started, &mut outcome)
                .await?;
        }
        outcome.more = unapplied;
        #[cfg(any(test, feature = "qualification"))]
        self.crash_at(|point| point == super::CrashPoint::GroupBeforeCommit)?;
        #[cfg(test)]
        match self.group_fault {
            Some(GroupFault::ExitBeforeCommit) => std::process::exit(77),
            Some(GroupFault::FailBeforeCommit) => return Err(Error::InjectedFailure),
            Some(GroupFault::FailAfterCommits(count)) if self.group_commits >= count => {
                return Err(Error::InjectedFailure);
            }
            _ => {}
        }
        outcome.revision = self.stored_revision().await?;
        Ok(outcome)
    }
    fn slice_due(&self, started: Instant, tail: Duration, _frames: usize) -> bool {
        #[cfg(test)]
        if let Some(GroupFault::SliceAfter(count)) = self.group_fault {
            return _frames >= count;
        }
        started.elapsed() >= Duration::from_millis(100).max(tail)
    }

    async fn replay_heads<'a>(
        &self,
        arrivals: &[&'a EncryptedFrame],
    ) -> Result<Arrivals<'a>, Error> {
        let mut queue = Arrivals::default();
        for &frame in arrivals {
            let operation = frame.operation_ref()?;
            queue.ordered.insert(
                (replay::stamp(&operation.header), operation.hash),
                (Cow::Borrowed(frame), None),
            );
            queue.received.insert(operation.hash, frame);
        }
        let mut records = rows(&self.conn, incoming::FIRST_WAITING_AUTHOR).await?;
        while let Some(row) = records.pop() {
            let head = incoming::head(row)?;
            let scope = decode(&head.2)?;
            if self.replayed_scope(scope)
                && let Some(item) = self.first_not_set_apart(head.clone()).await?
            {
                self.queue_head(&mut queue, item).await?;
            }
            records = collect_rows(
                self.conn
                    .query(incoming::NEXT_WAITING_AUTHOR, [head.2, head.3])
                    .await?,
            )
            .await?;
        }
        Ok(queue)
    }

    async fn queue_head(
        &self,
        queue: &mut Arrivals<'_>,
        head: incoming::Head,
    ) -> Result<(), Error> {
        let id = checkpoint::hash_of(&head.1)?;
        let frame = match queue.received.get(&id) {
            Some(&frame) => Cow::Borrowed(frame),
            None => Cow::Owned(
                self.frame(id)
                    .await?
                    .ok_or_else(|| denied("missing pending operation"))?,
            ),
        };
        let stamp = replay::stamp(&frame.operation_ref()?.header);
        queue.ordered.insert((stamp, id), (frame, Some(head)));
        Ok(())
    }

    pub(super) async fn merge_pending(&mut self, time: u64) -> Result<bool, Error> {
        if self.workspace.typed.is_none() {
            return Ok(false);
        }
        let started = Instant::now();
        let heads = self.replay_heads(&[]).await?;
        if heads.ordered.is_empty() {
            return Ok(false);
        }
        let mut queue = Some(heads);
        let before = self.applied_frames;
        let outcome = transaction!(@without_wal_checkpoint self, |inner| {
            inner.cause(crate::observe::Cause::Sync);
            let mut outcome = Outcome::default();
            let mut heads = match queue.take() {
                Some(queue) => queue,
                None => inner.replay_heads(&[]).await?,
            };
            inner.apply_arrival_slice(&mut heads, time, started, &mut outcome).await?;
            Ok(outcome)
        })?;
        self.publish_revision().await?;
        if let Some(error) = outcome.pass {
            return Err(error);
        }
        Ok(outcome.rediscover && !outcome.rolled_back && self.applied_frames > before)
    }

    async fn apply_arrival_slice(
        &mut self,
        arrivals: &mut Arrivals<'_>,
        time: u64,
        started: Instant,
        outcome: &mut Outcome,
    ) -> Result<(), Error> {
        let point = self.savepoint("arrivals").await?;
        let deferring = self.is_deferring_foreign_keys().await?;
        if !deferring {
            self.conn
                .execute("PRAGMA defer_foreign_keys=ON", ())
                .await?;
        }
        let result = self.apply_arrivals(arrivals, time, started, outcome).await;
        if result.is_err() {
            self.rollback_to(&point).await?;
            self.invalidate_context();
            self.invalidate_held_refresh();
        }
        if !deferring {
            self.conn
                .execute("PRAGMA defer_foreign_keys=OFF", ())
                .await?;
        }
        self.conn.execute("RELEASE arrivals", ()).await?;
        if let Err(error) = result {
            if retryable(&error) {
                return Err(error);
            }
            if quarantine::local_failure(&error) {
                outcome.pass = Some(error);
            } else {
                outcome.rediscover = true;
                outcome.rolled_back = true;
            }
        }
        Ok(())
    }

    async fn apply_arrivals(
        &mut self,
        arrivals: &mut Arrivals<'_>,
        time: u64,
        started: Instant,
        outcome: &mut Outcome,
    ) -> Result<(), Error> {
        let mut tail = replay::ArrivalTail::default();
        let mut count = 0;
        while let Some(((_, id), (frame, head))) = arrivals.ordered.pop_first() {
            if outcome.pass.is_some() {
                break;
            }
            if count > 0 && self.slice_due(started, tail.cost, count) {
                outcome.rediscover = true;
                break;
            }
            count += 1;
            self.advance_arrivals(&mut tail, Some(&frame), time).await?;
            self.apply_received_step(&frame, time, Some(&mut tail), outcome)
                .await?;
            if let Some(head) = head
                && (self.stored_status(id).await?.as_deref() != Some("pending")
                    || self.left_out_by_the_followed_path(&frame.operation_ref()?.header)?)
                && let Some(next) = self.pending_after(&head, head.0).await?
                && let Some(next) = self.first_not_set_apart(next).await?
            {
                self.queue_head(arrivals, next).await?;
            }
        }
        self.advance_arrivals(&mut tail, None, time).await?;
        if tail.projected {
            self.withhold_and_mark_rederive().await?;
        }
        Ok(())
    }
    async fn apply_received_step(
        &mut self,
        frame: &EncryptedFrame,
        time: u64,
        tail: Option<&mut replay::ArrivalTail>,
        outcome: &mut Outcome,
    ) -> Result<(), Error> {
        let received_application_point = self.savepoint("received_application").await?;
        #[cfg(test)]
        let before = self.applied_frames;
        let mut added = replay::ArrivalTail::default();
        let applied = self
            .apply_received(frame, time, tail.as_ref().map(|_| &mut added))
            .await;
        #[cfg(test)]
        let applied = if self.applied_frames != before && !crate::apply_allowed() {
            Err(Error::InjectedFailure)
        } else {
            applied
        };
        if let Err(error) = applied {
            self.rollback_to(&received_application_point).await?;
            self.invalidate_context();
            self.invalidate_held_refresh();
            if retryable(&error) {
                return Err(error);
            }
            outcome.pass = Some(error);
        } else if let Some(tail) = tail {
            tail.extend(added);
        }
        self.conn
            .execute("RELEASE received_application", ())
            .await?;
        Ok(())
    }
    async fn receive_step(&mut self, frame: &EncryptedFrame, time: u64) -> Result<Staged, Error> {
        let bytes =
            usize::try_from(frame.stored_bytes()?).map_err(|_| denied("stored frame size"))?;
        let migration = self.check_migration_frame(frame, time).await?;
        let operation = frame.operation_ref()?;
        let mut store = TransactionStore(self.conn.clone());
        let held = store.has_operation(operation.hash).await?;
        let verified_on_arrival = held
            && self
                .manifest_of_tip(operation.header.extensions.tip)
                .and_then(|manifest| self.admits(manifest))
                .is_err();
        if verified_on_arrival {
            return Ok(Staged::Duplicate);
        }
        if held {
            self.admitted_frame_authority(frame)?;
        } else {
            self.verify_frame(frame, time)?;
        }
        self.refuse_no_frames_contradiction_in_storing_transaction(&operation.header)
            .await?;
        let extension = &operation.header.extensions;
        if let Some(key) = self.opening_key(extension.scope, extension.generation)
            && let Ok(opened) = self.crypto.open(frame, key)
        {
            if opened.partition.as_ref() != self.partitions.get(&extension.scope) {
                return Err(denied(
                    "sealed partition tuple differs from its keyed scope",
                ));
            }
            RowPayload::check_formats(&opened.payload)?;
        }
        let local = self.local_grants(time)?;
        if !roles::holds_whole(&local, operation.header.extensions.scope) {
            return Err(denied("incoming custody denied"));
        }
        if held {
            return Ok(Staged::Duplicate);
        }
        let scope = operation.header.extensions.scope;
        if self.frame_reach(frame)? != tips::FrameReach::Held
            && let Some(id) = self.find_scope_id(scope).await?
            && let Some(log) = self.log(id, operation.header.public_key).await?
            && operation.header.seq_num as i64 <= log.pruned_prefix
        {
            if self.has_pending(scope).await? {
                self.put_stub(operation.hash, id, operation.header.timestamp, false)
                    .await?;
            }
            return Ok(Staged::Covered);
        }
        if self
            .voided_position(scope, operation.header.public_key, operation.header.seq_num)
            .await?
        {
            return Ok(Staged::Covered);
        }
        if self.superseded_fork(&operation.header).await? {
            return Ok(Staged::Covered);
        }
        self.admit_scope(&operation.header).await?;
        if migration.is_none() {
            self.check_budget(bytes).await?;
        }
        self.keep_chain(frame.chain()?).await?;
        self.no_frames_intake(&operation.header).await?;
        store
            .insert_operation(
                operation.hash,
                &operation.header,
                operation.body.as_ref(),
                frame.header_bytes(),
                &operation.header.extensions.scope,
            )
            .await?;
        self.settle_placement(&operation.header).await?;
        if let Some(statement) = migration {
            let proof = &frame
                .migration
                .as_ref()
                .ok_or_else(|| denied("migration proof missing"))?
                .proof;
            self.classify_migration(&statement, frame, proof).await?;
        }
        self.conn
            .execute(
                "INSERT INTO secure_outbox VALUES(?)",
                [operation.hash.as_bytes().to_vec()],
            )
            .await?;
        Ok(Staged::Stored(operation.hash))
    }
    pub(super) async fn stored_revision(&self) -> Result<u64, Error> {
        let revision = rows(
            &self.conn,
            "SELECT revision FROM secure_metadata WHERE id=1",
        )
        .await?;
        match revision.first().map(Vec::as_slice) {
            Some([SqlValue::Integer(revision)]) if *revision >= 0 => Ok(*revision as u64),
            _ => Err(denied("invalid secure revision")),
        }
    }
    pub(crate) async fn checkpoint_if_due(&mut self) {
        self.checkpoint_over(self.wal_limits.1).await;
    }
    pub(super) async fn cut_wal(&mut self) {
        self.file.passive.clone().wait().await;
        self.checkpoint_over(WAL_CHECKPOINT_BYTES).await;
    }
    pub(super) async fn checkpoint_over(&mut self, limit: u64) {
        self.reclaim_free_pages().await;
        let size = rocky_platform::fs::len(&self.wal).unwrap_or(0);
        if size < limit {
            if size >= self.wal_limits.0 {
                self.file.passive.schedule(size, self.flusher.clone());
            }
            return;
        }
        self.file.passive.clone().wait().await;
        if self.file.quiet_truncation_failed_below(size) {
            self.file.passive.schedule(size, self.flusher.clone());
            return;
        }
        if self.truncate_wal(TRUNCATE_WAIT).await {
            return;
        }
        if size >= self.wal_limits.1 {
            if self.truncate_quietly().await {
                return;
            }
            self.file
                .quiet_truncation_failed_at(size, WAL_CHECKPOINT_BYTES);
        }
        self.file.passive.schedule(size, self.flusher.clone());
    }
    async fn truncate_quietly(&mut self) -> bool {
        let quiet = self.workspace.queries.cursors.quiesce().await;
        #[cfg(test)]
        {
            self.quiesces += 1;
            if let Some((reached, resume)) = self.quiet_pause.take() {
                let _ = reached.send(());
                let _ = resume.await;
            }
        }
        quiet.preempted() > 0 && self.truncate_wal(QUIET_TRUNCATE_WAIT).await
    }
    pub(super) async fn truncate_wal(&mut self, busy: std::time::Duration) -> bool {
        let waits = self.conn.connection().set_busy_timeout(busy).is_ok();
        #[cfg(feature = "qualification")]
        let started = web_time::Instant::now();
        let checkpoint = rows(&self.conn, "PRAGMA wal_checkpoint(TRUNCATE)").await;
        #[cfg(feature = "qualification")]
        if let Ok(result) = &checkpoint {
            let pages = match result.first().map(Vec::as_slice) {
                Some([_, _, SqlValue::Integer(done)]) => (*done).max(0) as u64,
                _ => 0,
            };
            self.flusher
                .measurements
                .checkpoint("truncate", pages, started.elapsed());
        }
        if waits {
            let _ = self
                .conn
                .connection()
                .set_busy_timeout(std::time::Duration::ZERO);
        }
        let Ok(result) = checkpoint else {
            return false;
        };
        #[cfg(test)]
        {
            self.checkpoints += 1;
        }
        let complete = matches!(
            result.first().map(Vec::as_slice),
            Some([SqlValue::Integer(0), SqlValue::Integer(log), SqlValue::Integer(done)])
                if log == done
        );
        if complete {
            self.file.truncated();
        }
        complete
    }
    pub(super) async fn reclaim_free_pages(&self) {
        let free = rows(&self.conn, "PRAGMA freelist_count").await;
        if let Ok(free) = free
            && let Some([SqlValue::Integer(free)]) = free.first().map(Vec::as_slice)
            && *free >= RECLAIM_PAGES
        {
            let _ = rows(
                &self.conn,
                &format!("PRAGMA incremental_vacuum({RECLAIM_STEP})"),
            )
            .await;
            #[cfg(any(test, feature = "qualification"))]
            if let Ok(after) = rows(&self.conn, "PRAGMA freelist_count").await
                && let Some([SqlValue::Integer(after)]) = after.first().map(Vec::as_slice)
            {
                self.flusher.measurements.work(
                    lock::WorkUnit::ReclaimedPage,
                    free.saturating_sub(*after).max(0) as u64,
                );
            }
        }
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn reclaim_free_pages_for_test(&self) {
        self.inner
            .lock(Class::Background)
            .await
            .reclaim_free_pages()
            .await;
    }
}

pub(super) fn shared(error: &Error) -> Error {
    match error {
        Error::InjectedFailure => Error::InjectedFailure,
        Error::RetryExhausted => Error::RetryExhausted,
        Error::Closed => Error::Closed,
        Error::Conflict => Error::Conflict,
        Error::Blocked(blockers) => Error::Blocked(blockers.clone()),
        Error::Sql(error) => Error::Sql(error.clone()),
        Error::HistoryFull => Error::HistoryFull,
        Error::Quota { resource, limit } => Error::Quota {
            resource,
            limit: *limit,
        },
        Error::TooLarge { limit, size, max } => Error::TooLarge {
            limit: *limit,
            size: *size,
            max: *max,
        },
        Error::Rejected(message) => Error::Rejected(message.clone()),
        Error::Application(cause) if cause.is::<crate::network::MissingOperation>() => {
            Error::Application(Box::new(crate::network::MissingOperation))
        }
        Error::Incompatible(message) => Error::Incompatible(message.clone()),
        Error::Durability(message) => Error::Durability(message.clone()),
        Error::Corrupt(message) => Error::Corrupt(message.clone()),
        Error::Rollback { .. } => Error::Corrupt(error.to_string()),
        Error::Io(source) => Error::Io(std::io::Error::new(source.kind(), source.to_string())),
        other => Error::Io(std::io::Error::other(other.to_string())),
    }
}

#[cfg(test)]
mod sharing {
    use super::*;
    #[test]
    fn a_corrupt_error_shared_again_keeps_one_consistency_prefix() {
        let original = Error::Corrupt("torn page".into());
        assert_eq!(shared(&shared(&original)).to_string(), original.to_string());
    }
    #[test]
    fn a_shared_missing_operation_stays_typed() {
        let original = Error::Application(Box::new(crate::network::MissingOperation));
        assert!(
            matches!(shared(&original), Error::Application(cause) if cause.is::<crate::network::MissingOperation>())
        );
    }
}
