use crate::{
    Failure,
    bootstrap_intent::{BootstrapIntent, BootstrapIntentFile},
};
use rocky_core::{ResourceScope, TypedRows};
use rocky_secure::{
    EncryptedReplica, MAX_SECURE_FRAME, PublicKey,
    network::{CatchUp, NativeSession, Pushed, ScopeSync, SealImports, link::channels::Handle},
};

pub(crate) const QUOTA: usize = MAX_SECURE_FRAME / 2;
const SESSIONS: usize = 16;
const PARALLEL: usize = rocky_secure::network::link::CHANNELS as usize - 3;

pub(crate) struct Admission {
    pub pass: u64,
    pub comparison: rocky_secure::network::link::Comparison,
    pub deliveries: bool,
    pub held_changes: bool,
    pub discovery_differs: bool,
    pub revocations_before: Option<rocky_core::Commitment>,
}

pub(crate) struct Upstream<'a> {
    pub link: Handle,
    pub just_admitted: Option<Admission>,
    pub observations: &'a crate::status::Observations,
    pub peer: PublicKey,
    pub refresh_control: bool,
    pub control_started: std::cell::Cell<bool>,
    pub contacts: Option<&'a dyn rocky_secure::network::ContactHandler>,
    pub renew_from: Option<rocky_core::Commitment>,
    pub keep: Option<&'a dyn Fn(ResourceScope, PublicKey, Option<rocky_core::Commitment>) -> bool>,
}

#[derive(Debug)]
pub(crate) struct Learned;
impl std::fmt::Display for Learned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the peer sent revocation statements; renewing before sync")
    }
}
impl std::error::Error for Learned {}

#[derive(Debug)]
struct Unfinished;
impl std::fmt::Display for Unfinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sync exceeded its session budget; it continues on the next sync")
    }
}
impl std::error::Error for Unfinished {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Remaining {
    Nothing,
    FailedScopes,
    SessionBudget,
}

fn counts_against_import(error: &Failure) -> bool {
    if error.is::<Unfinished>() || error.is::<Learned>() {
        return false;
    }
    error
        .downcast_ref::<rocky_secure::Error>()
        .is_none_or(rocky_secure::network::counts_against_checkpoint)
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Moved {
    pub pulled: usize,
    pub pushed: usize,
    pub bytes: usize,
    pub sent: usize,
    pub checkpoint: Option<(rocky_core::Commitment, u64)>,
}
impl Moved {
    pub fn is_empty(&self) -> bool {
        self.pulled == 0 && self.pushed == 0 && self.checkpoint.is_none()
    }
    fn import(&mut self, report: ScopeSync) -> CatchUp {
        self.pulled += report.catch_up.frames;
        self.bytes += report.catch_up.bytes;
        self.checkpoint = report
            .rebootstrap
            .map(|imported| (imported.checkpoint, imported.superseded));
        report.catch_up
    }
    fn merge(&mut self, other: Self) {
        self.pulled += other.pulled;
        self.pushed += other.pushed;
        self.bytes += other.bytes;
        self.sent += other.sent;
        self.checkpoint = other.checkpoint.or(self.checkpoint);
    }
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Transfer {
    pub repair_generation: Option<u64>,
    pub scopes: Vec<(ResourceScope, Moved)>,
    pub refused: Vec<ResourceScope>,
    pub held: Vec<ResourceScope>,
    pub open_imports: std::collections::BTreeSet<ResourceScope>,
    pub waiting: Vec<ResourceScope>,
    pub unfinished: Vec<ResourceScope>,
    pub failed: Vec<ResourceScope>,
    pub denied: Vec<ResourceScope>,
}
impl Transfer {
    pub fn extend(&mut self, other: Self) {
        for scope in other.failed {
            self.fail(scope);
        }
        for scope in other.unfinished {
            self.unfinished(scope);
        }
        for (scope, moved) in other.scopes {
            self.add(scope, moved);
        }
        self.refuse(&other.refused);
        for scope in other.denied {
            self.deny(scope);
        }
        self.wait(&other.waiting);
        self.open_imports.extend(other.open_imports);
        for scope in other.held {
            if !self.held.contains(&scope) {
                self.held.push(scope);
            }
        }
    }
    pub fn add_moved_before_the_link_ended(&mut self, cut_off: Self) {
        for (scope, moved) in cut_off.scopes {
            self.add(scope, moved);
        }
    }
    fn request_failed(&mut self, scope: ResourceScope, error: &Failure) {
        let refused = matches!(error.downcast_ref::<rocky_secure::Error>(),
            Some(rocky_secure::Error::Application(cause))
                if cause.downcast_ref::<rocky_secure::network::RequestRefusal>()
                    == Some(&rocky_secure::network::RequestRefusal::NotPermitted));
        if refused {
            self.deny(scope);
        } else {
            self.fail(scope);
        }
    }
    fn deny(&mut self, scope: ResourceScope) {
        self.refuse(&[scope]);
        if !self.denied.contains(&scope) {
            self.denied.push(scope);
        }
    }
    fn fail(&mut self, scope: ResourceScope) {
        if !self.failed.contains(&scope) {
            self.failed.push(scope);
        }
    }
    fn unfinished(&mut self, scope: ResourceScope) {
        if !self.unfinished.contains(&scope) {
            self.unfinished.push(scope);
        }
    }
    fn refuse(&mut self, scopes: &[ResourceScope]) {
        for scope in scopes {
            if !self.refused.contains(scope) {
                self.refused.push(*scope);
            }
        }
    }
    fn wait(&mut self, scopes: &[ResourceScope]) {
        for scope in scopes {
            if !self.waiting.contains(scope) {
                self.waiting.push(*scope);
            }
        }
    }
    fn add(&mut self, scope: ResourceScope, moved: Moved) {
        if moved.is_empty() {
            return;
        }
        match self.scopes.iter_mut().find(|(known, _)| *known == scope) {
            Some((_, held)) => held.merge(moved),
            None => self.scopes.push((scope, moved)),
        }
    }
}

pub(crate) async fn reconcile(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    scopes: &[ResourceScope],
    progress: impl Fn(bool),
    first: Option<NativeSession>,
) -> Result<(Remaining, Transfer), Failure> {
    let mut transfer = Transfer::default();
    replica.drop_abandoned_imports().await?;
    let rows_result = Box::pin(rows(
        replica,
        upstream,
        scopes,
        progress,
        &mut transfer,
        first,
    ))
    .await;
    let cleaned = replica.drop_abandoned_imports().await;
    let remaining = match rows_result {
        Err(error) => {
            upstream
                .observations
                .record_partial(upstream.peer.to_hex(), transfer);
            return Err(error);
        }
        Ok(_) if !transfer.failed.is_empty() => Remaining::FailedScopes,
        Ok(remaining) => remaining,
    };
    cleaned?;
    transfer.open_imports = replica.incomplete_imports().await?;
    Ok((remaining, transfer))
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Planned {
    pub scope: ResourceScope,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub checkpoint: rocky_core::Commitment,
    pub rows: u64,
}
pub(crate) async fn bootstrap(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    scopes: &[ResourceScope],
    file: &BootstrapIntentFile,
    mut expected: BootstrapIntent,
    transfer: &mut Transfer,
    mut first: Option<NativeSession>,
) -> Result<Option<BootstrapIntent>, Failure> {
    let mut pending = scopes.to_vec();
    let mut totals = expected.totals().to_vec();
    let mut planned = Vec::new();
    let mut offerless = Vec::new();
    let offers = async {
        if scopes.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut planning = match first.take() {
            Some(session) => session,
            None => session(replica, upstream).await?,
        };
        refresh_tip_graph(replica, upstream, &mut planning).await?;
        if !planning.follows_same_tip(replica).await {
            return Ok::<_, Failure>(None);
        }
        let offers = planning.offered_rows(replica, scopes).await?;
        first = Some(planning);
        Ok(Some(offers))
    }
    .await;
    let offers = match offers {
        Err(error) => {
            for scope in scopes {
                transfer.request_failed(*scope, &error);
            }
            Vec::new()
        }
        Ok(None) => Vec::new(),
        Ok(Some(offers)) => scopes.iter().zip(offers).collect(),
    };
    for (scope, offer) in offers {
        let offer = match offer {
            Err(error) => {
                transfer.request_failed(*scope, &Failure::from(error));
                continue;
            }
            Ok(offer) => offer,
        };
        if let Some((checkpoint, _)) = offer
            && deferred(replica, upstream, *scope, Some(checkpoint)).await?
        {
            continue;
        }
        match offer {
            Some((checkpoint, _))
                if replica.import_failures(*scope, checkpoint).await?
                    >= rocky_secure::IMPORT_ATTEMPTS =>
            {
                pending.retain(|known| known != scope);
            }
            Some((checkpoint, rows)) => {
                let plan = Planned {
                    scope: *scope,
                    checkpoint,
                    rows,
                };
                totals.retain(|old| old.scope != *scope);
                totals.push(plan.clone());
                planned.push(plan);
            }
            None => {
                if replica.imports_directly(*scope).await {
                    let traded =
                        trade_direct_import(replica, upstream, &mut first, *scope, transfer).await;
                    if let Err(error) = traded {
                        if error.is::<Unfinished>() {
                            transfer.unfinished(*scope);
                        } else {
                            transfer.request_failed(*scope, &error);
                        }
                        continue;
                    }
                    if replica.imports_directly(*scope).await {
                        continue;
                    }
                }
                if !replica.holds_unfinalized_revoked_frames(*scope).await? {
                    offerless.push(*scope);
                }
            }
        }
    }
    if !offerless.is_empty() {
        match held_without_import(replica, upstream, &mut first, &offerless).await {
            Ok(held) => pending.retain(|known| !held.contains(known)),
            Err(error) => {
                for scope in &offerless {
                    transfer.request_failed(*scope, &error);
                }
            }
        }
    }
    planned.sort_by_key(|plan| (plan.rows == 0, plan.rows));
    expected = file.record_progress(&expected, &pending, &totals).await?;
    replica
        .set_importing(pending.iter().copied().collect())
        .await;
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let settling = tokio::sync::Mutex::new((pending, expected));
    let (progress, totals) = (&settling, &totals);
    let nodes = replica.dependency_graph(planned, |plan| plan.scope).await?;
    let import = |plan: Planned, mut first: Option<NativeSession>| async move {
        let (scope, checkpoint) = (plan.scope, plan.checkpoint);
        let mut moved = Transfer::default();
        let imported = async {
            let mut imported = false;
            for _ in 0..SESSIONS {
                let mut session = match first.take() {
                    Some(session) => session,
                    None => session(replica, upstream).await?,
                };
                let (catch_up, checkpoint) = if imported {
                    match session.sync_scope(replica, scope, QUOTA).await {
                        Err(error) if rocky_secure::network::refuses_candidate(&error) => {
                            session.close().await?;
                            return Ok::<_, Failure>(());
                        }
                        report => {
                            let report = report?;
                            (
                                report.catch_up,
                                report.rebootstrap.map(|r| (r.checkpoint, r.superseded)),
                            )
                        }
                    }
                } else {
                    let report = match session.bootstrap_scope(replica, scope, QUOTA).await {
                        Err(error) if rocky_secure::network::refuses_candidate(&error) => {
                            session.close().await?;
                            return Ok::<_, Failure>(());
                        }
                        report => report?.ok_or("the peer withdrew its checkpoint")?,
                    };
                    imported = report.rebootstrap.is_some();
                    (
                        report.catch_up,
                        report.rebootstrap.map(|r| (r.checkpoint, r.superseded)),
                    )
                };
                moved.add(
                    scope,
                    Moved {
                        pulled: catch_up.frames,
                        bytes: catch_up.bytes,
                        checkpoint,
                        ..Moved::default()
                    },
                );
                session.close().await?;
                if !catch_up.exhausted {
                    replica.flush().await?;
                    return Ok::<_, Failure>(());
                }
            }
            Err(Box::new(Unfinished) as Failure)
        }
        .await;
        let settled = match &imported {
            Ok(()) => {
                async {
                    let mut progress = progress.lock().await;
                    let (pending, expected) = &mut *progress;
                    pending.retain(|known| *known != scope);
                    *expected = file.record_progress(expected, pending, totals).await?;
                    replica
                        .set_importing(pending.iter().copied().collect())
                        .await;
                    Ok::<_, Failure>(())
                }
                .await
            }
            Err(error) if counts_against_import(error) => replica
                .import_failed(scope, checkpoint)
                .await
                .map(drop)
                .map_err(Failure::from),
            Err(_) => Ok(()),
        };
        (scope, moved, imported, settled)
    };
    let mut schedule = DependencySchedule::new(nodes);
    let mut imports = FuturesUnordered::new();
    let run_node = |index: usize, plans: Vec<Planned>, mut reused: Option<NativeSession>| async move {
        let mut done = Vec::with_capacity(plans.len());
        let mut ok = true;
        for plan in plans {
            let outcome = import(plan, reused.take()).await;
            let unsettled = outcome.2.is_err() || outcome.3.is_err();
            done.push(outcome);
            if unsettled {
                ok = false;
                break;
            }
        }
        (index, ok, done)
    };
    while imports.len() < PARALLEL {
        let Some((index, plans)) = schedule.next_ready() else {
            break;
        };
        imports.push(run_node(index, plans, first.take()));
    }
    while let Some((index, ok, done)) = imports.next().await {
        for (scope, moved, imported, settled) in done {
            transfer.extend(moved);
            settled?;
            if let Err(error) = imported {
                if error.is::<Unfinished>() {
                    transfer.unfinished(scope);
                } else {
                    transfer.request_failed(scope, &error);
                }
            }
        }
        schedule.complete(index, ok);
        while imports.len() < PARALLEL {
            let Some((index, plans)) = schedule.next_ready() else {
                break;
            };
            imports.push(run_node(index, plans, first.take()));
        }
    }
    drop(imports);
    if let Some(session) = first.take() {
        session.close().await?;
    }
    let (pending, expected) = settling.into_inner();
    Ok(pending.is_empty().then_some(expected))
}
async fn trade_direct_import(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    first: &mut Option<NativeSession>,
    scope: ResourceScope,
    transfer: &mut Transfer,
) -> Result<(), Failure> {
    for _ in 0..SESSIONS {
        let mut link = match first.take() {
            Some(link) => link,
            None => session(replica, upstream).await?,
        };
        if !link.follows_same_tip(replica).await {
            return Ok(());
        }
        let pulled = link.trade(replica, scope, QUOTA).await?;
        transfer.add(
            scope,
            Moved {
                pulled: pulled.frames,
                bytes: pulled.bytes,
                pushed: pulled.pushed.frames,
                sent: pulled.pushed.bytes,
                ..Moved::default()
            },
        );
        if pulled.exhausted {
            link.close().await?;
            continue;
        }
        *first = Some(link);
        if !pulled.behind && !pulled.stalled() {
            replica.drop_unneeded_import(scope).await?;
        }
        return Ok(());
    }
    Err(Box::new(Unfinished))
}
async fn held_without_import(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    first: &mut Option<NativeSession>,
    scopes: &[ResourceScope],
) -> Result<Vec<ResourceScope>, Failure> {
    let mut planning = match first.take() {
        Some(session) => session,
        None => session(replica, upstream).await?,
    };
    if !planning.follows_same_tip(replica).await {
        return Ok(Vec::new());
    }
    let exchange = planning.changed_scopes(replica, scopes).await?;
    *first = Some(planning);
    let mut held = Vec::new();
    for &scope in scopes {
        if exchange.refused.contains(&scope)
            || exchange.importing.contains(&scope)
            || (exchange.changed.contains(&scope) && replica.holds_revoked_frames(scope).await?)
        {
            continue;
        }
        held.push(scope);
    }
    Ok(held)
}
async fn deferred(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    scope: ResourceScope,
    offered: Option<rocky_core::Commitment>,
) -> Result<bool, Failure> {
    let Some(keep) = upstream.keep else {
        return Ok(false);
    };
    let Some((staged, cursor, _)) = replica.rebootstrap_progress(scope).await? else {
        return Ok(false);
    };
    if offered == Some(staged) || cursor.is_none() {
        return Ok(false);
    }
    Ok(replica
        .rebootstrap_source(scope, staged)
        .await
        .is_some_and(|peer| peer != upstream.peer && keep(scope, peer, cursor)))
}
pub(crate) async fn session(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
) -> Result<NativeSession, Failure> {
    let mut session = upstream.link.open().await?;
    if upstream.refresh_control && !upstream.control_started.replace(true) {
        let admission = upstream.just_admitted.as_ref();
        match admission {
            Some(admission) => {
                session
                    .refresh_revocations_since(replica, &admission.comparison)
                    .await?
            }
            None => session.refresh_revocations(replica).await?,
        }
        if let Some(handler) = upstream.contacts
            && admission.is_none_or(|admission| admission.discovery_differs)
        {
            crate::mesh::exchange(&mut session, handler).await?;
        }
    }
    if let Some(digest) = upstream.renew_from
        && replica.revocation_digest().await? != digest
    {
        session.close().await?;
        return Err(Box::new(Learned));
    }
    Ok(session)
}
async fn refresh_tip_graph(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    session: &mut NativeSession,
) -> Result<(), Failure> {
    if !upstream.refresh_control {
        return Ok(());
    }
    match &upstream.just_admitted {
        Some(admission) => {
            session
                .sync_tip_graph_since(replica, &admission.comparison)
                .await?
        }
        None => session.sync_tip_graph(replica).await?,
    }
    Ok(())
}
async fn rows(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    scopes: &[ResourceScope],
    progress: impl Fn(bool),
    transfer: &mut Transfer,
    mut first: Option<NativeSession>,
) -> Result<Remaining, Failure> {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let mut planning = match first.take() {
        Some(session) => session,
        None => session(replica, upstream).await?,
    };
    refresh_tip_graph(replica, upstream, &mut planning).await?;
    let imports = planning
        .rebootstrap_scopes_at_seals(replica, scopes)
        .await?;
    let Some(mut planning) = after_imports(upstream, transfer, planning, imports).await? else {
        return Ok(Remaining::SessionBudget);
    };
    let imports = planning
        .pull_wanted_seals_for_scopes(replica, scopes)
        .await?;
    let Some(mut planning) = after_imports(upstream, transfer, planning, imports).await? else {
        return Ok(Remaining::SessionBudget);
    };
    let awaiting = awaiting_listed_checkpoint(replica, scopes).await?;
    let admission = upstream.just_admitted.as_ref();
    if admission.is_none_or(|admission| admission.held_changes)
        && replica.has_listed_statements().await?
    {
        let ordered: Vec<_> = replica
            .dependency_graph(scopes.to_vec(), |scope| *scope)
            .await?
            .into_iter()
            .flat_map(|node| node.items)
            .collect();
        if planning.sync_held_changes(replica, &ordered, QUOTA).await? {
            planning.close().await?;
            return Ok(Remaining::SessionBudget);
        }
    }
    let mut exchange = match admission {
        Some(admission) => {
            planning
                .changed_scopes_since(replica, scopes, &admission.comparison)
                .await?
        }
        None => planning.changed_scopes(replica, scopes).await?,
    };
    for scope in scopes {
        if !exchange.refused.contains(scope)
            && !exchange.importing.contains(scope)
            && !exchange.changed.contains(scope)
            && replica.imports_directly(*scope).await
        {
            exchange.changed.push(*scope);
        }
    }
    transfer.refuse(&exchange.refused);
    transfer.wait(&exchange.importing);
    for scope in scopes {
        if !exchange.refused.contains(scope) && !transfer.held.contains(scope) {
            transfer.held.push(*scope);
        }
    }
    let mut planning = if exchange.changed.is_empty() {
        Some(planning)
    } else {
        planning.close().await?;
        None
    };
    let changed = exchange.changed;
    let nodes = replica
        .dependency_graph(changed.clone(), |scope| *scope)
        .await?;
    let mut schedule = DependencySchedule::new(nodes);
    let mut pending = FuturesUnordered::new();
    let run_node = |index: usize, node_scopes: Vec<ResourceScope>| {
        let progress = &progress;
        async move {
            let mut done = Vec::with_capacity(node_scopes.len());
            let mut kept = None;
            let mut ok = true;
            for scope in node_scopes {
                let mut moved = Transfer::default();
                match rows_scope(
                    replica,
                    upstream,
                    &[scope],
                    progress,
                    &mut moved,
                    kept.take(),
                )
                .await
                {
                    Ok(session) => {
                        kept = session;
                        done.push((scope, moved, Ok(())));
                    }
                    Err(error) => {
                        ok = false;
                        done.push((scope, moved, Err(error)));
                        break;
                    }
                }
            }
            if let Some(session) = kept
                && let Err(error) = session.close().await
            {
                ok = false;
                if let Some((_, _, result)) = done.last_mut()
                    && result.is_ok()
                {
                    *result = Err(error.into());
                }
            }
            (index, ok, done)
        }
    };
    while pending.len() < PARALLEL {
        let Some((index, node_scopes)) = schedule.next_ready() else {
            break;
        };
        pending.push(run_node(index, node_scopes));
    }
    let mut remaining = Remaining::Nothing;
    let mut completed = std::collections::BTreeSet::new();
    while let Some((index, ok, done)) = pending.next().await {
        for (scope, moved, result) in done {
            transfer.extend(moved);
            match result {
                Ok(()) => {
                    completed.insert(scope);
                }
                Err(error) => {
                    if error.is::<Learned>() {
                        return Err(error);
                    }
                    if error.is::<Unfinished>() {
                        transfer.unfinished(scope);
                        remaining = Remaining::SessionBudget;
                    } else {
                        transfer.request_failed(scope, &error);
                    }
                    progress(false);
                }
            }
        }
        schedule.complete(index, ok);
        while pending.len() < PARALLEL {
            let Some((index, node_scopes)) = schedule.next_ready() else {
                break;
            };
            pending.push(run_node(index, node_scopes));
        }
    }
    for scope in changed {
        if !completed.contains(&scope) && !transfer.failed.contains(&scope) {
            transfer.unfinished(scope);
        }
    }
    if !awaiting_listed_checkpoint(replica, scopes)
        .await?
        .is_subset(&awaiting)
    {
        let mut linked = match planning.take() {
            Some(session) => session,
            None => session(replica, upstream).await?,
        };
        let imports = linked.rebootstrap_scopes_at_seals(replica, scopes).await?;
        planning = after_imports(upstream, transfer, linked, imports).await?;
        if planning.is_none() {
            return Ok(Remaining::SessionBudget);
        }
    }
    if upstream.refresh_control {
        let mut control = match planning.take() {
            Some(session) => session,
            None => session(replica, upstream).await?,
        };
        let imports = control.replace_outdated_bases(replica).await?;
        let Some(control) = after_imports(upstream, transfer, control, imports).await? else {
            return Ok(Remaining::SessionBudget);
        };
        control.close().await?;
    } else if let Some(planning) = planning {
        planning.close().await?;
    }
    Ok(remaining)
}
async fn after_imports(
    upstream: &Upstream<'_>,
    transfer: &mut Transfer,
    session: NativeSession,
    imports: SealImports,
) -> Result<Option<NativeSession>, Failure> {
    let a_failed_import_may_have_ended_the_session = !imports.failed.is_empty();
    for (scope, error) in imports.failed {
        transfer.request_failed(scope, &error.into());
    }
    if imports.exhausted {
        session.close().await?;
        return Ok(None);
    }
    if a_failed_import_may_have_ended_the_session {
        drop(session);
        return Ok(Some(upstream.link.open().await?));
    }
    Ok(Some(session))
}
async fn awaiting_listed_checkpoint(
    replica: &EncryptedReplica<TypedRows>,
    scopes: &[ResourceScope],
) -> Result<std::collections::BTreeSet<ResourceScope>, Failure> {
    let Some((domain, _)) = replica.followed_bookmark().await else {
        return Ok(std::collections::BTreeSet::new());
    };
    let mut awaiting = replica.awaiting_listed_checkpoint(domain).await?;
    if !scopes.is_empty() {
        awaiting.retain(|scope| scopes.contains(scope));
    }
    Ok(awaiting)
}
async fn rows_scope(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    scopes: &[ResourceScope],
    progress: impl Fn(bool),
    transfer: &mut Transfer,
    mut first: Option<NativeSession>,
) -> Result<Option<NativeSession>, Failure> {
    for _ in 0..SESSIONS {
        let mut session = match first.take() {
            Some(session) => session,
            None => {
                let session = upstream.link.open().await?;
                if let Some(digest) = upstream.renew_from
                    && replica.revocation_digest().await? != digest
                {
                    session.close().await?;
                    return Err(Box::new(Learned));
                }
                session
            }
        };
        let mut exhausted = false;
        let exchange = rocky_secure::network::FrontierExchange {
            changed: scopes.to_vec(),
            ..Default::default()
        };
        for scope in &exchange.changed {
            let mut pulled = session.trade(replica, *scope, QUOTA).await?;
            if !pulled.behind
                && !pulled.exhausted
                && !pulled.stalled()
                && replica.imports_directly(*scope).await
            {
                replica.drop_unneeded_import(*scope).await?;
            }
            let mut moved = Moved {
                pulled: pulled.frames,
                bytes: pulled.bytes,
                pushed: pulled.pushed.frames,
                sent: pulled.pushed.bytes,
                ..Moved::default()
            };
            if !pulled.exhausted
                && (pulled.state.is_some()
                    || pulled.behind
                    || pulled.stalled()
                    || replica.imports_directly(*scope).await)
            {
                let own = push_own(replica, &mut session, *scope, &mut pulled, &mut moved).await?;
                if own.exhausted {
                    transfer.add(*scope, moved);
                    exhausted = true;
                    break;
                }
                match restore_base(
                    replica,
                    upstream,
                    &mut session,
                    *scope,
                    &mut pulled,
                    &mut moved,
                    &progress,
                )
                .await
                {
                    Ok(Restored::Done) => {}
                    Ok(Restored::Unfinished) => {
                        transfer.unfinished(*scope);
                        transfer.add(*scope, moved);
                        continue;
                    }
                    Ok(Restored::NoBaseOffered) => {
                        transfer.fail(*scope);
                        transfer.add(*scope, moved);
                        continue;
                    }
                    Err(error) if counts_against_import(&error) => {
                        progress(false);
                        transfer.add(*scope, moved);
                        transfer.request_failed(*scope, &error);
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
            }
            if pulled.exhausted {
                transfer.add(*scope, moved);
                exhausted = true;
                break;
            }
            let own = push_own(replica, &mut session, *scope, &mut pulled, &mut moved).await?;
            if pulled.stalled() {
                transfer.unfinished(*scope);
            }
            let peer_restores_from_checkpoint = own.behind;
            if peer_restores_from_checkpoint {
                transfer.wait(&[*scope]);
            }
            transfer.add(*scope, moved);
            if own.exhausted {
                exhausted = true;
                break;
            }
        }
        if !exhausted {
            for scope in scopes {
                if exchange.refused.contains(scope)
                    || deferred(replica, upstream, *scope, None).await?
                {
                    continue;
                }
                match session.replace_with_listed(replica, *scope).await {
                    Ok(true) => {}
                    Ok(false) => {
                        exhausted = true;
                        break;
                    }
                    Err(error) => {
                        let error = Failure::from(error);
                        if !counts_against_import(&error) {
                            return Err(error);
                        }
                        transfer.request_failed(*scope, &error);
                        return Ok(None);
                    }
                }
            }
        }
        if !exhausted {
            return Ok(Some(session));
        }
        session.close().await?;
    }
    Err(Box::new(Unfinished))
}
async fn push_own(
    replica: &EncryptedReplica<TypedRows>,
    session: &mut NativeSession,
    scope: ResourceScope,
    pulled: &mut CatchUp,
    moved: &mut Moved,
) -> Result<Pushed, Failure> {
    let pushed = session
        .push_beyond(replica, scope, pulled.peer.take(), QUOTA)
        .await?;
    moved.pushed += pushed.frames;
    moved.sent += pushed.bytes;
    Ok(pushed)
}
enum Restored {
    Done,
    Unfinished,
    NoBaseOffered,
}
async fn restore_base(
    replica: &EncryptedReplica<TypedRows>,
    upstream: &Upstream<'_>,
    session: &mut NativeSession,
    scope: ResourceScope,
    pulled: &mut CatchUp,
    moved: &mut Moved,
    progress: &impl Fn(bool),
) -> Result<Restored, Failure> {
    if let Some(advice) = pulled.state.take() {
        let failures = replica.import_failures(scope, advice.checkpoint).await?;
        let defer = deferred(replica, upstream, scope, Some(advice.checkpoint)).await?;
        if defer && replica.imports_directly(scope).await {
            return Ok(Restored::Unfinished);
        }
        if failures < rocky_secure::IMPORT_ATTEMPTS && !defer {
            progress(true);
            match session
                .bootstrap_advised_scope(replica, scope, QUOTA, Some(&advice))
                .await
            {
                Ok(Some(report)) => *pulled = moved.import(report),
                Err(error) if rocky_secure::network::refuses_candidate(&error) => {
                    progress(false);
                    *pulled = session.catch_up(replica, scope, QUOTA).await?;
                    moved.pulled += pulled.frames;
                    moved.bytes += pulled.bytes;
                }
                result => {
                    if result
                        .as_ref()
                        .err()
                        .is_none_or(rocky_secure::network::counts_against_checkpoint)
                    {
                        replica.import_failed(scope, advice.checkpoint).await?;
                    }
                    return Err(match result {
                        Err(error) => error.into(),
                        _ => "the peer withdrew the advised checkpoint".into(),
                    });
                }
            }
            if !pulled.exhausted {
                progress(false);
            }
        } else {
            *pulled = session.catch_up(replica, scope, QUOTA).await?;
            moved.pulled += pulled.frames;
            moved.bytes += pulled.bytes;
            if !pulled.behind {
                if !pulled.exhausted && replica.imports_directly(scope).await {
                    replica.drop_unneeded_import(scope).await?;
                }
                return Ok(Restored::Done);
            }
        }
    }
    if pulled.exhausted
        || (!pulled.behind && !pulled.stalled() && !replica.imports_directly(scope).await)
    {
        return Ok(Restored::Done);
    }
    if deferred(replica, upstream, scope, None).await? {
        return Ok(Restored::Unfinished);
    }
    progress(true);
    match session.bootstrap_scope(replica, scope, QUOTA).await {
        Ok(None) => {
            progress(false);
            return Ok(match pulled.behind {
                true => Restored::NoBaseOffered,
                false => Restored::Unfinished,
            });
        }
        Err(error) if rocky_secure::network::refuses_candidate(&error) => {
            progress(false);
            return Ok(Restored::Unfinished);
        }
        Ok(Some(report)) => *pulled = moved.import(report),
        Err(error) => return Err(error.into()),
    }
    if !pulled.exhausted {
        progress(false);
    }
    Ok(Restored::Done)
}

struct DependencySchedule<T> {
    items: Vec<Option<Vec<T>>>,
    dependents: Vec<Vec<usize>>,
    waiting: Vec<usize>,
    blocked: Vec<bool>,
    ready: std::collections::VecDeque<usize>,
}

impl<T> DependencySchedule<T> {
    fn new(nodes: Vec<rocky_secure::DependencyNode<T>>) -> Self {
        let count = nodes.len();
        let mut items = Vec::with_capacity(count);
        let mut dependents = vec![Vec::new(); count];
        let mut waiting = Vec::with_capacity(count);
        let mut ready = std::collections::VecDeque::new();
        for (index, node) in nodes.into_iter().enumerate() {
            items.push(Some(node.items));
            waiting.push(node.parents.len());
            if node.parents.is_empty() {
                ready.push_back(index);
            }
            for parent in node.parents {
                dependents[parent].push(index);
            }
        }
        Self {
            items,
            dependents,
            waiting,
            blocked: vec![false; count],
            ready,
        }
    }

    fn next_ready(&mut self) -> Option<(usize, Vec<T>)> {
        while let Some(index) = self.ready.pop_front() {
            if self.blocked[index] {
                continue;
            }
            if let Some(items) = self.items[index].take() {
                return Some((index, items));
            }
        }
        None
    }

    fn complete(&mut self, index: usize, ok: bool) {
        if ok {
            for &child in &self.dependents[index] {
                self.waiting[child] = self.waiting[child].saturating_sub(1);
                if self.waiting[child] == 0 && !self.blocked[child] {
                    self.ready.push_back(child);
                }
            }
        } else {
            let mut stack = vec![index];
            while let Some(node) = stack.pop() {
                for &child in &self.dependents[node] {
                    if !self.blocked[child] {
                        self.blocked[child] = true;
                        stack.push(child);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DependencySchedule;
    use rocky_secure::DependencyNode;

    #[test]
    fn star_releases_all_children_after_parent_succeeds() {
        let mut schedule = DependencySchedule::new(vec![
            DependencyNode {
                items: vec!["hub"],
                parents: vec![],
            },
            DependencyNode {
                items: vec!["c1"],
                parents: vec![0],
            },
            DependencyNode {
                items: vec!["c2"],
                parents: vec![0],
            },
            DependencyNode {
                items: vec!["c3"],
                parents: vec![0],
            },
            DependencyNode {
                items: vec!["c4"],
                parents: vec![0],
            },
        ]);
        let (hub, items) = schedule.next_ready().unwrap();
        assert_eq!((hub, items), (0, vec!["hub"]));
        assert!(schedule.next_ready().is_none());
        schedule.complete(hub, true);
        let mut children = Vec::new();
        while let Some((_, items)) = schedule.next_ready() {
            children.extend(items);
        }
        assert_eq!(children, vec!["c1", "c2", "c3", "c4"]);
    }

    #[test]
    fn failed_parent_blocks_descendants_without_blocking_unrelated_nodes() {
        let mut schedule = DependencySchedule::new(vec![
            DependencyNode {
                items: vec!["parent"],
                parents: vec![],
            },
            DependencyNode {
                items: vec!["other"],
                parents: vec![],
            },
            DependencyNode {
                items: vec!["child"],
                parents: vec![0],
            },
            DependencyNode {
                items: vec!["grandchild"],
                parents: vec![0, 2],
            },
        ]);
        let (parent, _) = schedule.next_ready().unwrap();
        let (other, _) = schedule.next_ready().unwrap();
        assert!(schedule.next_ready().is_none());
        schedule.complete(parent, false);
        schedule.complete(other, true);
        assert!(schedule.next_ready().is_none());
    }
}
