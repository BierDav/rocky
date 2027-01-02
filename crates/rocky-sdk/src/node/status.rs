use super::*;
use crate::{bootstrap_intent::RecordedIntent, status::*};

impl Node {
    pub(super) fn status_time(&self) -> Result<u64, Failure> {
        #[cfg(test)]
        if let Some((time, anchor)) = *self
            .status_clock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return Ok(time.saturating_add(anchor.elapsed().as_secs()));
        }
        now()
    }
    pub(super) fn observed_scope(&self, scope: ResourceScope) -> crate::ScopeStatus {
        let domain = self.domain();
        let root = domain.scopes().find(|(_, root)| root.table == scope.table);
        crate::ScopeStatus {
            table: root.map(|(name, _)| name.to_owned()),
            table_id: HEXLOWER.encode(&scope.table),
            encryption: HEXLOWER.encode(&scope.encryption),
            partition: root.is_some_and(|(_, root)| root != scope),
        }
    }
    pub(super) async fn observed_peers(&self) -> Vec<crate::Peer> {
        let observations = self.observations.snapshot();
        let settings = self.settings.lock().await;
        let met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        let service = self.current();
        let live_nodes = service
            .as_ref()
            .map(|service| service.live.nodes())
            .unwrap_or_default();
        let nodes: std::collections::BTreeSet<PublicKey> = settings
            .peers
            .keys()
            .chain(met.keys())
            .chain(live_nodes.iter())
            .filter(|node| live_nodes.contains(node) || !settings.revocations.revokes(node))
            .copied()
            .collect();
        nodes
            .into_iter()
            .map(|key| {
                let node = key.to_hex();
                let contact = settings.peers.get(&key);
                let retry = self
                    .retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key)
                    .map(|retry| RetryStatus {
                        pending: retry.pending.pending(),
                        reconciliation_retry_at_epoch_millis: retry.retry.deadline_epoch_millis(),
                        link_retry_at_epoch_millis: retry.link_retry.deadline_epoch_millis(),
                    });
                crate::Peer {
                    node: crate::DeviceId::new(key),
                    is_issuer: settings.issuers.contains(&key),
                    is_configured: contact.is_some(),
                    source: settings.contact_meta.get(&key).map_or_else(
                        || {
                            if contact.is_some() {
                                PeerSource::Enrollment
                            } else if met.contains_key(&key) {
                                PeerSource::Session
                            } else {
                                PeerSource::Link
                            }
                        },
                        |meta| PeerSource::from_str_or_default(&meta.source),
                    ),
                    choice: self
                        .choices
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&key)
                        .copied()
                        .unwrap_or(PeerChoice::NotConsidered),
                    routes: contact
                        .into_iter()
                        .flat_map(|contact| &contact.routes)
                        .cloned()
                        .collect(),
                    is_local: settings
                        .contact_meta
                        .get(&key)
                        .is_some_and(|meta| meta.local),
                    link: service.as_ref().map_or_else(
                        || PeerLink {
                            state: LinkState::Closed,
                            opened_at_epoch_seconds: None,
                        },
                        |service| service.live.status(key),
                    ),
                    attempts: observations
                        .iter()
                        .filter(|attempt| attempt.target == node)
                        .cloned()
                        .collect(),
                    last_authenticated_exchange_at_epoch_seconds: met.get(&key).copied(),
                    retry,
                    last_sync: self
                        .last_syncs
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&key)
                        .cloned(),
                }
            })
            .collect()
    }
    pub(super) async fn observed_network(&self) -> Result<crate::NetworkStatus, Failure> {
        let service = self.current();
        let discovery = self.discovery_status();
        let peers = self.observed_peers().await;
        let connected_peer_count = peers
            .iter()
            .filter(|peer| peer.link.state == LinkState::Open)
            .count() as u64;
        Ok(crate::NetworkStatus {
            attachment: match &service {
                None => AttachmentState::Detached,
                Some(service) if *service.stage.borrow() != Stage::Open => {
                    AttachmentState::Draining
                }
                Some(_) => AttachmentState::Attached,
            },
            schemes: service
                .as_ref()
                .map(|service| service.transport.schemes())
                .unwrap_or_default()
                .iter()
                .map(|scheme| (*scheme).to_owned())
                .collect(),
            dial_only: service
                .as_ref()
                .is_some_and(|service| service.transport.dial_only()),
            ownership: service.as_ref().map(|service| {
                if service.owned {
                    NetworkOwnership::Rocky
                } else {
                    NetworkOwnership::Application
                }
            }),
            sync: self.sync_mode(),
            worker_running: *self.worker_running.borrow(),
            reconciling: *self.sync_state.borrow() != SyncActivityState::Idle,
            inbound: service.as_ref().map(|service| InboundStatus {
                active: (INBOUND - service.active.available_permits()) as u64,
                limit: INBOUND as u64,
                served: service.served.load(Ordering::Relaxed),
                refused: service.refused.load(Ordering::Relaxed),
            }),
            peers,
            connected_peer_count,
            contact_resolutions: self
                .observations
                .snapshot()
                .into_iter()
                .filter(|attempt| attempt.operation == AttemptOperation::ResolveContact)
                .collect(),
            discovery,
            last_reconciliation: self
                .last_reconciliation
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        })
    }
    pub(crate) async fn observe_status_before_writes(&self) {
        if let Err(error) = self.status_beside_writes().await {
            tracing::debug!(%error, "no status to answer beside the first write");
        }
    }
    pub(super) async fn status_beside_writes(&self) -> Result<DatabaseStatus, Failure> {
        let last = || {
            self.last_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        };
        if self.replica.sql_write_open()
            && let Some(observed_before_the_write) = last()
        {
            return Ok(observed_before_the_write);
        }
        let status = self.observed_status().await?;
        *self
            .last_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(status.clone());
        Ok(status)
    }
    pub(super) async fn observed_status(&self) -> Result<DatabaseStatus, Failure> {
        self.require_unlocked().await?;
        let collects = self.collects().await;
        self.refresh_admin_watch(collects).await?;
        let settings = self.settings.lock().await.clone();
        let generation = self.replica.generations().await?;
        let mut imports = Vec::new();
        for scope in self.scopes() {
            let staging = self.replica.rebootstrap_progress(scope).await?;
            imports.push(ScopeImportStatus {
                scope: self.observed_scope(scope),
                checkpoint: staging.map(|(id, _, _)| HEXLOWER.encode(&id)),
                cursor: staging
                    .and_then(|(_, cursor, _)| cursor.map(|cursor| HEXLOWER.encode(&cursor))),
                pages_complete: staging.map(|(_, _, complete)| complete),
            });
        }
        let recorded = self.bootstrap_intent.load_recorded().await?;
        let bootstrap_pending =
            recorded.is_some() || !self.replica.incomplete_imports().await?.is_empty();
        let renewal_routes = settings.renewal_routes();
        let revision = *self.replica.observe_revision().borrow();
        let mut blockers = self.blockers_with(recorded.as_ref()).await?;
        blockers.extend(
            self.withheld_tables()
                .await?
                .into_values()
                .map(|(_, blocker)| blocker),
        );
        blockers.sort();
        let application = self.application(&settings).await?;
        let mut status = DatabaseStatus {
            token: String::new(),
            tables: crate::status::table_names(&self.domain(), &self.scopes()),
            installation_confirmed: self
                .managed
                .as_ref()
                .map(|session| session.confirmed.load(Ordering::SeqCst)),
            observed_at_epoch_millis: epoch_millis(),
            authority: AuthorityStatus {
                principal: crate::PersonId::new(settings.identity),
                node: crate::DeviceId::new(
                    self.node_identity
                        .clone()
                        .map_err(|error| -> Failure { error.into() })?,
                ),
                is_issuer: settings.issuer(),
                expires_at_epoch_seconds: settings.expires(),
                expired: settings.expires() <= self.status_time()?,
                logged_out: self.lifecycle.lock().await.is_logged_out() || settings.logged_out,
                verified_revocation: self
                    .revocation_notice
                    .revoked(&settings)
                    .await?
                    .map(|notice| {
                        let node = self
                            .node_identity
                            .as_ref()
                            .ok()
                            .map(|node| rocky_credentials::PeerId::of(*node));
                        Ok::<_, Failure>(VerifiedRevocation {
                            id: HEXLOWER.encode(&notice.id()?),
                            statement: serde_json::to_vec(&notice)?,
                            reason: settings.revocation_reason(&notice, node)?,
                        })
                    })
                    .transpose()?,
                revocations: settings.revocation_status()?,
                access: settings.access.clone(),
                renewal_routes,
            },
            data: DataStatus {
                revision,
                generation: crate::GenerationStatus {
                    follow_required: self.replica.followed_bookmark().await.is_none(),
                    held: self.replica.held_changes().await?.len(),
                    manifest: HEXLOWER.encode(&generation.manifest),
                    current: crate::Generation {
                        schema: generation.current.schema,
                    },
                    pending: match self.replica.pending_schema().await? {
                        Some(pending) => Some(PendingGeneration {
                            tip: HEXLOWER.encode(&pending.tip.0),
                            manifest: HEXLOWER.encode(&pending.manifest),
                            waiting_on: self.remembered_follow_wait(&pending),
                        }),
                        None => None,
                    },
                    application,
                    migration: self.migration(&settings, application).await?,
                    waiting_for_issuer: !settings.issuer()
                        && application == crate::DeclaredSchema::Ahead,
                    engine: generation.engine.into(),
                    rebuilding: generation.plan.map(|plan| RebuildProgress {
                        schema: HEXLOWER.encode(&plan.schema),
                        tables: plan.tables as u64,
                    }),
                },
                partitions: self.partition_progress(&settings, &blockers).await?,
                blockers,
                bootstrap_pending,
                bootstrap: self
                    .bootstrap_progress(recorded.as_ref().map(|recorded| &recorded.intent))
                    .await?,
                imports,
                key_epochs: settings
                    .keys
                    .iter()
                    .map(|(collection, epochs)| KeyEpochStatus {
                        collection: collection.clone(),
                        epochs: epochs
                            .iter()
                            .map(|epoch| EncryptionEpoch {
                                generation: epoch.generation,
                                secret_hash: HEXLOWER.encode(&epoch.secret_hash),
                            })
                            .collect(),
                        current: epochs.iter().max().map(|epoch| EncryptionEpoch {
                            generation: epoch.generation,
                            secret_hash: HEXLOWER.encode(&epoch.secret_hash),
                        }),
                    })
                    .collect(),
            },
            network: self.observed_network().await?,
            alerts: {
                let mut alerts = self.alerts();
                alerts.extend(self.replica_alerts().await?);
                alerts.sort();
                alerts
            },
            mesh: self.mesh_status(collects)?,
        };
        let mut token_status = status.clone();
        token_status.observed_at_epoch_millis = None;
        for device in token_status.mesh.iter_mut().flatten() {
            device.report.produced_at_epoch_seconds = 0;
            device.received_at_epoch_seconds = 0;
            device.via = None;
        }
        status.token = HEXLOWER
            .encode(&commitment("rocky.sdk.status.v2", &serde_json::to_vec(&token_status)?)[..16]);
        Ok(status)
    }
}

impl Node {
    pub(super) fn observe_peer_clock(&self, peer: PublicKey, offset: i64) {
        let node = crate::DeviceId::new(peer);
        let label = peer.to_hex().get(..12).unwrap_or_default().to_owned();
        let seconds = offset.unsigned_abs().div_ceil(1_000_000);
        let kind = if offset.unsigned_abs() <= rocky_core::MAX_CLOCK_AHEAD.as_micros() as u64 {
            None
        } else if offset < 0 {
            Some(AlertKind::ClockAheadOfPeer { node, seconds })
        } else {
            Some(AlertKind::PeerClockAhead { node, seconds })
        };
        let mut clocks = self.clocks.lock().unwrap_or_else(PoisonError::into_inner);
        let prior = clocks.remove(&peer);
        let changed = prior.as_ref().map(|alert| &alert.kind) != kind.as_ref();
        let turned = prior
            .as_ref()
            .map(|alert| std::mem::discriminant(&alert.kind))
            != kind.as_ref().map(std::mem::discriminant);
        match kind {
            Some(kind) => {
                let since = match prior {
                    Some(prior) if !turned => prior.since,
                    _ => self
                        .status_time()
                        .ok()
                        .map(crate::Timestamp::from_unix_seconds),
                };
                if turned {
                    match kind {
                        AlertKind::ClockAheadOfPeer { .. } => tracing::warn!(
                            peer = label,
                            seconds,
                            "this device's clock is ahead of the peer's: its changes wait there"
                        ),
                        _ => tracing::warn!(
                            peer = label,
                            seconds,
                            "the peer's clock is ahead of this device's: its changes wait here"
                        ),
                    }
                }
                clocks.insert(peer, Alert { kind, since });
                if clocks.len() > MET
                    && let Some(other) = clocks.keys().find(|key| **key != peer).copied()
                {
                    clocks.remove(&other);
                }
            }
            None if prior.is_some() => tracing::warn!(
                peer = label,
                "the peer's clock and this device's agree within the bound again"
            ),
            None => {}
        }
        drop(clocks);
        if changed {
            self.observations.touch();
        }
    }
    pub(crate) async fn blockers(&self) -> Result<Vec<rocky_core::Blocker>, Failure> {
        let recorded = self.bootstrap_intent.load_recorded().await?;
        self.blockers_with(recorded.as_ref()).await
    }
    async fn blockers_with(
        &self,
        recorded: Option<&RecordedIntent>,
    ) -> Result<Vec<rocky_core::Blocker>, Failure> {
        use rocky_core::{Blocker, BlockerKind, ClearsBy, domain_label, scope_label};
        let mut blockers = self.replica.blockers().await?;
        for ((peer, scope), failure) in self
            .sync_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            blockers.push(Blocker {
                scope: scope_label(scope),
                kind: BlockerKind::SyncRequest {
                    refused: failure.refused,
                },
                clears_by: ClearsBy::Peer {
                    node: peer.to_hex(),
                },
                since: failure.since,
            });
        }
        let Some(RecordedIntent {
            intent,
            recorded_at_epoch_seconds,
        }) = recorded
        else {
            return Ok(blockers);
        };
        let since = Some(*recorded_at_epoch_seconds);
        let registry = self.domain().registry();
        for scope in self.bootstrap_pending(intent).await.unwrap_or_default() {
            blockers.push(Blocker {
                scope: scope_label(&scope),
                kind: BlockerKind::BootstrapMarker,
                clears_by: if scope == registry {
                    ClearsBy::Admin
                } else {
                    ClearsBy::AnyPeer
                },
                since,
            });
        }
        if let Some(inviter) = intent.awaited_inviter(&self.settings.lock().await.revocations) {
            blockers.push(Blocker {
                scope: domain_label(&self.domain().scope),
                kind: BlockerKind::AwaitingInviter,
                clears_by: ClearsBy::Peer {
                    node: inviter.to_hex(),
                },
                since,
            });
        }
        blockers.sort();
        Ok(blockers)
    }
    pub(super) fn skipped_peer(node: PublicKey, skip: SkipReason) -> PeerReconciliation {
        PeerReconciliation {
            node: crate::DeviceId::new(node),
            skip: Some(skip),
            attempts: Vec::new(),
            transfers: Vec::new(),
            refused: Vec::new(),
            waiting: Vec::new(),
            upgrade_required: false,
            retry_pending: false,
            scopes: Vec::new(),
            timeouts: Vec::new(),
        }
    }
    pub(super) fn peer_reconciliation(
        &self,
        peer: PublicKey,
        result: &Result<super::Exchanged, Failure>,
        first_attempt_id: u64,
    ) -> PeerReconciliation {
        let node = peer.to_hex();
        let mut report = PeerReconciliation {
            node: crate::DeviceId::new(peer),
            skip: None,
            attempts: self
                .observations
                .snapshot()
                .into_iter()
                .filter(|attempt| attempt.target == node && attempt.id >= first_attempt_id)
                .collect(),
            transfers: Vec::new(),
            refused: Vec::new(),
            waiting: Vec::new(),
            upgrade_required: false,
            retry_pending: result.is_err(),
            scopes: Vec::new(),
            timeouts: Vec::new(),
        };
        report.timeouts = timeouts(&report.attempts);
        let partial = if result.is_err() {
            self.observations.partial_transfer(&node)
        } else {
            None
        };
        let transfer = match result {
            Ok(super::Exchanged { work, transfer, .. }) => {
                report.retry_pending = *work != super::PeerWork::Done;
                Some(transfer)
            }
            Err(_) => partial.as_ref(),
        };
        if let Some(transfer) = transfer {
            report.refused = transfer
                .refused
                .iter()
                .map(|scope| self.observed_scope(*scope))
                .collect();
            report.waiting = transfer
                .waiting
                .iter()
                .map(|scope| self.observed_scope(*scope))
                .collect();
            report.transfers = transfer
                .scopes
                .iter()
                .map(|(scope, moved)| ScopeReconciliationTransfer {
                    scope: self.observed_scope(*scope),
                    pulled: moved.pulled as u64,
                    pushed: moved.pushed as u64,
                    received_bytes: moved.bytes as u64,
                    sent_bytes: moved.sent as u64,
                    checkpoint: moved.checkpoint.map(|(id, _)| HEXLOWER.encode(&id)),
                    superseded: moved.checkpoint.map(|(_, rows)| rows),
                })
                .collect();
            report.scopes = scope_outcomes(transfer, result.is_err())
                .into_iter()
                .map(|(scope, outcome)| ScopeOutcome {
                    scope: self.observed_scope(scope),
                    outcome,
                })
                .collect();
        }
        report
    }
    pub(super) async fn reconciliation_pass(
        &self,
        transport: Option<&dyn Transport>,
        kind: super::PassKind,
    ) -> Result<(SyncReport, super::PassOutcome), Failure> {
        if !self.online.load(Ordering::SeqCst) {
            return Err(ServiceError::SyncOff.into());
        }
        if transport.is_some() && self.settings.require_current().is_ok() {
            self.deliver_unlinks().await?;
        }
        let _syncing = self.syncing.lock().await;
        if let Some(statement) = self
            .revocation_notice
            .revoked(&self.settings.published())
            .await?
        {
            return Err(Box::new(crate::enrollment::Revoked(statement)));
        }
        let started_at_epoch_millis = epoch_millis();
        let first_attempt_id = self.observations.next_id();
        let peers = std::sync::Mutex::new(Vec::new());
        let result = {
            let transport = transport.ok_or(ServiceError::NetworkRequired("sync"))?;
            let span = tracing::info_span!(
                "sync_pass",
                automatic = kind.automatic(),
                retry_only = kind.retry_only(),
                peers = tracing::field::Empty,
                outcome = tracing::field::Empty
            );
            let guard = self.sync_guard().await;
            let guard = match kind.dial_limit() {
                Some(limit) => guard.dialing_within(limit),
                None => guard,
            };
            let result = tracing::Instrument::instrument(
                SYNC_PASS.scope(guard, async {
                    let before = self.replica.followed_tip().await;
                    let result = self
                        .run_sync_pass(transport, kind, &peers, first_attempt_id)
                        .await;
                    let switched_followed_tip =
                        result.is_ok() && self.replica.followed_tip().await != before;
                    if switched_followed_tip {
                        let again = kind.after_the_tip_moved();
                        self.run_sync_pass(transport, again, &peers, first_attempt_id)
                            .await
                    } else {
                        result
                    }
                }),
                span.clone(),
            )
            .await;
            span.record(
                "peers",
                peers.lock().unwrap_or_else(PoisonError::into_inner).len() as u64,
            );
            span.record("outcome", if result.is_ok() { "ok" } else { "error" });

            self.replace_keys_still_exposed(kind.retry_only()).await;
            result
        };
        self.try_ensure_tip_node().await;
        let peers = peers.into_inner().unwrap_or_else(PoisonError::into_inner);
        let report = SyncReport {
            contact_resolutions: self
                .observations
                .snapshot()
                .into_iter()
                .filter(|attempt| {
                    attempt.operation == AttemptOperation::ResolveContact
                        && attempt.id >= first_attempt_id
                })
                .collect(),
            started_at_epoch_millis,
            ended_at_epoch_millis: epoch_millis(),
            peers,
        };
        {
            let mut last = self
                .last_syncs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for peer in report
                .peers
                .iter()
                .filter(|peer| peer.skip.is_none() || !peer.attempts.is_empty())
            {
                last.insert(peer.node.key(), peer.clone());
            }
        }
        *self
            .last_reconciliation
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(report.clone());
        self.observations.touch();
        result.map(|outcome| (report, outcome))
    }
}

impl Node {
    pub(super) fn add_peer_report(
        reports: &std::sync::Mutex<Vec<PeerReconciliation>>,
        mut next: PeerReconciliation,
    ) {
        let mut reports = reports.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(prior) = reports.iter_mut().find(|prior| prior.node == next.node) {
            if next.skip.is_some() {
                return;
            }
            prior.skip = None;
            for attempt in next.attempts.drain(..) {
                if !prior.attempts.iter().any(|old| old.id == attempt.id) {
                    prior.attempts.push(attempt);
                }
            }
            prior.transfers.extend(next.transfers);
            prior.refused = next.refused;
            prior.waiting = next.waiting;
            prior.retry_pending = next.retry_pending;
            prior.scopes = next.scopes;
            for timeout in next.timeouts {
                match prior
                    .timeouts
                    .iter_mut()
                    .find(|known| known.kind == timeout.kind)
                {
                    Some(known) => known.count += timeout.count,
                    None => prior.timeouts.push(timeout),
                }
            }
        } else {
            reports.push(next);
        }
    }
}

fn scope_outcomes(
    transfer: &crate::sync::Transfer,
    interrupted: bool,
) -> Vec<(ResourceScope, ScopeSyncOutcome)> {
    let mut outcomes: Vec<(ResourceScope, ScopeSyncOutcome)> = Vec::new();
    let mut set = |scope: ResourceScope, outcome: ScopeSyncOutcome| match outcomes
        .iter_mut()
        .find(|(known, _)| *known == scope)
    {
        Some((_, known)) => *known = outcome,
        None => outcomes.push((scope, outcome)),
    };
    for scope in transfer
        .held
        .iter()
        .chain(transfer.scopes.iter().map(|(scope, _)| scope))
    {
        let outcome = if interrupted || transfer.open_imports.contains(scope) {
            ScopeSyncOutcome::Interrupted
        } else {
            ScopeSyncOutcome::Synced
        };
        set(*scope, outcome);
    }
    for scope in &transfer.unfinished {
        set(*scope, ScopeSyncOutcome::Interrupted);
    }
    for scope in &transfer.refused {
        set(*scope, ScopeSyncOutcome::Refused);
    }
    for scope in &transfer.waiting {
        set(*scope, ScopeSyncOutcome::PeerImporting);
    }
    for scope in &transfer.failed {
        set(*scope, ScopeSyncOutcome::Failed);
    }
    outcomes
}
fn timeouts(attempts: &[AttemptObservation]) -> Vec<TimeoutCount> {
    let mut counts: Vec<TimeoutCount> = Vec::new();
    for failure in attempts
        .iter()
        .filter_map(|attempt| attempt.failure.as_ref())
    {
        if failure.kind != FailureKind::Timeout {
            continue;
        }
        let kind = failure
            .detail
            .rsplit(": ")
            .next()
            .filter(|last| last.ends_with("timeout"))
            .unwrap_or("timeout")
            .replace(' ', "_");
        match counts.iter_mut().find(|known| known.kind == kind) {
            Some(known) => known.count += 1,
            None => counts.push(TimeoutCount { kind, count: 1 }),
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(n: u8) -> ResourceScope {
        ResourceScope {
            domain: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: rocky_core::AppId([2; 16]),
                domain: rocky_core::DomainId([3; 16]),
            },
            encryption: [n; 32],
            table: [n; 32],
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_failed_session_leaves_its_unfinished_scopes_interrupted_not_refused() {
        let transfer = crate::sync::Transfer {
            held: vec![scope(1)],
            scopes: vec![(
                scope(2),
                crate::sync::Moved {
                    pushed: 32,
                    ..Default::default()
                },
            )],
            refused: vec![scope(3)],
            failed: vec![scope(4)],
            ..Default::default()
        };
        let outcome = |interrupted, n| {
            scope_outcomes(&transfer, interrupted)
                .into_iter()
                .find(|(known, _)| *known == scope(n))
                .map(|(_, outcome)| outcome)
        };
        for n in [1, 2] {
            assert_eq!(outcome(true, n), Some(ScopeSyncOutcome::Interrupted));
            assert_eq!(outcome(false, n), Some(ScopeSyncOutcome::Synced));
        }
        for interrupted in [true, false] {
            assert_eq!(outcome(interrupted, 3), Some(ScopeSyncOutcome::Refused));
            assert_eq!(outcome(interrupted, 4), Some(ScopeSyncOutcome::Failed));
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_budget_exhausted_scope_is_reported_as_interrupted() {
        let transfer = crate::sync::Transfer {
            held: vec![scope(1), scope(2)],
            unfinished: vec![scope(2)],
            ..Default::default()
        };
        let outcomes = scope_outcomes(&transfer, false);
        let outcome = |n| {
            outcomes
                .iter()
                .find(|(known, _)| *known == scope(n))
                .map(|(_, outcome)| outcome.clone())
        };
        assert_eq!(outcome(1), Some(ScopeSyncOutcome::Synced));
        assert_eq!(outcome(2), Some(ScopeSyncOutcome::Interrupted));
    }
}
