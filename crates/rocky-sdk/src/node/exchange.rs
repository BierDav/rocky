use super::*;
use rocky_secure::network::{NativeSession, link::channels::Reconcile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PeerWork {
    Done,
    Owed,
    Continues,
}

#[derive(Clone, Copy, Default)]
pub(super) struct ExchangeStamp {
    pub(super) generation: u64,
    pub(super) persistent: Option<(u64, u64)>,
}

impl ExchangeStamp {
    pub(super) fn current(self, node: &Node, peer: PublicKey, state: &PeerRetry) -> bool {
        state.generation == self.generation
            && self.persistent.is_none_or(|(service, id)| {
                node.current()
                    .is_some_and(|link| link.id == service && link.live.is_winner(peer, id))
            })
    }
}

pub(super) struct Exchanged {
    pub(super) stamp: ExchangeStamp,
    pub(super) work: PeerWork,
    pub(super) transfer: sync::Transfer,
}

const SPAN_ERROR_BYTES: usize = 256;

fn bounded_span_text(text: &str) -> &str {
    &text[..text.floor_char_boundary(SPAN_ERROR_BYTES)]
}

fn exchange_span(peer: PublicKey) -> tracing::Span {
    let mut node = peer.to_hex();
    node.truncate(12);
    tracing::info_span!(
        "exchange",
        peer = node,
        outcome = tracing::field::Empty,
        error_kind = tracing::field::Empty,
        error = tracing::field::Empty,
    )
}

fn record_exchange_outcome(
    span: &tracing::Span,
    result: &Result<Exchanged, Failure>,
    stage: &crate::AttemptStage,
) {
    match result {
        Ok(_) => {
            span.record("outcome", "ok");
        }
        Err(error) => {
            let failure = crate::status::failure(error, stage);
            span.record("outcome", "error");
            span.record("error_kind", failure.kind.label());
            span.record("error", bounded_span_text(&failure.detail));
        }
    }
}

enum Bootstrap {
    Ready(Option<Box<NativeSession>>),
    AwaitingRows(Box<BootstrapIntent>),
    Interrupted {
        importing: Vec<ResourceScope>,
        work: PeerWork,
    },
}

impl Node {
    pub(super) async fn exchange(
        &self,
        transport: &dyn Transport,
        peer: PublicKey,
        contact: &Contact,
        automatic: bool,
        attempt: &mut crate::status::Attempt,
    ) -> Result<Exchanged, Failure> {
        let span = exchange_span(peer);
        let result = tracing::Instrument::instrument(
            self.exchange_inner(transport, peer, contact, automatic, attempt),
            span.clone(),
        )
        .await;
        record_exchange_outcome(&span, &result, &attempt.current_stage());
        result
    }
    async fn exchange_inner(
        &self,
        transport: &dyn Transport,
        peer: PublicKey,
        contact: &Contact,
        automatic: bool,
        attempt: &mut crate::status::Attempt,
    ) -> Result<Exchanged, Failure> {
        let service = self
            .current()
            .ok_or(ServiceError::NetworkRequired("sync"))?;
        let revocations = self.replica.revocation_digest().await?;
        let lists = self.lists_checkpoints().await;
        self.replica.set_lists_checkpoints(lists).await;
        let link = self
            .request_link(transport, peer, contact, automatic)
            .await?;
        #[cfg(test)]
        link.limit_session_bytes(
            *service
                .live
                .session_bytes
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        attempt.stage(crate::AttemptStage::Reconciliation);
        let _short = service.live.short(peer);
        let renew_from = self
            .settings
            .lock()
            .await
            .renews_from_issuer()
            .then_some(revocations);
        let keep = |scope, peer, cursor| self.keeps_import_source(scope, peer, cursor);
        let control_generation = *self.sync_control.borrow();
        let (control_link, refresh_control, repair_generation, stamp) = {
            let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
            let retry = retries.get(&peer);
            let scoped = retry.is_some_and(|state| state.pending.selected().is_some());
            let (id, persistent, refresh) = service
                .live
                .begin_control(peer, &link, control_generation, scoped)
                .ok_or_else(|| {
                    Box::new(rocky_secure::Error::Application(Box::new(LinkEnded::Link))) as Failure
                })?;
            let stamp = ExchangeStamp {
                generation: retry.map_or(0, |state| state.generation),
                persistent: persistent.then_some((service.id, id)),
            };
            (
                Some(id),
                refresh,
                retry.map(|state| state.work_generation),
                stamp,
            )
        };
        let just_admitted = self
            .take_admission(&service.live, peer, control_link, &link, automatic)
            .await?;
        let renew_from = renew_from.map(|digest| {
            just_admitted
                .as_ref()
                .and_then(|admission| admission.revocations_before)
                .unwrap_or(digest)
        });
        let upstream = Upstream {
            just_admitted,
            observations: &self.observations,
            link,
            peer,
            contacts: Some(self),
            refresh_control,
            control_started: Default::default(),
            renew_from,
            keep: Some(&keep),
        };
        let reconcile = upstream.link.begin_reconcile().await?;
        let first = match self.deliver(&upstream).await {
            Ok(delivered) => delivered,
            Err(error) => {
                abandon(reconcile).await;
                return Err(error);
            }
        };
        let import_slot = self.bootstrap.lock().await;
        let mut transfer = sync::Transfer {
            repair_generation,
            ..Default::default()
        };
        let (first, importing, bootstrap_work, imported) = match self
            .resume_bootstrap(transport, peer, &upstream, first, &mut transfer)
            .await?
        {
            Bootstrap::Ready(first) => (
                first.map(|session| *session),
                Vec::new(),
                PeerWork::Done,
                None,
            ),
            Bootstrap::AwaitingRows(intent) => (None, Vec::new(), PeerWork::Done, Some(intent)),
            Bootstrap::Interrupted { importing, work } => (None, importing, work, None),
        };
        self.sync_state.send_replace(SyncActivityState::Syncing);
        self.follow_main_when_held().await?;
        let scopes = if imported.is_some() {
            self.unpartitioned_scopes()
        } else {
            self.reconciliation_scopes(peer, &importing).await?
        };
        let rows = sync::reconcile(
            &self.replica,
            &upstream,
            &scopes,
            |bootstrap| {
                self.sync_state.send_replace(if bootstrap {
                    SyncActivityState::Bootstrapping
                } else {
                    SyncActivityState::Syncing
                });
            },
            first,
        );
        #[cfg(test)]
        let reconciled = if self
            .check_fault(crate::database::fault::Stage::BootstrapRows)
            .is_err()
        {
            Ok((sync::Remaining::SessionBudget, sync::Transfer::default()))
        } else {
            rows.await
        };
        #[cfg(not(test))]
        let reconciled = rows.await;
        let (remaining, rows) = match reconciled {
            Err(error) => {
                drop(import_slot);
                self.observations.record_partial(peer.to_hex(), transfer);
                abandon(reconcile).await;
                return Err(error);
            }
            Ok(reconciled) => reconciled,
        };
        transfer.extend(rows);
        if let Some(intent) = imported
            && remaining == sync::Remaining::Nothing
            && transfer.failed.is_empty()
            && transfer.unfinished.is_empty()
            && transfer.waiting.is_empty()
            && transfer.refused.is_empty()
        {
            self.finish_bootstrap(peer, &intent).await?;
        }
        drop(import_slot);
        if let Err(error) = reconcile.close().await {
            self.observations.record_partial(peer.to_hex(), transfer);
            return Err(error.into());
        }
        let work = match (remaining, bootstrap_work) {
            (sync::Remaining::FailedScopes, _) | (_, PeerWork::Owed) => PeerWork::Owed,
            (sync::Remaining::SessionBudget, _) => PeerWork::Continues,
            (sync::Remaining::Nothing, work) => work,
        };
        if work == PeerWork::Done {
            service
                .live
                .finish_control(peer, control_link, control_generation);
            service
                .live
                .readmit_without_tables(peer, control_link, &transfer.held);
        }
        Ok(Exchanged {
            stamp,
            work,
            transfer,
        })
    }
    fn selected_repair(
        &self,
        peer: PublicKey,
    ) -> Option<std::collections::BTreeSet<ResourceScope>> {
        self.retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .and_then(|state| state.pending.selected())
            .cloned()
    }
    async fn resume_bootstrap(
        &self,
        transport: &dyn Transport,
        peer: PublicKey,
        upstream: &Upstream<'_>,
        first: NativeSession,
        transfer: &mut sync::Transfer,
    ) -> Result<Bootstrap, Failure> {
        let file = &self.bootstrap_intent;
        if !file.exists().await {
            return Ok(Bootstrap::Ready(Some(Box::new(first))));
        }
        self.sync_state
            .send_replace(SyncActivityState::Bootstrapping);
        self.acquire_schemas(transport).await?;
        let expected = file
            .load()
            .await?
            .ok_or("the bootstrap intent disappeared")?;
        let pending = self.bootstrap_pending(&expected).await?;
        self.replica
            .set_importing(pending.iter().copied().collect())
            .await;
        self.activity
            .record_changed(crate::activity::ActivityKind::BootstrapStarted {
                peer: (peer).to_owned(),
                scopes: pending.len(),
            });
        let result = sync::bootstrap(
            &self.replica,
            upstream,
            &pending,
            file,
            expected,
            transfer,
            Some(first),
        )
        .await;
        match result {
            Ok(Some(completed)) if completed.inviter().is_some() => {
                Ok(Bootstrap::AwaitingRows(Box::new(completed)))
            }
            Ok(Some(completed)) => {
                self.finish_bootstrap(peer, &completed).await?;
                Ok(Bootstrap::Ready(None))
            }
            Ok(None) => Ok(Bootstrap::Interrupted {
                importing: match file.load().await? {
                    Some(intent) => self.bootstrap_pending(&intent).await?,
                    None => Vec::new(),
                },
                work: if transfer.failed.is_empty() && !transfer.unfinished.is_empty() {
                    PeerWork::Continues
                } else {
                    PeerWork::Owed
                },
            }),
            Err(_) => Ok(Bootstrap::Interrupted {
                importing: match file.load().await? {
                    Some(intent) => self.bootstrap_pending(&intent).await?,
                    None => Vec::new(),
                },
                work: PeerWork::Owed,
            }),
        }
    }
    async fn finish_bootstrap(
        &self,
        peer: PublicKey,
        completed: &BootstrapIntent,
    ) -> Result<(), Failure> {
        self.replica.flush().await?;
        let finished = self
            .bootstrap_intent
            .finish(completed, peer, &self.settings.lock().await.revocations)
            .await?;
        self.replica
            .set_importing(std::collections::BTreeSet::new())
            .await;
        if finished == Finished::AwaitingInviter {
            return Ok(());
        }
        self.activity
            .record(crate::activity::ActivityKind::BootstrapFinished {
                peer: (peer).to_owned(),
            });
        Ok(())
    }
    async fn reconciliation_scopes(
        &self,
        peer: PublicKey,
        importing: &[ResourceScope],
    ) -> Result<Vec<ResourceScope>, Failure> {
        let mut eligible = self.unpartitioned_scopes();
        if !importing.is_empty() {
            let incomplete = self.replica.incomplete_imports().await?;
            eligible.retain(|scope| !importing.contains(scope) || !incomplete.contains(scope));
        }
        match self.selected_repair(peer) {
            Some(selected) => Ok(self
                .replica
                .expand_repair_scopes(&selected.into_iter().collect::<Vec<_>>(), &eligible)
                .await?),
            None => Ok(eligible),
        }
    }
}

async fn abandon(reconcile: Reconcile) {
    if let Err(error) = reconcile.close().await {
        tracing::debug!(%error, "an abandoned reconcile did not flush its finish marker");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Recorded(Arc<std::sync::Mutex<Vec<BTreeMap<String, String>>>>);
    struct Fields<'a>(&'a mut BTreeMap<String, String>);
    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().into(), format!("{value:?}"));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().into(), value.into());
        }
    }
    impl<S> tracing_subscriber::Layer<S> for Recorded
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_new_span(
            &self,
            attributes: &tracing::span::Attributes<'_>,
            _: &tracing::span::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = BTreeMap::new();
            fields.insert("name".into(), attributes.metadata().name().into());
            attributes.record(&mut Fields(&mut fields));
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(fields);
        }
        fn on_record(
            &self,
            _: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if let Some(fields) = self
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last_mut()
            {
                values.record(&mut Fields(fields));
            }
        }
    }

    #[test]
    fn a_failed_exchange_span_names_the_error_kind_and_its_bounded_text() {
        use tracing_subscriber::layer::SubscriberExt;
        let recorded = Recorded::default();
        let unreachable = format!("peer unreachable: {}", "é".repeat(SPAN_ERROR_BYTES));
        let failed: Result<Exchanged, Failure> = Err(ServiceError::dial_failed(unreachable.into()));
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(recorded.clone()),
            || {
                let span = exchange_span(PrivateKey::new().public_key());
                record_exchange_outcome(&span, &failed, &crate::AttemptStage::Dial);
            },
        );
        let spans = recorded.0.lock().unwrap_or_else(PoisonError::into_inner);
        let [span] = spans.as_slice() else {
            panic!("one exchange span: {spans:?}");
        };
        assert_eq!(span.get("name").map(String::as_str), Some("exchange"));
        assert_eq!(span.get("outcome").map(String::as_str), Some("error"));
        assert_eq!(
            span.get("error_kind").map(String::as_str),
            Some("transport"),
            "{span:?}"
        );
        let error = span.get("error").map(String::as_str).unwrap_or_default();
        assert!(error.starts_with("peer unreachable"), "{span:?}");
        assert!(error.len() <= SPAN_ERROR_BYTES, "{span:?}");
    }
}
