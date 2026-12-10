use super::*;
use std::collections::VecDeque;

pub(super) const CLOSE: Duration = Duration::from_millis(100);
pub(in crate::node) const SUPERSEDED_LINK_DRAIN: Duration = Duration::from_secs(120);
enum Exit {
    Finished(Result<CloseReason, Failure>),
    Close(CloseReason),
}
impl Node {
    pub(super) async fn run_link(
        &self,
        service: &Link,
        opened: link::Link,
        closing: watch::Sender<Option<CloseReason>>,
        mut released: watch::Receiver<bool>,
        mut superseded: watch::Receiver<bool>,
        changed: watch::Sender<Option<ChangeHint>>,
        mut authority: watch::Receiver<u64>,
    ) -> Result<CloseReason, Failure> {
        let peer = opened.peer;
        let channels = opened.channels.handle.clone();
        let mut close = closing.subscribe();
        let direction = opened.direction;
        let expires = opened.expires;
        let offered = opened.offered.clone();
        let chain = opened.credentials.clone();
        let mut io = io::Io::start(
            opened,
            Some(io::Cancellation {
                authority: authority.clone(),
                stage: service.stage.subscribe(),
                close: close.clone(),
            }),
        );
        let mut stage = service.stage.subscribe();
        let mut changes = changed.subscribe();
        let writer = io.writer();
        let peer_collects_health = watch::channel(false).0;
        let exit = {
            let receive = async {
                let mut requests = futures_util::stream::FuturesUnordered::<
                    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Failure>>>>,
                >::new();
                let mut seen = VecDeque::new();
                loop {
                    let frame = {
                        let receive = io.receive();
                        tokio::pin!(receive);
                        loop {
                            tokio::select! {
                                result = &mut receive => break result?,
                                Some(result) = requests.next(), if !requests.is_empty() => {
                                    if result.is_err() { self.link_pending(peer); }
                                }
                            }
                        }
                    };
                    if expires <= now()? {
                        return Err("link credentials expired".into());
                    }
                    let frame = match frame {
                        io::Incoming::Request(mut session) => {
                            if requests.len() >= 8 {
                                #[cfg(test)]
                                service.live.dropped_pushes.fetch_add(1, Ordering::SeqCst);
                                self.link_pending(peer);
                                continue;
                            }
                            let receiving = session
                                .is_publication()
                                .then(|| service.live.receiving(peer));
                            requests.push(Box::pin(async move {
                                if session.is_publication() {
                                    #[cfg(test)]
                                    let gate = service
                                        .live
                                        .push_gate
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .clone();
                                    #[cfg(test)]
                                    let _permit = match gate {
                                        Some(gate) => Some(gate.acquire_owned().await?),
                                        None => None,
                                    };
                                    let receipt =
                                        session.receive_publication(&self.replica).await?;
                                    let id = receiving.as_ref().and_then(|r| r.id);
                                    self.received_publication(service, peer, id, &receipt)
                                        .await?;
                                    if receipt.repair_all {
                                        self.link_pending(peer);
                                    } else if !receipt.repair.is_empty() {
                                        self.link_pending_scopes(peer, &receipt.repair);
                                    }
                                    session.close().await?;
                                    drop(receiving);
                                    return Ok(());
                                }
                                let result = session
                                    .serve_all(
                                        &self.replica,
                                        &delivery::Port {
                                            node: self,
                                            serving: true,
                                        },
                                        Some(self),
                                    )
                                    .await;
                                let result = result.map_err(|error| Box::new(error) as Failure);
                                let absorbed = self.absorb_revocations(result.as_ref().err()).await;
                                result?;
                                absorbed?;
                                self.topics_changed();
                                session.close().await?;
                                Ok(())
                            }));
                            continue;
                        }
                        io::Incoming::Signal(frame) => frame,
                    };
                    match frame.message {
                        Message::Changed {
                            scopes,
                            token,
                            control,
                        } if frame.direction != direction => {
                            if scopes.iter().any(|scope| !offered.contains(scope)) {
                                return Err("unproved link signal scope".into());
                            }
                            if !seen.contains(&(token, control)) {
                                if seen.len() == 64 {
                                    seen.pop_front();
                                }
                                seen.push_back((token, control));
                                if requests.len() >= 8 {
                                    self.link_pending(peer);
                                    continue;
                                }
                                requests.push(Box::pin(async move {
                                    self.changed_signal(peer, &scopes, token, control).await
                                }));
                            }
                        }
                        Message::Health(bytes) if frame.direction != direction => {
                            if requests.len() >= 8 {
                                tracing::debug!("a health message was dropped: the link is busy");
                                continue;
                            }
                            let (chain, collector) = (&chain, &peer_collects_health);
                            requests.push(Box::pin(async move {
                                self.receive_health(peer, chain, collector, bytes).await;
                                Ok(())
                            }));
                        }
                        Message::Close {
                            reason: CloseReason::Busy,
                        } => return Err("peer closed link".into()),
                        Message::Close { reason } if frame.direction != direction => {
                            return Ok::<_, Failure>(reason);
                        }
                        _ => return Err("invalid link direction".into()),
                    }
                }
            };
            let send = async {
                changes.borrow_and_update();
                let mut initial = take_signal(&changed);
                loop {
                    if expires <= now()? {
                        return Err("link credentials expired".into());
                    }
                    tokio::select! {
                        biased;
                        _ = changes.changed() => {
                            changes.borrow_and_update();
                            let pending = take_signal(&changed);
                            if let Some(ChangeHint { scopes, control }) = pending {
                                writer.send(Frame::new(direction, Message::Changed { token: self.signal_token(&scopes).await?, scopes, control })).await?;
                            }
                        }
                        _ = std::future::ready(()), if initial.is_some() => {
                            let ChangeHint { scopes, control } = initial.take().ok_or("initial link signal")?;
                            writer.send(Frame::new(direction, Message::Changed { token: self.signal_token(&scopes).await?, scopes, control })).await?;
                        }
                    }
                }
            };
            let health = self.link_health(
                peer,
                writer.clone(),
                direction,
                peer_collects_health.subscribe(),
            );
            let health = async {
                health.await;
                std::future::pending::<()>().await
            };
            let close_once_drained = async {
                if released.wait_for(|released| *released).await.is_ok() {
                    if let Err(error) = channels.drain().await {
                        tracing::debug!(%error, "a released short link closes before the peer drained it");
                    }
                    closing.send_if_modified(|reason| {
                        reason.is_none() && reason.replace(CloseReason::Detached).is_none()
                    });
                }
                std::future::pending::<()>().await
            };
            let close_once_superseded = async {
                if superseded.wait_for(|superseded| *superseded).await.is_ok() {
                    let dialed_this_link = !direction;
                    if dialed_this_link {
                        if let Err(error) = channels.finish_reconciles(SUPERSEDED_LINK_DRAIN).await
                        {
                            tracing::debug!(%error, "a superseded link closes before its reconcile finished");
                        }
                    } else {
                        rocky_platform::time::sleep(SUPERSEDED_LINK_DRAIN).await;
                    }
                    return CloseReason::Duplicate;
                }
                std::future::pending::<CloseReason>().await
            };
            tokio::pin!(
                receive,
                send,
                health,
                close_once_drained,
                close_once_superseded
            );
            tokio::select! {
                biased;
                _ = authority.changed() => Exit::Close(CloseReason::Authority),
                () = &mut health => Exit::Close(CloseReason::Detached),
                _ = stage.wait_for(|stage| *stage != Stage::Open) => Exit::Close(CloseReason::Detached),
                reason = close.wait_for(|reason| reason.is_some()) => Exit::Close((*reason?).ok_or("link close reason")?),
                () = &mut close_once_drained => Exit::Close(CloseReason::Detached),
                reason = &mut close_once_superseded => Exit::Close(reason),
                result = &mut receive => Exit::Finished(result),
                result = &mut send => Exit::Finished(result),
            }
        };
        match exit {
            Exit::Finished(result) => result,
            Exit::Close(reason) => {
                #[cfg(test)]
                service.live.closing.fetch_add(1, Ordering::SeqCst);
                #[cfg(test)]
                if reason == CloseReason::Authority {
                    let gate = service
                        .live
                        .authority_close_gate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    if let Some(gate) = gate {
                        gate.acquire().await?.forget();
                    }
                }
                if *peer_collects_health.borrow() && reason != CloseReason::Authority {
                    let _ =
                        rocky_platform::time::timeout(CLOSE, self.final_report(&writer, direction))
                            .await;
                }
                let _ = rocky_platform::time::timeout(CLOSE, async {
                    io.send(Frame::new(direction, Message::Close { reason }))
                        .await?;
                    io.finish().await
                })
                .await;
                Ok(reason)
            }
        }
    }
}

impl Node {
    pub(in crate::node) async fn changed_signal(
        &self,
        peer: PublicKey,
        scopes: &[ResourceScope],
        token: [u8; 32],
        control: bool,
    ) -> Result<(), Failure> {
        if control && scopes.len() >= link::SIGNAL_SCOPES {
            self.link_pending(peer);
        } else if self.signal_token(scopes).await? != token {
            if control {
                self.link_pending(peer);
            } else {
                self.link_pending_scopes(peer, scopes);
            }
        }
        Ok(())
    }
}

fn take_signal(changed: &watch::Sender<Option<ChangeHint>>) -> Option<ChangeHint> {
    let mut pending = None;
    changed.send_if_modified(|value| {
        pending = value.take();
        false
    });
    pending
}

pub(super) fn close_reason(reason: CloseReason) -> &'static str {
    match reason {
        CloseReason::Authority => "authority",
        CloseReason::Duplicate => "duplicate",
        CloseReason::NetworkingDisabled => "networking_disabled",
        CloseReason::WorkerDisabled => "worker_disabled",
        CloseReason::Detached => "detached",
        CloseReason::Busy => "busy",
    }
}
