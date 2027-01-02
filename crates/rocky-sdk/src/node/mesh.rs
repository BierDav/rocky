use super::*;
use rocky_secure::network::{ContactFuture, ContactHandler, ContactRequest, ContactResponse};

impl ContactHandler for Node {
    fn answer(&self, peer: PublicKey, request: ContactRequest) -> ContactFuture<'_> {
        Box::pin(async move {
            self.answer_contacts(peer, request)
                .await
                .map_err(rocky_secure::Error::Application)
        })
    }
}
impl Node {
    async fn answer_contacts(
        &self,
        peer: PublicKey,
        request: ContactRequest,
    ) -> Result<ContactResponse, Failure> {
        self.absorb_revocations(None).await?;
        let own = self.own_contact_hint().await?;
        let mut settings = self.settings.lock().await;
        let mut changed = false;
        let response = match request {
            ContactRequest::Handover { contacts } => {
                for contact in contacts {
                    changed |= if contact.node == peer {
                        settings.learn_advertised(&self.vault, contact, now()?)?
                    } else {
                        settings.learn_contact(&self.vault, contact, "handover", now()?)?
                    };
                }
                let pending = self.handover.lock().unwrap_or_else(PoisonError::into_inner);
                let mut bytes = 0;
                let contacts = own
                    .into_iter()
                    .chain(
                        pending
                            .iter()
                            .filter(|node| **node != peer)
                            .filter_map(|node| settings.contact_hint(*node)),
                    )
                    .filter(|contact| {
                        let size = contact.routes.iter().map(String::len).sum::<usize>() + 256;
                        if bytes + size > 96 * 1024 {
                            return false;
                        }
                        bytes += size;
                        true
                    })
                    .take(16)
                    .collect();
                ContactResponse::Handover { contacts }
            }
            ContactRequest::Request { node } => {
                let contact = settings
                    .peers
                    .keys()
                    .find(|key| secure_node_id(**key) == node)
                    .and_then(|key| settings.contact_hint(*key));
                ContactResponse::Contact { contact }
            }
            ContactRequest::Discovery {
                root,
                values,
                after,
            } => settings.discovery_exchange(&self.vault, root, values, after)?,
        };
        if changed {
            settings.save(&self.replica).await?;
        }
        Ok(response)
    }
    pub(super) async fn greeting(
        &self,
        admitted: &rocky_secure::network::link::Admitted,
    ) -> Result<rocky_secure::network::link::Greeting, Failure> {
        let peer = admitted.peer;
        let handed = ContactRequest::Handover {
            contacts: Vec::new(),
        };
        let ContactResponse::Handover { contacts } = self.answer_contacts(peer, handed).await?
        else {
            return Err("invalid local contact response".into());
        };
        let discovery = self.settings.lock().await.discovery_level(&self.vault)?;
        let peer_asks_when_unsure = true;
        Ok(rocky_secure::network::link::Greeting {
            persistent: self.automatic.load(Ordering::SeqCst),
            deliveries: self
                .keeps_deliveries_for(peer, admitted.credentials())
                .await
                .unwrap_or(peer_asks_when_unsure),
            held_changes: admitted
                .holds_back_changes(&self.replica)
                .await
                .unwrap_or(peer_asks_when_unsure),
            collects_health: self.collects().await,
            contacts,
            discovery,
        })
    }
    pub(super) async fn learn_handed_contacts(
        &self,
        peer: PublicKey,
        contacts: Vec<rocky_secure::network::ContactHint>,
    ) -> Result<(), Failure> {
        if !contacts.is_empty() {
            self.answer_contacts(peer, ContactRequest::Handover { contacts })
                .await?;
        }
        Ok(())
    }
    async fn own_contact_hint(
        &self,
    ) -> Result<Option<rocky_secure::network::ContactHint>, Failure> {
        let routes = self.own_routes().await;
        if routes.is_empty() {
            return Ok(None);
        }
        Ok(Some(rocky_secure::network::ContactHint {
            node: Settings::node_key(&self.vault)?.public_key(),
            routes: routes
                .iter()
                .map(|route| route.as_str().to_owned())
                .collect(),
            trusted: self.settings.lock().await.issuer(),
        }))
    }
    pub(super) async fn request_contact(
        &self,
        transport: &dyn Transport,
        id: rocky_core::NodeId,
    ) -> Result<Option<PublicKey>, Failure> {
        let settings = self.settings.lock().await.clone();
        for (peer, contact) in self.dialed(&settings, true) {
            if self
                .retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&peer)
                .is_some_and(|state| !state.retry.ready())
            {
                continue;
            }
            let link = match self.request_link(transport, peer, &contact, true).await {
                Ok(link) => link,
                Err(_) => continue,
            };
            let service = self
                .current()
                .ok_or(ServiceError::NetworkRequired("contact"))?;
            let _short = service.live.short(peer);
            let mut session = link.open().await?;
            let response = async {
                let response = session
                    .exchange_contacts(ContactRequest::Request { node: id })
                    .await?;
                session.close().await?;
                Ok::<_, Failure>(response)
            }
            .await;
            let response = response?;
            if let ContactResponse::Contact {
                contact: Some(contact),
            } = response
            {
                if secure_node_id(contact.node) != id {
                    return Err(refused("answered contact does not name the requested node"));
                }
                let node = contact.node;
                self.configure(|settings| {
                    settings.learn_contact(&self.vault, contact, "request", now()?)
                })
                .await?;
                self.wake_sync();
                return Ok(Some(node));
            }
        }
        Ok(None)
    }
}

const AN_APPROVAL_WAITS_FOR_ISSUERS: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ResolveBy {
    Link,
    Request,
}

impl Node {
    async fn link_saved_contact(
        &self,
        transport: &dyn Transport,
        id: rocky_secure::PeerId,
        contact: &Contact,
        guard: &SyncGuard,
        attempt: &mut crate::status::Attempt,
    ) -> Result<Option<live_links::HeldLink>, Failure> {
        let (Some(service), Some(owner)) = (
            self.current(),
            self.owner.get().and_then(std::sync::Weak::upgrade),
        ) else {
            return Ok(None);
        };
        if contact.addresses(transport).is_empty() || self.settings.require_current().is_err() {
            return Ok(None);
        }
        attempt.stage(crate::AttemptStage::Dial);
        let target = live_links::DialTarget::Saved(id, contact);
        match Box::pin(owner.dial_link(&service, transport, target, guard, attempt)).await {
            Err(error) if error.is::<ServiceError>() || error.is::<SyncTargetChanged>() => {
                Err(error)
            }
            Err(error) => {
                let _the_pass_renews_and_reports = self.absorb_revocations(Some(&error)).await;
                Ok(None)
            }
            Ok(()) => {
                let Some(peer) = service.live.peer(id) else {
                    return Ok(None);
                };
                self.settings.lock().await.bind_saved_contact(peer);
                Ok(Some(live_links::HeldLink::new(service.clone(), peer)))
            }
        }
    }
    pub(super) async fn resolve_issuers_to_pass_on(&self) {
        let Some(service) = self.current() else {
            return;
        };
        if self.settings.lock().await.awaits_an_issuer() {
            let resolving = self.resolve_saved_contacts(&*service.transport, ResolveBy::Request);
            let _ = rocky_platform::time::timeout(AN_APPROVAL_WAITS_FOR_ISSUERS, resolving).await;
        }
    }
    async fn resolve_saved_contact(
        &self,
        transport: &dyn Transport,
        (id, contact): &(rocky_secure::PeerId, Contact),
        by: ResolveBy,
        mut guard: SyncGuard,
    ) -> Option<live_links::HeldLink> {
        let target = live_links::DialTarget::Saved(*id, contact);
        if target.already_resolved(&*self.settings.lock().await) {
            return None;
        }
        let mut attempt = self.observations.begin(
            HEXLOWER.encode(id.as_bytes()),
            crate::AttemptOperation::ResolveContact,
            crate::AttemptStage::ResolveRoute,
        );
        if let Err(error) = self.revalidate_retry(&mut guard, target).await {
            let failure = crate::status::failure(&error, &attempt.current_stage());
            attempt.finish(Some(failure));
            return None;
        }
        if by == ResolveBy::Link {
            match self
                .link_saved_contact(transport, *id, contact, &guard, &mut attempt)
                .await
            {
                Ok(Some(link)) => {
                    attempt.finish(None);
                    return Some(link);
                }
                Ok(None) => attempt.stage(crate::AttemptStage::ResolveRoute),
                Err(error) => {
                    let failure = crate::status::failure(&error, &attempt.current_stage());
                    attempt.finish(Some(failure));
                    return None;
                }
            }
        }
        let saved = match self.revalidate_retry(&mut guard, target).await {
            Ok(saved) => saved,
            Err(error) => {
                let failure = crate::status::failure(&error, &attempt.current_stage());
                attempt.finish(Some(failure));
                return None;
            }
        };
        match saved.resolve_saved_route(transport, *id).await {
            Ok(Some(node)) => {
                let mut settings = self.settings.lock().await;
                if guard.check(self, target, &settings).is_ok() {
                    settings.bind_saved_contact(node);
                    attempt.finish(None);
                } else {
                    attempt.finish_empty();
                }
            }
            Ok(None) => {
                attempt.finish_empty();
            }
            Err(error) => {
                let failure = crate::status::failure(&error, &crate::AttemptStage::ResolveRoute);
                attempt.finish(Some(failure));
            }
        }
        None
    }
    pub(super) async fn resolve_saved_contacts(
        &self,
        transport: &dyn Transport,
        by: ResolveBy,
    ) -> Vec<live_links::HeldLink> {
        let mut linked = Vec::new();
        let contacts = self.settings.lock().await.unresolved_contacts();
        let ready: Vec<_> = {
            let mut retries = self
                .resolution_retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            retries.retain(|id, _| contacts.iter().any(|(peer, _)| peer == id));
            contacts
                .into_iter()
                .filter(|(id, _)| retries.entry(*id).or_default().ready())
                .take(crate::enrollment::MAX_DIALED)
                .collect()
        };
        if ready.is_empty() {
            return linked;
        }
        let mut guard = self.sync_guard().await;
        #[cfg(test)]
        crate::pause::at(
            self.path.parent().unwrap_or(&self.path),
            crate::pause::Point::ResolvingSavedContacts,
        )
        .await;
        let mut resolving = stream::FuturesUnordered::new();
        for saved in &ready {
            resolving.push(self.resolve_saved_contact(transport, saved, by, guard.clone()));
            let one_ended =
                rocky_platform::time::timeout(guard.head_start(), resolving.next()).await;
            linked.extend(one_ended.ok().flatten().flatten());
        }
        while let Some(link) = resolving.next().await {
            linked.extend(link);
        }
        drop(resolving);
        for (id, contact) in ready.iter().filter(|(_, contact)| {
            contact.routes.is_empty() && self.settings.require_current().is_ok()
        }) {
            let target = live_links::DialTarget::Saved(*id, contact);
            if self.revalidate_retry(&mut guard, target).await.is_err() {
                continue;
            }
            let mut bytes = [0; 16];
            bytes.copy_from_slice(&id.as_bytes()[..16]);
            let attempt = self.observations.begin(
                HEXLOWER.encode(id.as_bytes()),
                crate::AttemptOperation::ResolveContact,
                crate::AttemptStage::ResolveRoute,
            );
            match self
                .request_contact(transport, rocky_core::NodeId(bytes))
                .await
            {
                Ok(value) => {
                    if value.is_none() {
                        attempt.finish_empty();
                    } else {
                        attempt.finish(None);
                    }
                }
                Err(error) => {
                    attempt.finish(Some(crate::status::failure(
                        &error,
                        &crate::AttemptStage::ResolveRoute,
                    )));
                }
            }
        }
        guard.authority.borrow_and_update();
        let current = self.settings.lock().await.clone();
        let mut retries = self
            .resolution_retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (id, contact) in ready {
            if current.unresolved_contact(id).is_some()
                && guard
                    .check(self, live_links::DialTarget::Saved(id, &contact), &current)
                    .is_ok()
            {
                retries.entry(id).or_default().failed();
            } else {
                retries.remove(&id);
            }
        }
        linked
    }
}
