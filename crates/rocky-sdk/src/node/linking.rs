use super::*;
use crate::self_enrollment::{HeldLink, LinkRequest};
const SKEW: u64 = 300;
impl Node {
    pub(super) fn grant_listed_statements(
        &self,
        node: PublicKey,
        identity: PublicKey,
        listed: crate::tip_schemas::ListedStatements,
        installation: Option<crate::EnrollmentId>,
    ) {
        let mut grants = self
            .listed_statements
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(listed) = listed {
            grants.grant(
                (node, identity),
                installation,
                listed,
                rocky_platform::time::Instant::now(),
            );
        } else {
            grants.withdraw(&node);
        }
    }
    pub(super) async fn listed_inventory_page(
        &self,
        request: &rocky_credentials::TipInventoryRequest,
    ) -> Result<rocky_credentials::TipInventoryPage, Failure> {
        request.verify(self.domain().scope)?;
        let (progress, page) = self
            .listed_statements
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .inventory_page(request, rocky_platform::time::Instant::now())
            .map_err(|ungranted| refused(ungranted.reason()))?;
        let response = rocky_credentials::TipInventoryPage::new(page)?;
        self.authorize_page(progress).await?;
        Ok(response)
    }

    async fn authorize_page(&self, page: listed_grants::Page) -> Result<(), Failure> {
        let (identity, node) = (page.approval.identity, page.approval.node);
        if let Some(id) = page.approval.installation {
            self.check_installation_listing(id, node).await?;
        }
        let held = self.replica.revocations().await;
        let mut settings = self.settings.lock().await.clone();
        settings.learn_revocations(&held)?;
        if settings.revocations.ends_node_of(identity, node, false)
            || settings.tombstoned(&identity)
            || settings.tombstoned(&node)
        {
            return Err(refused("the enrolling node or its identity was revoked"));
        }
        self.listed_statements
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .served(page, rocky_platform::time::Instant::now())
            .map_err(|ungranted| refused(ungranted.reason()))
    }
    pub(super) async fn listed_statement_page(
        &self,
        request: &rocky_credentials::TipStatementsRequest,
    ) -> Result<rocky_credentials::StatementPage<serde_bytes::ByteBuf>, Failure> {
        let ids = request.verify(self.domain().scope)?;
        let progress = self
            .listed_statements
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .identity_listing(&request.node, &ids, rocky_platform::time::Instant::now())
            .map_err(|ungranted| refused(ungranted.reason()))?;
        let mut page = Vec::new();
        for statement in self.replica.tip_statements_by_id(&ids).await? {
            page.push(serde_bytes::ByteBuf::from(rocky_credentials::encode(
                &statement,
            )?));
        }
        if page.len() != ids.len() {
            return Err(refused("a listed statement is unavailable"));
        }
        let response = rocky_credentials::StatementPage::new(page)?;
        self.authorize_page(progress).await?;
        Ok(response)
    }
    pub(super) fn answer_link(
        &self,
        settings: &Settings,
        wire: LinkRequest,
    ) -> Result<rocky_credentials::IdentityReply, Failure> {
        let request = &wire.request;
        let request_bytes = request.to_bytes()?;
        let time = now()?;
        request.verify(
            Settings::node_key(&self.vault)?.public_key(),
            settings.identity,
            (time, SKEW),
            settings.database_context()?,
        )?;
        if settings.tombstoned(&settings.identity)
            || settings
                .revocations
                .ends_node_of(settings.identity, request.node, false)
        {
            return Err(Box::new(crate::Error::removed()));
        }
        let code = request.confirmation_code()?;
        let mut requests = self
            .link_requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        requests.retain(|_, held| time.saturating_sub(held.received) < SKEW);
        if let Some(confirmed) = wire.code {
            let held = requests
                .get(&request.node)
                .ok_or(crate::LinkError::UnknownRequest)?;
            if held.request != request_bytes || confirmed != code {
                return Err(Box::new(crate::LinkError::CodeMismatch));
            }
            if !held.confirmed {
                return Err(Box::new(crate::LinkError::NotApproved));
            }
            drop(requests);
            let (answer, listed) = settings.answer_identity(&self.vault, &request_bytes)?;
            self.grant_listed_statements(request.node, settings.identity, listed, None);
            return Ok(rocky_credentials::IdentityReply::Enrolled(answer));
        }
        if !requests
            .get(&request.node)
            .is_some_and(|held| held.request == request_bytes)
        {
            if requests.len() >= 32
                && let Some(oldest) = requests
                    .iter()
                    .min_by_key(|(_, held)| held.received)
                    .map(|(node, _)| *node)
            {
                requests.remove(&oldest);
            }
            self.listed_statements
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .withdraw(&request.node);
            requests.insert(
                request.node,
                HeldLink {
                    request: request_bytes,
                    code,
                    received: time,
                    confirmed: false,
                },
            );
        }
        Ok(rocky_credentials::IdentityReply::ConfirmationRequired)
    }
    pub(super) fn link_requests(&self) -> Vec<crate::LinkRequest> {
        let time = now().unwrap_or(0);
        self.link_requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, held)| time.saturating_sub(held.received) < SKEW)
            .map(|(node, held)| crate::LinkRequest {
                device: crate::DeviceId::new(*node),
                code: crate::LinkCode(held.code.clone()),
                received: crate::Timestamp::from_unix_micros(
                    i64::try_from(held.received)
                        .unwrap_or(i64::MAX)
                        .saturating_mul(1_000_000),
                ),
                approved: held.confirmed,
            })
            .collect()
    }
    pub(super) fn approve_link(
        &self,
        node: PublicKey,
        code: &crate::LinkCode,
    ) -> Result<(), Failure> {
        let mut requests = self
            .link_requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = requests
            .get_mut(&node)
            .ok_or(crate::LinkError::UnknownRequest)?;
        if now()?.saturating_sub(held.received) >= SKEW {
            return Err(Box::new(crate::LinkError::UnknownRequest));
        }
        if held.code != code.0 {
            return Err(Box::new(crate::LinkError::CodeMismatch));
        }
        held.confirmed = true;
        Ok(())
    }
}
