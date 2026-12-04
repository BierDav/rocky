use super::*;
use crate::self_enrollment::{HeldLink, LinkRequest};
const SKEW: u64 = 300;
const LISTED_FOR: u64 = 600;
const LISTED_GRANTS: usize = 32;

pub(super) struct ListedGrant {
    identity: PublicKey,
    listed: std::collections::BTreeSet<rocky_core::Commitment>,
    granted: u64,
}

impl Node {
    pub(super) fn grant_listed_statements(
        &self,
        node: PublicKey,
        identity: PublicKey,
        listed: crate::tip_schemas::ListedStatements,
    ) -> Result<(), Failure> {
        let Some(listed) = listed else {
            return Ok(());
        };
        let time = now()?;
        let mut grants = self
            .listed_statements
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        grants.retain(|_, grant| time.saturating_sub(grant.granted) < LISTED_FOR);
        if grants.len() >= LISTED_GRANTS
            && !grants.contains_key(&node)
            && let Some(oldest) = grants
                .iter()
                .min_by_key(|(_, grant)| grant.granted)
                .map(|(node, _)| *node)
        {
            grants.remove(&oldest);
        }
        grants.insert(
            node,
            ListedGrant {
                identity,
                listed: listed.into_iter().collect(),
                granted: time,
            },
        );
        Ok(())
    }
    pub(super) async fn listed_statement_page(
        &self,
        request: &rocky_credentials::TipStatementsRequest,
    ) -> Result<rocky_credentials::StatementPage<serde_bytes::ByteBuf>, Failure> {
        let mut settings = self.settings.lock().await.clone();
        settings.learn_revocations(&self.replica.revocations().await)?;
        let ids = request.verify(settings.database_context()?.scope)?;
        {
            let time = now()?;
            let grants = self
                .listed_statements
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let grant = grants
                .get(&request.node)
                .filter(|grant| time.saturating_sub(grant.granted) < LISTED_FOR)
                .ok_or_else(|| {
                    refused("no pending enrollment of this node lists tip statements")
                })?;
            if settings
                .revocations
                .ends_node_of(grant.identity, request.node, false)
                || settings.tombstoned(&grant.identity)
                || settings.tombstoned(&request.node)
            {
                return Err(refused("the enrolling node or its identity was revoked"));
            }
            if !ids.iter().all(|id| grant.listed.contains(id)) {
                return Err(refused("the enrollment does not list these tip statements"));
            }
        }
        let mut page = Vec::new();
        for statement in self.replica.tip_statements_by_id(&ids).await? {
            page.push(serde_bytes::ByteBuf::from(rocky_credentials::encode(
                &statement,
            )?));
        }
        Ok(rocky_credentials::StatementPage::new(page)?)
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
            self.grant_listed_statements(request.node, settings.identity, listed)?;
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
