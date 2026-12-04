use super::*;
use crate::replica::{HeldWalk, roles::MAX_FRONTIER_SCOPES};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct HeldToken {
    scope: ResourceScope,
    #[serde(with = "rocky_core::byte_arrays::one")]
    digest: Commitment,
}

#[derive(Serialize, Deserialize)]
pub(super) enum HeldMessage {
    Tokens {
        tokens: Vec<HeldToken>,
    },
    Pull {
        scope: ResourceScope,
        after: Option<Hash>,
        quota: usize,
    },
    Page {
        scope: ResourceScope,
        frames: Vec<EncryptedFrame>,
        next: Option<Hash>,
    },
    Push {
        scope: ResourceScope,
        frames: Vec<EncryptedFrame>,
    },
    Stored,
}

impl NativeSession {
    pub async fn sync_held_changes<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
        quota: usize,
    ) -> Result<bool, Error> {
        let mut allowed = Vec::new();
        for scope in scopes {
            if replica
                .held_exchange_allowed(self.peer, &self.credentials, *scope)
                .await?
            {
                allowed.push(*scope);
            }
        }
        self.try_scoped_holding(replica, &allowed, true).await?;
        let mut proven = Vec::new();
        for scope in allowed {
            if self.offered.contains(&scope) || !replica.holding_required(scope).await {
                proven.push(scope);
            }
        }
        let differing = self.differing_held_scopes(replica, &proven).await?;
        for scope in proven.iter().filter(|scope| !differing.contains(scope)) {
            replica.keep_held_walk(self.peer, *scope, None);
        }
        for scope in differing {
            let mut walk = replica.held_walk(self.peer, scope);
            let resumed = !matches!(walk, HeldWalk::Pulling(None));
            loop {
                if self.budget_low(MAX_SECURE_FRAME) {
                    return Ok(true);
                }
                walk = match walk {
                    HeldWalk::Pulling(after) => {
                        match self.pull_held_page(replica, scope, after, quota).await?.1 {
                            Some(next) => HeldWalk::Pulling(Some(next)),
                            None => HeldWalk::Pushing(None),
                        }
                    }
                    HeldWalk::Pushing(after) => {
                        match self.push_held_page(replica, scope, after, quota).await?.1 {
                            Some(next) => HeldWalk::Pushing(Some(next)),
                            None => {
                                replica.keep_held_walk(self.peer, scope, None);
                                if resumed
                                    && (self.budget_low(MAX_SECURE_FRAME)
                                        || !self
                                            .differing_held_scopes(replica, &[scope])
                                            .await?
                                            .is_empty())
                                {
                                    return Ok(true);
                                }
                                break;
                            }
                        }
                    }
                };
                replica.keep_held_walk(self.peer, scope, Some(walk));
            }
        }
        Ok(false)
    }

    async fn differing_held_scopes<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<Vec<ResourceScope>, Error> {
        let mut differing = Vec::new();
        for batch in scopes.chunks(MAX_FRONTIER_SCOPES) {
            let mut ours = Vec::with_capacity(batch.len());
            for scope in batch {
                ours.push(HeldToken {
                    scope: *scope,
                    digest: replica
                        .held_token(self.peer, &self.credentials, *scope)
                        .await?,
                });
            }
            self.send(HeldMessage::Tokens {
                tokens: ours.clone(),
            })
            .await?;
            let HeldMessage::Tokens { tokens: theirs } = self.reply::<HeldMessage>().await? else {
                return Err(denied("unexpected held token response"));
            };
            if theirs.len() != ours.len()
                || ours
                    .iter()
                    .zip(&theirs)
                    .any(|(ours, theirs)| ours.scope != theirs.scope)
            {
                return Err(denied("held token outside request"));
            }
            differing.extend(
                ours.iter()
                    .zip(&theirs)
                    .filter(|(ours, theirs)| ours.digest != theirs.digest)
                    .map(|(ours, _)| ours.scope),
            );
        }
        Ok(differing)
    }

    pub async fn pull_held_page<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        after: Option<Hash>,
        quota: usize,
    ) -> Result<(usize, Option<Hash>), Error> {
        self.ensure_held_holding(replica, scope).await?;
        self.send(HeldMessage::Pull {
            scope,
            after,
            quota,
        })
        .await?;
        let HeldMessage::Page {
            scope: received,
            frames,
            next,
        } = self.reply::<HeldMessage>().await?
        else {
            return Err(denied("unexpected held-change response"));
        };
        if received != scope
            || frames.len() > rows::MAX_SECURE_PAGE
            || frames.iter().any(|frame| frame.scope().ok() != Some(scope))
        {
            return Err(denied("held-change page outside its scope or quota"));
        }
        let (frames, incomplete) = self.complete_frames(frames)?;
        if incomplete != 0 {
            return Err(denied(crate::wire::INCOMPLETE_FRAME));
        }
        let count = frames.len();
        replica.receive_held_frames(frames).await?;
        Ok((count, next))
    }

    pub async fn push_held_page<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        after: Option<Hash>,
        quota: usize,
    ) -> Result<(usize, Option<Hash>), Error> {
        self.ensure_held_holding(replica, scope).await?;
        let (mut frames, next) = replica
            .held_frame_page(self.peer, &self.credentials, scope, after, quota)
            .await?;
        let count = frames.len();
        self.carry_chains(&mut frames).await?;
        self.send(HeldMessage::Push { scope, frames }).await?;
        if !matches!(self.reply::<HeldMessage>().await?, HeldMessage::Stored) {
            return Err(denied("unexpected held-change response"));
        }
        Ok((count, next))
    }

    pub(super) async fn answer_held<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        message: HeldMessage,
    ) -> Result<(), Error> {
        match message {
            HeldMessage::Tokens { tokens } => {
                if tokens.is_empty() || tokens.len() > MAX_FRONTIER_SCOPES {
                    return Err(denied("held token batch outside limits"));
                }
                let mut replies = Vec::with_capacity(tokens.len());
                for HeldToken { scope, .. } in tokens {
                    self.require_holding(replica, scope).await?;
                    replies.push(HeldToken {
                        scope,
                        digest: replica
                            .held_token(self.peer, &self.credentials, scope)
                            .await?,
                    });
                }
                self.send(HeldMessage::Tokens { tokens: replies }).await
            }

            HeldMessage::Pull {
                scope,
                after,
                quota,
            } => {
                let (mut frames, next) = replica
                    .held_frame_page(self.peer, &self.credentials, scope, after, quota)
                    .await?;
                self.carry_chains(&mut frames).await?;
                self.send(HeldMessage::Page {
                    scope,
                    frames,
                    next,
                })
                .await
            }
            HeldMessage::Push { scope, frames } => {
                replica
                    .authorize_held_reader(self.peer, &self.credentials, scope)
                    .await?;
                if frames.len() > rows::MAX_SECURE_PAGE
                    || frames.iter().any(|frame| frame.scope().ok() != Some(scope))
                {
                    return Err(denied("held-change push outside its scope or quota"));
                }
                let (frames, incomplete) = self.complete_frames(frames)?;
                if incomplete != 0 {
                    return Err(denied(crate::wire::INCOMPLETE_FRAME));
                }
                replica.receive_held_frames(frames).await?;
                self.send(HeldMessage::Stored).await
            }
            _ => Err(denied("unexpected held-change request")),
        }
    }
}
