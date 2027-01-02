use super::*;
use rocky_core::{Scope, TipId};
use rocky_credentials::{
    BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, CredentialChain, SEAL_FORMAT, SealAction,
    SealStatement, SignedBookmarkMove, SignedSeal, SignedTipOpening, TipGraph, TipOpeningStatement,
};
use rocky_secure::TipStatement;

pub(crate) const BOOKMARK: &str = "main";

pub(super) enum SealMode {
    RequireProgress,
    AllowEmpty,
}

pub(super) struct Signer {
    pub(super) node: PrivateKey,
    pub(super) identity: PublicKey,
    pub(super) credentials: CredentialChain,
    pub(super) links: CredentialChain,
    opens: bool,
}
pub(super) struct HeldSigner {
    signer: Signer,
    chain: Option<Chain>,
}
impl std::ops::Deref for HeldSigner {
    type Target = Signer;
    fn deref(&self) -> &Signer {
        &self.signer
    }
}
pub(super) struct Chain {
    _held: tokio::sync::OwnedMutexGuard<()>,
    next: std::sync::Mutex<rocky_credentials::ChainLink>,
    known: Vec<TipStatement>,
    branch: std::sync::atomic::AtomicBool,
}
pub(super) trait Linked: Sized {
    type Statement: rocky_credentials::OpensStage;
    fn endorse_linked(
        statement: Self::Statement,
        signer: rocky_credentials::Signer<'_>,
        chain: &CredentialChain,
        link: Option<rocky_credentials::ChainLink>,
    ) -> Result<Self, rocky_credentials::Error>;
    fn id(&self) -> Result<rocky_core::Commitment, rocky_credentials::Error>;
    fn known_link(
        known: &TipStatement,
        body: &Self::Statement,
    ) -> Option<rocky_credentials::ChainLink>;
}
macro_rules! linked {
    ($($signed:ty => $statement:ty, $variant:ident),*) => {$(
        impl Linked for $signed {
            type Statement = $statement;
            fn known_link(
                known: &TipStatement,
                body: &$statement,
            ) -> Option<rocky_credentials::ChainLink> {
                match known {
                    TipStatement::$variant(signed) if signed.statement == *body => signed.link,
                    _ => None,
                }
            }
            fn endorse_linked(
                statement: $statement,
                signer: rocky_credentials::Signer<'_>,
                chain: &CredentialChain,
                link: Option<rocky_credentials::ChainLink>,
            ) -> Result<Self, rocky_credentials::Error> {
                <$signed>::endorse_linked(statement, signer, chain, link)
            }
            fn id(&self) -> Result<rocky_core::Commitment, rocky_credentials::Error> {
                <$signed>::id(self)
            }
        }
    )*};
}
linked!(
    SignedSeal => SealStatement, Seal,
    SignedTipOpening => TipOpeningStatement, Opening,
    SignedBookmarkMove => BookmarkMoveStatement, Bookmark,
    rocky_credentials::SignedCheckpointRecord => rocky_credentials::CheckpointRecordStatement, Checkpoint
);
impl HeldSigner {
    pub(super) fn endorse<T: Linked>(&self, statement: T::Statement) -> Result<T, Failure> {
        if let Some(link) = self.chain.as_ref().and_then(|chain| {
            chain
                .known
                .iter()
                .find_map(|known| T::known_link(known, &statement))
        }) {
            return Ok(T::endorse_linked(
                statement,
                rocky_credentials::Signer::node(&self.node, &self.credentials)?,
                &self.links,
                Some(link),
            )?);
        }
        let mut next = self
            .chain
            .as_ref()
            .map(|chain| chain.next.lock().unwrap_or_else(PoisonError::into_inner));
        let mut link = next.as_deref().copied();
        if let (Some(chain), Some(live)) = (self.chain.as_ref(), link.as_mut())
            && chain
                .branch
                .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            live.stage = Some(
                rocky_credentials::OpensStage::opened_stage(&statement)?
                    .ok_or("a staged schema switch signs its seal first")?,
            );
        }
        let signed = T::endorse_linked(
            statement,
            rocky_credentials::Signer::node(&self.node, &self.credentials)?,
            &self.links,
            link,
        )?;
        if let (Some(next), Some(link)) = (next.as_mut(), link) {
            **next = link.next(signed.id()?);
        }
        Ok(signed)
    }
}

const FINALIZING_CONFLICTS: usize = 8;

#[derive(PartialEq, Eq)]
enum SealStep {
    Finished,
    MoreMayFollow,
    Conflicted,
}

impl Node {
    pub(crate) async fn follow_main(&self) -> Result<(), Failure> {
        let scope = self.domain().scope;
        self.create_bookmark(scope, BOOKMARK).await?;
        self.replica
            .follow_bookmark(scope, BOOKMARK)
            .await
            .map_err(refused)?;
        self.ensure_tip_node().await?;
        self.observations.touch();
        Ok(())
    }

    pub(super) async fn follow_main_when_held(&self) -> Result<(), Failure> {
        if self.replica.followed_bookmark().await.is_some() {
            return Ok(());
        }
        let scope = self.domain().scope;
        if self
            .replica
            .shared_tip_graph(scope)
            .await?
            .bookmark(BOOKMARK)?
            .is_none()
        {
            return Ok(());
        }
        if let Some(start) = self.replica.missing_bookmark_start(scope, BOOKMARK).await? {
            self.replica.want_seal(scope, start).await?;
            self.wake_sync();
            return Ok(());
        }
        let before = self.replica.followed_tip().await;
        self.replica
            .follow_bookmark(scope, BOOKMARK)
            .await
            .map_err(refused)?;
        self.followed_tip_changed(before).await;
        self.ensure_tip_node().await?;
        self.observations.touch();
        Ok(())
    }

    pub(super) async fn make_admin_identity(
        &self,
        identity: PublicKey,
        root: &super::Root,
    ) -> Result<(), Failure> {
        let registry = self.registry(&*self.settings_snapshot().await).await?;
        let (link, changes) = self
            .settings
            .lock()
            .await
            .make_admin(&registry, identity, root.signer())
            .map_err(|error| -> Failure {
                if error.is::<crate::enrollment::PublisherRequired>() {
                    error
                } else {
                    refused(error)
                }
            })?;
        crate::registry::write(&self.replica, self.domain().registry(), &changes).await?;
        self.regard_admins_as_issuers().await?;
        self.observations.touch();
        self.wake_sync();
        link.id()?;
        Ok(())
    }

    async fn followed_tip_changed(&self, before: TipId) {
        if self.replica.followed_tip().await != before {
            self.wake_sync();
        }
    }

    pub(super) async fn list_checkpoints(&self, scope: Scope) -> Result<(), Failure> {
        let unlisted = self.replica.unlisted_checkpoints(scope).await?;
        if unlisted.is_empty() {
            return Ok(());
        }
        let Ok(signer) = self.tip_signer(scope).await else {
            return Ok(());
        };
        let signer = self.hold_chain(signer, scope).await?;
        let records = unlisted
            .into_iter()
            .map(|statement| {
                Ok(TipStatement::Checkpoint(Box::new(
                    signer.endorse(statement)?,
                )))
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        if let Err(error) = self.replica.publish_tip_statements(&records).await {
            return Err(self.staged_switch_mismatch(error.into()).await);
        }
        self.wake_sync();
        Ok(())
    }

    pub(super) async fn lists_checkpoints(&self) -> bool {
        let scope = self.domain().scope;
        self.settings.lock().await.lists_checkpoints(scope)
    }
    pub(super) async fn tip_signer(&self, scope: Scope) -> Result<Signer, Failure> {
        let settings = self.settings.lock().await.clone();
        if let Some(statement) = self.revocation_notice.revoked(&settings).await? {
            return Err(Box::new(crate::enrollment::Revoked(statement)));
        }
        let node = Settings::node_key(&self.vault)?;
        let identity = settings.identity;
        let (links, opens) = if let Some(admin_links) = settings.admin_links().filter(|links| {
            links.0[0]
                .capability
                .extended()
                .is_ok_and(|e| e.trusted == Some(scope))
        }) {
            (admin_links, true)
        } else if settings.issuer() {
            (settings.issuer_links(), false)
        } else {
            return Err(refused("only an admin or an issuer signs tip statements"));
        };
        Ok(Signer {
            node,
            identity,
            credentials: settings.credentials.clone(),
            links,
            opens,
        })
    }
    pub(super) async fn hold_chain(
        &self,
        signer: Signer,
        scope: Scope,
    ) -> Result<HeldSigner, Failure> {
        if !signer.opens {
            return Ok(HeldSigner {
                signer,
                chain: None,
            });
        }
        let held = self.tip_chain.clone().lock_owned().await;
        let lane = PrivateKey::from_bytes(&self.vault.get("node")?).public_key();
        let (next, known) = self.replica.own_chain(scope, signer.identity, lane).await?;
        Ok(HeldSigner {
            signer,
            chain: Some(Chain {
                _held: held,
                next: std::sync::Mutex::new(next),
                known,
                branch: std::sync::atomic::AtomicBool::new(false),
            }),
        })
    }

    pub(super) async fn hold_stage_chain(
        &self,
        signer: Signer,
        scope: Scope,
    ) -> Result<HeldSigner, Failure> {
        let mut held = self.hold_chain(signer, scope).await?;
        if let Some(chain) = held.chain.as_mut() {
            *chain.branch.get_mut() = true;
            chain.known.clear();
        }
        Ok(held)
    }
    async fn publish_tips(
        &self,
        scope: Scope,
        signer: Option<HeldSigner>,
        statements: Vec<TipStatement>,
        expected: impl FnOnce(&TipGraph) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let candidate = self.replica.preview_tip_statements(&statements).await?;
        expected(candidate.graph(scope)?)?;
        let before = self.replica.followed_tip().await;
        let published = self.replica.publish_tip_candidate(candidate).await;
        drop(signer);
        self.wake_sync();
        if let Err(error) = published {
            return Err(self.staged_switch_mismatch(error.into()).await);
        }
        self.finalize_seals().await;
        self.followed_tip_changed(before).await;
        self.ensure_tip_node().await?;
        self.observations.touch();
        Ok(())
    }

    pub(super) fn bookmark_move(
        signer: &HeldSigner,
        scope: Scope,
        name: &str,
        from: Option<TipId>,
        to: Option<TipId>,
    ) -> Result<TipStatement, Failure> {
        Ok(TipStatement::Bookmark(
            signer.endorse::<SignedBookmarkMove>(BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope,
                name: name.into(),
                from,
                to,
            })?,
        ))
    }

    async fn seal_statement(&self, scope: Scope, tip: TipId) -> Result<SealStatement, Failure> {
        let graph = self.replica.shared_tip_graph(scope).await?;
        if self.replica.followed_tip().await != tip {
            return Err(refused("only a device following a tip seals it"));
        }
        if graph.seal(tip)?.is_some() {
            return Err(refused("this tip is already sealed"));
        }
        let action = SealAction::Continue {
            schema: graph.schema(tip)?,
        };
        let rocky_secure::SealContents {
            advances,
            abandoned,
        } = self
            .replica
            .seal_contents(scope, tip, false)
            .await
            .map_err(refused)?;
        Ok(SealStatement {
            format: SEAL_FORMAT,
            scope,
            tip,
            advances,
            abandoned,
            action,
        })
    }

    pub(super) async fn seal_followed(&self, scope: Scope) -> Result<(), Failure> {
        let tip = self.replica.followed_tip().await;
        self.seal_observed(scope, tip, SealMode::AllowEmpty).await
    }

    pub(super) async fn seal_written(&self) -> Result<bool, Failure> {
        let scope = self.domain().scope;
        let observed = self.replica.tip_observation(scope).await?;
        if observed.operations_since_seal == 0 {
            return Ok(false);
        }
        self.seal_observed(scope, observed.tip, SealMode::AllowEmpty)
            .await?;
        Ok(true)
    }

    pub(super) async fn seal_observed(
        &self,
        scope: Scope,
        tip: TipId,
        mode: SealMode,
    ) -> Result<(), Failure> {
        let (followed, name) = self
            .replica
            .followed_bookmark()
            .await
            .filter(|(followed, _)| *followed == scope)
            .ok_or_else(|| refused("this device follows no tip yet"))?;
        let signer = self
            .hold_chain(self.tip_signer(scope).await?, scope)
            .await?;
        let graph = self.replica.shared_tip_graph(followed).await?;
        if graph.seal(tip)?.is_some() {
            return Ok(());
        }
        if graph.bookmark(&name)? != Some(tip) {
            return Err(refused(
                "the followed bookmark no longer points to the observed tip",
            ));
        }
        let statement = self.seal_statement(scope, tip).await?;
        if matches!(mode, SealMode::RequireProgress)
            && statement.advances.is_empty()
            && statement.abandoned.is_empty()
        {
            return Ok(());
        }
        let seal = signer.endorse::<SignedSeal>(statement)?;
        let mut statements = vec![TipStatement::Seal(seal.clone())];
        let successor = seal.successor()?;
        if let Some(next) = successor {
            statements.push(Self::bookmark_move(
                &signer,
                scope,
                &name,
                Some(tip),
                Some(next),
            )?);
        }
        self.publish_tips(scope, Some(signer), statements, |graph| {
            if graph.bookmark(&name)? != successor.or(Some(tip)) {
                return Err(refused("another move of this bookmark takes precedence"));
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn seal_for_members(&self, mode: SealMode) -> Result<(), Failure> {
        let scope = self.domain().scope;
        if self.replica.followed_bookmark().await.is_none() || self.tip_signer(scope).await.is_err()
        {
            return Ok(());
        }
        let tip = self.replica.followed_tip().await;
        self.seal_observed(scope, tip, mode).await?;
        self.compact_for_members(scope).await?;
        self.list_checkpoints(scope).await
    }

    async fn create_bookmark(&self, scope: Scope, name: &str) -> Result<(), Failure> {
        let tip = self.replica.followed_tip().await;
        let signer = self
            .hold_chain(self.tip_signer(scope).await?, scope)
            .await?;
        let statement = Self::bookmark_move(&signer, scope, name, None, Some(tip))?;
        self.publish_tips(scope, Some(signer), vec![statement], |graph| {
            if graph.bookmark(name)? != Some(tip) {
                return Err(refused("the bookmark did not take effect"));
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn finalize_seals(&self) {
        if self.finalize_next_seals().await != SealStep::Finished {
            self.finalize_later_seals_in_background();
        }
    }

    fn finalize_later_seals_in_background(&self) {
        let Some(node) = self.owner.get().and_then(std::sync::Weak::upgrade) else {
            return;
        };
        let a_task_has_yet_to_start = self.seals_left.swap(true, Ordering::SeqCst);
        if a_task_has_yet_to_start {
            return;
        }
        let closing = self.closing.subscribe();
        self.background.spawn(
            "finalize_seals",
            self.signed(async move {
                let _one_task_at_a_time = node.finalizing.lock().await;
                node.seals_left.store(false, Ordering::SeqCst);
                let mut conflicts_in_a_row = 0;
                while conflicts_in_a_row < FINALIZING_CONFLICTS {
                    let closed = *closing.borrow();
                    if closed {
                        break;
                    }
                    let step = {
                        let _nobody_publishes = node.finalizing_step.lock().await;
                        crate::pause::at(
                            node.path.parent().unwrap_or(&node.path),
                            crate::pause::Point::CheckingMissedSeals,
                        )
                        .await;
                        node.finalize_next_seals().await
                    };
                    match step {
                        SealStep::Finished => break,
                        SealStep::MoreMayFollow => conflicts_in_a_row = 0,
                        SealStep::Conflicted => conflicts_in_a_row += 1,
                    }
                    rocky_platform::task::yield_now().await;
                }
            }),
        );
    }

    async fn finalize_next_seals(&self) -> SealStep {
        if self.replica.followed_bookmark().await.is_none() {
            return SealStep::Finished;
        }
        match self.replica.finalize_arrived(self.domain().scope).await {
            Ok(0) => SealStep::Finished,
            Ok(_) => {
                self.observations.touch();
                SealStep::MoreMayFollow
            }
            Err(rocky_secure::Error::Conflict) => {
                self.observations.touch();
                SealStep::Conflicted
            }
            Err(error) => {
                self.activity
                    .record(crate::activity::ActivityKind::FinalizationFailed {
                        error: (error.to_string()).to_owned(),
                    });
                SealStep::Finished
            }
        }
    }
}
