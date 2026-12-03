use super::*;
use rocky_credentials::CredentialChain;

pub(crate) const ROLE: &str = "tip-nodes";
const FORMAT: u32 = 2;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedNodes {
    format: u32,
    nodes: Vec<SavedNode>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedNode {
    line: String,
    #[serde(with = "rocky_core::byte_arrays::one")]
    key: [u8; 32],
    credentials: CredentialChain,
}

impl Node {
    pub(crate) async fn restore_line_signers(&self) -> Result<(), Failure> {
        let Some(bytes) = self.vault.load_bytes(ROLE)? else {
            return Ok(());
        };
        let saved: SavedNodes = serde_json::from_slice(&bytes)?;
        if saved.format != FORMAT {
            return Err("unsupported line node format".into());
        }
        for node in saved.nodes {
            match self
                .replica
                .restore_line_node(rocky_secure::LineNode {
                    key: PrivateKey::from_bytes(&node.key),
                    credentials: node.credentials,
                })
                .await
            {
                Ok(()) | Err(Error::Rejected(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    pub(crate) async fn ensure_tip_node(&self) -> Result<(), Failure> {
        self.tip_node(false).await
    }
    pub(crate) async fn refresh_tip_node(&self) -> Result<(), Failure> {
        self.tip_node(true).await
    }
    async fn tip_node(&self, refresh: bool) -> Result<(), Failure> {
        let mut settings = self.settings.lock().await;
        self.line_node(&mut settings, refresh).await
    }
    pub(crate) async fn refresh_line_node(
        &self,
        settings: &mut super::SettingsGuard<'_>,
    ) -> Result<(), Failure> {
        self.line_node(settings, true).await
    }
    async fn line_node(
        &self,
        settings: &mut super::SettingsGuard<'_>,
        refresh: bool,
    ) -> Result<(), Failure> {
        let result = self.bind_line_node(settings, refresh).await;
        let failure = result.as_ref().err().map(|error| {
            error
                .downcast_ref::<rocky_core::LineNodeFailure>()
                .cloned()
                .unwrap_or_else(|| rocky_core::LineNodeFailure::Failed {
                    error: error.to_string(),
                })
        });
        if self.replica.record_line_node_failure(failure).await {
            self.observations.touch();
        }
        result
    }
    async fn bind_line_node(
        &self,
        settings: &mut super::SettingsGuard<'_>,
        refresh: bool,
    ) -> Result<(), Failure> {
        let needed = self.replica.line_node_needed().await;
        if !needed && !refresh {
            return Ok(());
        }
        let Some((scope, followed)) = self.replica.followed_bookmark().await else {
            return Ok(());
        };
        let lines: Vec<String> = self
            .replica
            .tip_graph(scope)
            .await?
            .author_line_roots(self.replica.followed_tip().await)?
            .into_iter()
            .map(|root| HEXLOWER.encode(&root.0))
            .collect();
        let line = lines.first().cloned().ok_or("author line root missing")?;
        let mut saved = match self.vault.load_bytes(ROLE)? {
            Some(bytes) => serde_json::from_slice::<SavedNodes>(&bytes)?,
            None => SavedNodes {
                format: FORMAT,
                nodes: Vec::new(),
            },
        };
        if saved.format != FORMAT {
            return Err("unsupported line node format".into());
        }
        let mut known = self.replica.revocations().await;
        known.merge(
            &settings.revocations,
            settings.publisher,
            self.domain().manifest().app,
            now()?,
        )?;
        for certificate in saved
            .nodes
            .iter()
            .filter_map(|node| node.credentials.certificate())
            .chain(settings.credentials.certificate())
        {
            known.link(certificate.clone())?;
        }
        if settings.lacks(&known)? {
            settings.learn_revocations(&known)?;
            settings.save(&self.replica).await?;
        }
        self.replica.learn_revocations(&known).await?;
        let mut indexes = Vec::new();
        for candidate in &lines {
            indexes.extend(
                (0..saved.nodes.len())
                    .rev()
                    .filter(|index| saved.nodes[*index].line == *candidate),
            );
        }
        for index in indexes {
            let key = PrivateKey::from_bytes(&saved.nodes[index].key);
            if saved.nodes[index].credentials.certificate().is_some() {
                let certificate = saved.nodes[index]
                    .credentials
                    .certificate()
                    .ok_or("saved line node has no certificate")?;
                let Ok(current) = settings.chain_for(
                    &key,
                    settings.identity_links(),
                    certificate.clone(),
                    &self.domain(),
                ) else {
                    continue;
                };
                if current != saved.nodes[index].credentials {
                    saved.nodes[index].credentials = current;
                    self.save_line_nodes(&saved)?;
                }
            }
            let node = rocky_secure::LineNode {
                key,
                credentials: saved.nodes[index].credentials.clone(),
            };
            if self.replica.register_line_node(node).await.is_ok() {
                return Ok(());
            }
        }
        if !needed {
            return Ok(());
        }
        let identity = settings.identity()?;
        let _ = self
            .retire_stranded_line_signers(
                settings, &*identity, &mut known, &mut saved, scope, &followed, &lines,
            )
            .await;
        let key = PrivateKey::from_bytes(&rocky_platform::entropy::random());
        let links = settings.identity_links();
        let membership = known.membership()?;
        if !membership.can_link(settings.identity, |node| {
            known.identity_unlinks(settings.identity, node)
        }) {
            return Err(Box::new(rocky_core::LineNodeFailure::MembershipLimit));
        }
        let sequence = membership.next_sequence(settings.identity)?;
        let previous = membership
            .head(settings.identity)
            .map(|head| head.certificate);
        let certificate = links
            .clone()
            .certify_line_signer(&*identity, &key, sequence, previous)?
            .0
            .pop()
            .ok_or("missing node certificate")?;
        known.link(certificate.clone())?;
        let credentials = settings.chain_for(&key, links, certificate, &self.domain())?;
        let node = rocky_secure::LineNode { key, credentials };
        saved.nodes.push(SavedNode {
            line,
            key: *node.key.as_bytes(),
            credentials: node.credentials.clone(),
        });
        self.save_line_nodes(&saved)?;
        settings.learn_revocations(&known)?;
        settings.save(&self.replica).await?;
        self.replica.learn_revocations(&known).await?;
        self.replica.register_line_node(node).await?;
        Ok(())
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "retirement threads open settings, identity, revocations, saved nodes, and bookmark line context"
    )]
    async fn retire_stranded_line_signers(
        &self,
        settings: &mut super::SettingsGuard<'_>,
        identity: &dyn rocky_credentials::IdentityProvider,
        known: &mut RevocationSet,
        saved: &mut SavedNodes,
        scope: rocky_core::Scope,
        followed: &str,
        lines: &[String],
    ) -> Result<(), Failure> {
        let graph = self.replica.tip_graph(scope).await?;
        let mut other_bookmark_lines = std::collections::BTreeSet::new();
        let names: std::collections::BTreeSet<&str> = graph
            .moves()
            .iter()
            .filter(|movement| {
                movement.statement.scope == scope && movement.statement.name != followed
            })
            .map(|movement| movement.statement.name.as_str())
            .collect();
        for name in names {
            if let Ok(Some(tip)) = graph.bookmark(name)
                && let Ok(roots) = graph.author_line_roots(tip)
            {
                other_bookmark_lines.extend(roots.into_iter().map(|root| HEXLOWER.encode(&root.0)));
            }
        }
        let candidates: Vec<(PublicKey, bool)> = saved
            .nodes
            .iter()
            .filter(|node| !other_bookmark_lines.contains(&node.line))
            .map(|node| {
                (
                    PrivateKey::from_bytes(&node.key).public_key(),
                    lines.contains(&node.line),
                )
            })
            .collect();
        let retirable = self.replica.retirable_line_nodes(candidates).await?;
        if retirable.is_empty() {
            return Ok(());
        }
        let database = settings.database_context()?;
        let mut retired = Vec::new();
        for node in retirable {
            let peer = rocky_credentials::PeerId::of(node);
            if !known.identity_unlinks(settings.identity, peer) {
                let Some(certificate) = known
                    .certificates()
                    .find(|certificate| {
                        certificate.issuer == settings.identity
                            && certificate.capability.subject == node
                    })
                    .cloned()
                else {
                    continue;
                };
                let Ok(heads) = graph.heads(&settings.identity, &node) else {
                    continue;
                };
                let cut = if heads.statements.is_empty() {
                    Vec::new()
                } else {
                    vec![heads]
                };
                let Ok(signed) = rocky_credentials::SignedRevocation::sign(
                    rocky_credentials::Revocation {
                        app: self.domain().manifest().app,
                        issuer: settings.identity,
                        time: now()?,
                        nodes: [peer].into(),
                        identities: Default::default(),
                        capabilities: Default::default(),
                        cut,
                        mode: rocky_credentials::RevocationMode::Lost,
                    },
                    identity,
                    &settings.identity_links().with_certificate(certificate),
                ) else {
                    continue;
                };
                let Ok(update) = RevocationSet::try_from(vec![signed]) else {
                    continue;
                };
                if known.merge_in(&update, database, now()?).is_err() {
                    continue;
                }
            }
            retired.push(node);
        }
        if retired.is_empty() {
            return Ok(());
        }
        settings.learn_revocations(known)?;
        settings.save(&self.replica).await?;
        self.replica.learn_revocations(known).await?;
        saved
            .nodes
            .retain(|node| !retired.contains(&PrivateKey::from_bytes(&node.key).public_key()));
        self.save_line_nodes(saved)
    }
    fn save_line_nodes(&self, saved: &SavedNodes) -> Result<(), Failure> {
        self.vault.store_bytes(ROLE, &serde_json::to_vec(saved)?)?;
        Ok(())
    }
    pub(crate) async fn try_ensure_tip_node(&self) {
        if let Err(error) = self.ensure_tip_node().await {
            self.activity
                .record_changed(crate::activity::ActivityKind::LineNodeFailed {
                    error: (error.to_string()).to_owned(),
                });
        }
    }
}
