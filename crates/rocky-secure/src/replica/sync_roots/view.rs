use super::*;
use rocky_credentials::PeerId;

const SCOPE_LEAF: &str = "rocky.link-scope-leaf.v1";
const DIRTY_LIMIT: usize = 4096;

pub struct PublicationView {
    peer: PublicKey,
    chain: CredentialChain,
    expires: u64,
    scopes: BTreeMap<Vec<u8>, ResourceScope>,
    reports: Commitment,
    snapshot: tokio::sync::Mutex<Option<Snapshot>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicationStamp {
    root: Commitment,
    commit: LockedCommit,
    authority: u64,
}

impl PublicationStamp {
    pub fn same_inputs(self, other: Self) -> bool {
        self.root == other.root
    }
}

struct Snapshot {
    connection: std::sync::Weak<ScopedConnection>,
    inputs: Inputs,
    access: Access,
    context: Context,
    graph: Commitment,
    leaves: BTreeMap<ResourceScope, Commitment>,
    set: LtHash16,
}

struct Inputs {
    tables: Vec<String>,
    writes: Arc<sqlite::Writes>,
    roots: Arc<sqlite::ChangedKeys>,
    stamps: Arc<sqlite::ChangedKeys>,
    reports: Arc<sqlite::ChangedKeys>,
}

#[derive(PartialEq, Eq)]
struct Context {
    authority: u64,
    context: u64,
    versions: u64,
    bootstrap: u64,
    revocations: Commitment,
    manifest: Commitment,
    tip: TipId,
}

struct Access {
    identity: Commitment,
    scopes: BTreeMap<ResourceScope, Commitment>,
}

impl Inputs {
    fn new(conn: &ScopedConnection) -> Result<Self, Error> {
        let physical = |name| conn.names().physical(name).unwrap_or(name).to_owned();
        let tables = [
            "secure_subscriptions",
            "secure_roles",
            "secure_partitions",
            "secure_restoration_guards",
            "secure_staged_schema",
            "secure_rebootstrap",
            "secure_held_frames",
            "secure_peer_regressions",
        ]
        .into_iter()
        .map(physical)
        .collect::<Vec<_>>();
        let db = conn.connection();
        Ok(Self {
            writes: db.watch_writes(tables.iter().map(|name| (name.clone(), true)))?,
            tables,
            roots: db.watch_changed_keys(physical("secure_sync_roots"), [0, 0], DIRTY_LIMIT)?,
            stamps: db.watch_changed_keys(physical("secure_sync_stamps"), [0, 0], DIRTY_LIMIT)?,
            reports: db.watch_changed_keys(
                physical("secure_peer_frontiers"),
                [0, 1],
                DIRTY_LIMIT,
            )?,
        })
    }

    fn context<A: RowApplication>(&self, inner: &Inner<A>, time: u64) -> Result<Context, Error> {
        Ok(Context {
            authority: inner.authority,
            context: inner.context_epoch.load(Ordering::Relaxed),
            versions: self
                .writes
                .selected_count(self.tables.iter().map(|name| (name.as_str(), true))),
            bootstrap: inner.bootstrap_generation,
            revocations: inner
                .config
                .revocations
                .exchange_digest(time)
                .map_err(credential)?,
            manifest: inner.manifest,
            tip: inner.workspace.tip,
        })
    }

    fn changed(&self, view: &PublicationView) -> Option<BTreeSet<Vec<u8>>> {
        let mut keys = BTreeSet::new();
        for (scope, _) in self.roots.take()?.into_iter().chain(self.stamps.take()?) {
            if scope.is_empty() || view.scopes.contains_key(&scope) {
                keys.insert(scope);
            }
        }
        let peer = PeerId::of(view.peer);
        for (id, scope) in self.reports.take()? {
            if id.as_slice() == peer.as_bytes() && view.scopes.contains_key(&scope) {
                keys.insert(scope);
            }
        }
        Some(keys)
    }
}

impl PublicationView {
    pub(crate) fn new(
        peer: PublicKey,
        chain: CredentialChain,
        expires: u64,
        proved: impl Iterator<Item = ResourceScope>,
        reports: Commitment,
    ) -> Result<Self, Error> {
        let scopes = proved
            .map(|scope| Ok((encode(&scope)?, scope)))
            .collect::<Result<_, Error>>()?;
        Ok(Self {
            peer,
            chain,
            expires,
            scopes,
            reports,
            snapshot: Default::default(),
        })
    }

    pub async fn read<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Option<PublicationStamp> {
        let mut saved = self.snapshot.lock().await;
        let mut inner = replica.inner.lock(Class::Background).await;
        let prior = saved.take();
        let (snapshot, stamp) = self.refresh(&mut inner, prior, now().ok()?).await.ok()?;
        *saved = Some(snapshot);
        Some(stamp)
    }

    async fn refresh<A: RowApplication>(
        &self,
        inner: &mut Inner<A>,
        prior: Option<Snapshot>,
        time: u64,
    ) -> Result<(Snapshot, PublicationStamp), Error> {
        if time >= self.expires
            || time >= inner.config.credentials.expires()
            || self
                .chain
                .0
                .iter()
                .chain(&inner.config.credentials.0)
                .any(|certificate| time < certificate.capability.not_before)
            || inner.peer_tip(self.peer) != Some(inner.workspace.tip)
            || inner.private_schema().await?
            || !inner.conn.connection().is_autocommit()?
        {
            return Err(Error::Conflict);
        }
        let current = if let Some(snapshot) = prior
            && snapshot.connection.ptr_eq(&Arc::downgrade(&inner.conn))
            && snapshot.context == snapshot.inputs.context(inner, time)?
            && let Some(changed) = snapshot.inputs.changed(self)
        {
            Some((snapshot, changed))
        } else {
            None
        };
        let (mut snapshot, changed) = match current {
            Some(current) => current,
            None => {
                let inputs = Inputs::new(&inner.conn)?;
                let context = inputs.context(inner, time)?;
                let access = self.access(inner, time).await?;
                let graph = inner.sync_digest(&[]).await?;
                let changed = self.scopes.keys().cloned().collect();
                (
                    Snapshot {
                        connection: Arc::downgrade(&inner.conn),
                        inputs,
                        access,
                        context,
                        graph,
                        leaves: BTreeMap::new(),
                        set: LtHash16::new(),
                    },
                    changed,
                )
            }
        };
        for key in changed {
            if key.is_empty() {
                snapshot.graph = inner.sync_digest(&key).await?;
                continue;
            }
            let scope = *self.scopes.get(&key).ok_or(Error::Conflict)?;
            let access = snapshot.access.scopes.get(&scope).ok_or(Error::Conflict)?;
            let writes = inner.sync_digest(&key).await?;
            let local = inner.frontier(scope).await?;
            let remote = inner.recorded_frontier(self.peer, scope).await?;
            let leaf = leaf(scope, *access, writes, &local, remote.as_ref())?;
            if let Some(old) = snapshot.leaves.insert(scope, leaf) {
                snapshot.set.remove(SCOPE_LEAF, &old);
            }
            snapshot.set.add(SCOPE_LEAF, &leaf);
        }
        let root = self.digest(&snapshot.access, snapshot.graph, &snapshot.set)?;
        let stamp = PublicationStamp {
            root,
            commit: inner.locked_commit(),
            authority: inner.authority,
        };
        Ok((snapshot, stamp))
    }

    fn digest(
        &self,
        access: &Access,
        graph: Commitment,
        set: &LtHash16,
    ) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.link-publication.v1",
            &encode(&(
                access.identity,
                self.reports,
                graph,
                self.scopes.len(),
                set.digest(),
            ))?,
        ))
    }

    async fn access<A: RowApplication>(
        &self,
        inner: &Inner<A>,
        time: u64,
    ) -> Result<Access, Error> {
        let scopes: Vec<_> = self.scopes.values().copied().collect();
        let own = inner.config.node.public_key();
        let local = inner.verify_chain_scopes(&inner.config.credentials, own, time, &scopes)?;
        let remote = inner.verify_chain_scopes(&self.chain, self.peer, time, &scopes)?;
        let identity = rocky_core::commitment(
            "rocky.link-access.v1",
            &encode(&(
                inner.config.publisher,
                own,
                self.peer,
                &inner.config.credentials,
                &self.chain,
                inner
                    .config
                    .revocations
                    .exchange_digest(time)
                    .map_err(credential)?,
                inner.manifest,
                inner.workspace.tip,
                &inner.workspace.followed,
                inner.role().await?,
            ))?,
        );
        let mut epochs = BTreeMap::<_, BTreeSet<_>>::new();
        for key in inner.opening_keys() {
            epochs.entry(key.scope).or_default().insert(key.generation);
        }
        let mut access = BTreeMap::new();
        for (key, &scope) in &self.scopes {
            let outstanding = "SELECT 1 FROM secure_held_frames WHERE scope=?1 UNION ALL SELECT 1 FROM secure_peer_regressions WHERE peer=?2 AND scope=?1 LIMIT 1";
            if !roles::holds_whole(&local, scope)
                || !roles::holds_whole(&remote, scope)
                || (inner.can_read_key(scope, &local) && !epochs.contains_key(&scope))
                || !inner.holds(scope).await?
                || inner.import_incomplete(scope).await?
                || inner.restoring(scope).await?
                || inner
                    .conn
                    .query(outstanding, [key.clone(), self.peer.as_bytes().to_vec()])
                    .await?
                    .next()
                    .await?
                    .is_some()
            {
                return Err(Error::Conflict);
            }
            let ours = local
                .iter()
                .filter(|grant| grant.scope == scope)
                .collect::<Vec<_>>();
            let theirs = remote
                .iter()
                .filter(|grant| grant.scope == scope)
                .collect::<Vec<_>>();
            let context = encode(&(
                scope,
                ours,
                theirs,
                inner.partition_offer(scope),
                epochs.get(&scope),
            ))?;
            access.insert(
                scope,
                rocky_core::commitment("rocky.link-grants.v1", &context),
            );
        }
        Ok(Access {
            identity,
            scopes: access,
        })
    }
}

fn leaf(
    scope: ResourceScope,
    access: Commitment,
    writes: Commitment,
    local: &ScopeFrontier,
    remote: Option<&ScopeFrontier>,
) -> Result<Commitment, Error> {
    Ok(rocky_core::commitment(
        "rocky.link-reports.v1",
        &encode(&(scope, access, writes, local, remote))?,
    ))
}

#[cfg(test)]
impl PublicationView {
    pub(crate) async fn check_full<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Option<Commitment> {
        let actual = self.read(replica).await.map(|stamp| stamp.root);
        let inner = replica.inner.lock(Class::Background).await;
        let time = now().unwrap();
        let full = async {
            if time >= self.expires
                || inner.peer_tip(self.peer) != Some(inner.workspace.tip)
                || inner.private_schema().await?
            {
                return Err(Error::Conflict);
            }
            let access = self.access(&inner, time).await?;
            let graph = Root::recount(&inner.conn, &[])?.digest(&[])?;
            let mut set = LtHash16::new();
            for (key, scope) in &self.scopes {
                let writes = Root::recount(&inner.conn, key)?.digest(key)?;
                let local = inner.scan_tip_frontier(*scope).await?;
                let remote = inner.recorded_frontier(self.peer, *scope).await?;
                let entry = leaf(
                    *scope,
                    access.scopes[scope],
                    writes,
                    &local,
                    remote.as_ref(),
                )?;
                set.add(SCOPE_LEAF, &entry);
            }
            self.digest(&access, graph, &set)
        }
        .await
        .ok();
        assert_eq!(actual, full);
        actual
    }
}
