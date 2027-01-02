use crate::{Commitment, ResourceScope, Scope, commitment};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Blocker {
    pub scope: String,
    pub kind: BlockerKind,
    pub clears_by: ClearsBy,
    pub since: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckpointId(Commitment);
impl From<Commitment> for CheckpointId {
    fn from(id: Commitment) -> Self {
        Self(id)
    }
}
impl From<CheckpointId> for Commitment {
    fn from(id: CheckpointId) -> Self {
        id.0
    }
}
impl fmt::Display for CheckpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCheckpointId;
impl fmt::Display for InvalidCheckpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a checkpoint id is 64 hexadecimal digits")
    }
}
impl std::error::Error for InvalidCheckpointId {}
impl std::str::FromStr for CheckpointId {
    type Err = InvalidCheckpointId;
    fn from_str(text: &str) -> Result<Self, InvalidCheckpointId> {
        let digits = text.as_bytes();
        if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(InvalidCheckpointId);
        }
        let mut id = [0; 32];
        for (byte, pair) in id.iter_mut().zip(digits.chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| InvalidCheckpointId)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| InvalidCheckpointId)?;
        }
        Ok(Self(id))
    }
}
impl Serialize for CheckpointId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for CheckpointId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct MissingFrames {
    pub author: crate::WriterId,
    pub from: u64,
    pub through: u64,
    #[serde(with = "crate::byte_arrays::one")]
    pub seal: Commitment,
}
impl MissingFrames {
    pub fn new(author: crate::WriterId, from: u64, through: u64, seal: Commitment) -> Self {
        Self {
            author,
            from,
            through,
            seal,
        }
    }
}
impl fmt::Display for MissingFrames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "missing frames of author {} from sequence {} through the frontier at {} of seal ",
            self.author, self.from, self.through
        )?;
        for byte in self.seal {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum BlockerKind {
    BootstrapMarker,
    SyncRequest {
        refused: bool,
    },
    AwaitingInviter,
    Importing,
    StagedImport {
        sealed: bool,
        pages_complete: bool,
    },
    LostCompaction,
    LastCopy {
        id: String,
        waiting: u64,
        review: bool,
        saved: bool,
        entries: u64,
        writers: Vec<String>,
    },
    OnlyInPeersBase {
        peer: String,
        entries: u64,
        writers: Vec<String>,
    },
    SealRebootstrap {
        replay: FrameReplay,
        listed: u64,
    },
    UnlistedCheckpoint {
        seal: Option<String>,
        checkpoint: CheckpointId,
        signer: String,
    },
    RestorationGuard,
    LineNode {
        failure: Option<LineNodeFailure>,
    },
    PendingFrames {
        reason: WaitReason,
        count: u64,
    },
    Quarantined {
        reason: String,
        count: u64,
    },
    MissingFrames {
        gap: MissingFrames,
    },
    FinalizationWaiting {
        reason: String,
    },
    ClockAhead {
        node: String,
        count: u64,
        seconds: u64,
    },
    AwaitingPeerFrontier,
    OwnLogBehind {
        held: u64,
        reported: u64,
    },
    StoreSuperseded {
        held: u64,
        reported: u64,
    },
    PartitionNotGranted {
        group: String,
    },
    Rederiving {
        reason: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LineNodeFailure {
    MembershipLimit,
    AwaitsSchemaFollow { wait: SchemaFollowWait },
    Failed { error: String },
}
impl LineNodeFailure {
    pub fn clears_by(&self) -> ClearsBy {
        match self {
            Self::MembershipLimit => ClearsBy::Application,
            Self::AwaitsSchemaFollow { wait } => wait.clears_by(),
            Self::Failed { .. } => ClearsBy::LocalWork,
        }
    }
}
impl fmt::Display for LineNodeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MembershipLimit => f.write_str(
                "identity membership limit reached; unlink a device of this identity to free a place",
            ),
            Self::AwaitsSchemaFollow { wait } => {
                write!(f, "the followed tip waits for a published schema switch: {wait}")
            }
            Self::Failed { error } => f.write_str(error),
        }
    }
}
impl std::error::Error for LineNodeFailure {}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SchemaFollowWait {
    MissingSchemas { manifests: Vec<String> },
    MissingRecord,
    UnreadableRecord { error: String },
    EngineUpgrade,
    Ready,
}
const SHOWN_MISSING_SCHEMAS: usize = 3;

impl SchemaFollowWait {
    pub fn clears_by(&self) -> ClearsBy {
        match self {
            Self::MissingSchemas { .. } | Self::MissingRecord => ClearsBy::AnyPeer,
            Self::UnreadableRecord { .. } | Self::EngineUpgrade => ClearsBy::Application,
            Self::Ready => ClearsBy::LocalWork,
        }
    }
}
impl fmt::Display for SchemaFollowWait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSchemas { manifests } => {
                let shown = manifests
                    .iter()
                    .take(SHOWN_MISSING_SCHEMAS)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                match manifests.len().saturating_sub(SHOWN_MISSING_SCHEMAS) {
                    0 => write!(
                        f,
                        "schemas {shown} on the way to it are not fetched from a peer yet"
                    ),
                    more => write!(
                        f,
                        "schemas {shown} and {more} more on the way to it are not fetched from a peer yet"
                    ),
                }
            }
            Self::MissingRecord => f.write_str("its schema record is not fetched from a peer yet"),
            Self::UnreadableRecord { error } => write!(
                f,
                "its schema record is unreadable ({error}); upgrade the application"
            ),
            Self::EngineUpgrade => f.write_str("it needs a newer Rocky; upgrade the application"),
            Self::Ready => f.write_str("its inputs are here; the next sync switches"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameReplay {
    Local,
    Peers,
    Never,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClearsBy {
    AnyPeer,
    Admin,
    Peer { node: String },
    LocalWork,
    Application,
    NoPeer,
    Clock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitReason {
    Schema,
    DirectImport,
    OpeningKey,
    ReadGrant,
    OwnChain,
    Dependencies,
    Undecryptable,
    Ledger,
    Failed,
    Quarantined,
    Unexamined,
    ClockAhead,
}

impl WaitReason {
    pub fn clears_by(self) -> ClearsBy {
        match self {
            Self::Schema | Self::ReadGrant => ClearsBy::Application,
            Self::Ledger | Self::Failed | Self::Quarantined | Self::Unexamined => {
                ClearsBy::LocalWork
            }
            Self::DirectImport
            | Self::OpeningKey
            | Self::OwnChain
            | Self::Dependencies
            | Self::Undecryptable => ClearsBy::AnyPeer,
            Self::ClockAhead => ClearsBy::Clock,
        }
    }
}

pub fn scope_label(scope: &ResourceScope) -> String {
    label("rocky.blocker.scope.v1", serde_json::to_vec(scope))
}
pub fn domain_label(domain: &Scope) -> String {
    label("rocky.blocker.domain.v1", serde_json::to_vec(domain))
}
fn shortened(nodes: &[String]) -> String {
    let nodes: Vec<_> = nodes
        .iter()
        .map(|node| node.get(..12).unwrap_or(node))
        .collect();
    nodes.join(", ")
}
fn label(prefix: &str, bytes: Result<Vec<u8>, serde_json::Error>) -> String {
    let hash = commitment(prefix, &bytes.unwrap_or_default());
    hash[..6].iter().map(|byte| format!("{byte:02x}")).collect()
}

impl fmt::Display for Blocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.kind {
            BlockerKind::SyncRequest { refused } => format!(
                "sync request {}",
                if *refused { "refused" } else { "failed" }
            ),
            BlockerKind::BootstrapMarker => "bootstrap marker".into(),
            BlockerKind::AwaitingInviter => "awaiting inviter".into(),
            BlockerKind::Importing => "importing".into(),
            BlockerKind::StagedImport {
                sealed,
                pages_complete,
            } => format!("staged import (sealed={sealed}, pages complete={pages_complete})"),
            BlockerKind::LostCompaction => "lost compaction".into(),
            BlockerKind::LastCopy {
                entries,
                writers,
                waiting,
                review,
                saved,
                ..
            } => {
                let state = if *saved {
                    "rows set aside"
                } else {
                    "no space to set rows aside"
                };
                let warning = if *review {
                    ". A sealed decision may keep rows out permanently. Review and dismiss this copy"
                } else {
                    ""
                };
                format!(
                    "{state}, {entries} missing writes by {}, {waiting} entries waiting{warning}",
                    shortened(writers)
                )
            }
            BlockerKind::OnlyInPeersBase {
                peer,
                entries,
                writers,
            } => format!(
                "lacks {entries} writes of {} that peer {} keeps only in its own base: a device that still has them clears this",
                shortened(writers),
                peer.get(..12).unwrap_or(peer)
            ),
            BlockerKind::SealRebootstrap {
                replay: FrameReplay::Never,
                ..
            } => "waits for the checkpoint taken where a schema version removed a table or field"
                .into(),
            BlockerKind::SealRebootstrap { replay, listed } => {
                format!("seal rebootstrap (replay={replay:?}, listed={listed})")
            }
            BlockerKind::UnlistedCheckpoint {
                checkpoint, signer, ..
            } => format!(
                "waits for approval to restore from checkpoint {checkpoint} of {}, which no admin listed",
                signer.get(..12).unwrap_or(signer)
            ),
            BlockerKind::RestorationGuard => "restoration guard".into(),
            BlockerKind::LineNode { failure: None } => {
                "no node of this identity on the followed line".into()
            }
            BlockerKind::LineNode {
                failure: Some(failure),
            } => format!("no node of this identity on the followed line: {failure}"),
            BlockerKind::PendingFrames { reason, count } => {
                format!("{count} pending frames ({reason:?})")
            }
            BlockerKind::Quarantined { reason, count } => {
                format!("{count} quarantined frames ({reason})")
            }
            BlockerKind::MissingFrames { gap } => {
                let evidence = match &self.clears_by {
                    ClearsBy::NoPeer => "no known peer offered the missing position".to_owned(),
                    ClearsBy::Peer { node } => format!(
                        "peer {} offered the first header",
                        node.get(..12).unwrap_or(node)
                    ),
                    _ => "peer coverage is unknown".to_owned(),
                };
                return write!(f, "{} finalization waiting ({gap}), {evidence}", self.scope);
            }
            BlockerKind::FinalizationWaiting { reason } => {
                format!("finalization waiting ({reason})")
            }
            BlockerKind::ClockAhead {
                node,
                count,
                seconds,
            } => format!(
                "{count} frames of {} up to {seconds} s ahead",
                node.get(..12).unwrap_or(node)
            ),
            BlockerKind::AwaitingPeerFrontier => {
                "no peer has reported this device's log since it opened".into()
            }
            BlockerKind::OwnLogBehind { held, reported } => format!(
                "this device holds {held} of the {reported} positions peers report for its key"
            ),
            BlockerKind::StoreSuperseded { held, reported } => format!(
                "this device's store is older than what peers hold for its key ({held} of {reported} positions); re-invite it as a new device"
            ),
            BlockerKind::PartitionNotGranted { group } => format!(
                "no partition of group `{group}` is granted to this person; an admin grants one with grant_partition"
            ),
            BlockerKind::Rederiving {
                reason: Some(reason),
            } => format!("replayed rows wait to be derived again ({reason})"),
            BlockerKind::Rederiving { reason: None } => {
                "replayed rows wait to be derived again".into()
            }
        };
        let clears = match &self.clears_by {
            ClearsBy::AnyPeer => "any permitted peer".into(),
            ClearsBy::Admin => "the next sync with an admin device".into(),
            ClearsBy::Peer { node } => format!("peer {}", node.get(..12).unwrap_or(node)),
            ClearsBy::LocalWork => "local work".into(),
            ClearsBy::Application => "the application".into(),
            ClearsBy::Clock => "this device's clock".into(),
            ClearsBy::NoPeer => return write!(f, "{} {kind}: no peer can serve", self.scope),
        };
        write!(f, "{} {kind}, cleared by {clears}", self.scope)
    }
}

pub fn describe_blockers(blockers: &[Blocker]) -> String {
    let list: Vec<String> = blockers.iter().map(ToString::to_string).collect();
    format!(
        "the workspace waits for {} blockers: {}",
        blockers.len(),
        list.join("; ")
    )
}

#[cfg(test)]
mod checkpoint_id_tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_checkpoint_id_round_trips_as_lowercase_hex_and_parses_any_case() {
        let id = CheckpointId::from([0xab; 32]);
        assert_eq!(id.to_string(), "ab".repeat(32));
        assert_eq!("AB".repeat(32).parse::<CheckpointId>(), Ok(id));
        assert_eq!(
            serde_json::from_str::<CheckpointId>(&serde_json::to_string(&id).unwrap()).unwrap(),
            id
        );
        for bad in [
            "ab".repeat(31),
            "+b".repeat(32),
            "zz".repeat(32),
            "ab".repeat(33),
        ] {
            assert_eq!(
                bad.parse::<CheckpointId>(),
                Err(InvalidCheckpointId),
                "{bad}"
            );
        }
    }
}

#[cfg(test)]
mod schema_follow_wait_tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_long_missing_schema_list_names_only_the_first_few() {
        let wait = SchemaFollowWait::MissingSchemas {
            manifests: (0..10).map(|index| format!("m{index}")).collect(),
        };
        assert_eq!(
            wait.to_string(),
            "schemas m0, m1, m2 and 7 more on the way to it are not fetched from a peer yet"
        );
        let short = SchemaFollowWait::MissingSchemas {
            manifests: vec!["m0".to_owned()],
        };
        assert_eq!(
            short.to_string(),
            "schemas m0 on the way to it are not fetched from a peer yet"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn an_unreadable_schema_record_clears_by_an_application_upgrade() {
        let wait = SchemaFollowWait::UnreadableRecord {
            error: "bad".to_owned(),
        };
        assert_eq!(wait.clears_by(), ClearsBy::Application);
        assert_eq!(
            LineNodeFailure::AwaitsSchemaFollow { wait }.clears_by(),
            ClearsBy::Application
        );
    }
}
