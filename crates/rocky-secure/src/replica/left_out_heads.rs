use super::*;
use rocky_credentials::{AuthorMark, SignedSeal};

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE secure_left_out_heads(hash BLOB NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,PRIMARY KEY(hash,author,sequence)) WITHOUT ROWID",
    "CREATE TRIGGER secure_left_out_heads_delete AFTER DELETE ON secure_operations BEGIN DELETE FROM secure_left_out_heads WHERE hash=OLD.hash; END",
];
const HEADS_AFTER_A_CUT: &str = "SELECT h.hash,h.author,h.sequence,p.tip FROM secure_left_out_heads h JOIN secure_applied a ON a.hash=h.hash JOIN secure_position_sources p ON p.hash=h.hash AND p.kind=0 WHERE a.scope=? AND a.position>?";

impl<A: RowApplication> Inner<A> {
    pub(super) async fn note_left_out_heads(
        &self,
        frame: &EncryptedFrame,
        heads: &[rocky_core::replay::BaseMark],
    ) -> Result<(), Error> {
        if heads.is_empty() {
            return Ok(());
        }
        let operation = frame.operation_ref()?;
        let extension = &operation.header.extensions;
        let graph = self.graph_for(extension.scope.domain)?;
        let path = Self::frame_path(graph, extension.tip, self.workspace.tip)?;
        for head in heads {
            if path.admits(head.author, head.sequence)? {
                continue;
            }
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_left_out_heads VALUES(?,?,?)",
                    bindings(vec![
                        SqlValue::Blob(operation.hash.as_bytes().to_vec()),
                        writer_value(head.author),
                        SqlValue::Integer(
                            i64::try_from(head.sequence)
                                .map_err(|_| denied("a named predecessor is out of range"))?,
                        ),
                    ]),
                )
                .await?;
        }
        Ok(())
    }

    pub(super) async fn writes_naming_a_left_out_head(
        &self,
        (id, bound): (i64, i64),
        seal: &SignedSeal,
        abandoned: impl Fn(AuthorMark) -> bool,
    ) -> Result<HashSet<Hash>, Error> {
        let corrupt = || Error::Corrupt("left out head".into());
        let mut paths = BTreeMap::new();
        let mut naming = HashSet::new();
        for row in collect_rows(self.conn.query(HEADS_AFTER_A_CUT, [id, bound]).await?).await? {
            let [
                SqlValue::Blob(hash),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
                SqlValue::Blob(tip),
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let head = AuthorMark {
                author: stored_writer(author)?,
                sequence: u64::try_from(*sequence).map_err(|_| corrupt())?,
            };
            let tip = TipId(checkpoint::row_of(tip)?);
            let path = match paths.entry(tip) {
                std::collections::btree_map::Entry::Occupied(path) => path.into_mut(),
                std::collections::btree_map::Entry::Vacant(path) => {
                    let graph = self.graph_for(seal.statement.scope)?;
                    path.insert(Self::sealed_frame_path(graph, tip, seal)?)
                }
            };
            if path.passes_its_source()
                && !path.admits(head.author, head.sequence)?
                && !abandoned(head)
            {
                naming.insert(checkpoint::hash_of(hash)?);
            }
        }
        Ok(naming)
    }
}
