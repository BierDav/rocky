use super::cluster::{Member, SCHEMA};
use crate::{Access, ErrorKind, Failure, Invite, SqlValue, node::Node, transport::memory::Hub};
use rocky_secure::{EncryptedFrame, ReceiveStatus, SqlOptions};
use std::sync::Arc;

async fn committed_frames(node: &Node, key: &str) -> Result<Vec<EncryptedFrame>, Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    sql.run(
        "INSERT INTO items(key, title) VALUES(?, 'Milk')",
        vec![SqlValue::Text(key.into())],
    )
    .await?;
    let committed = sql
        .commit(rocky_core::commitment(
            "rocky.sdk.mutation.v1",
            key.as_bytes(),
        ))
        .await?;
    Ok(committed.committed.ok_or("a committed bundle")?.frames)
}

fn node(member: &Member) -> Result<Arc<Node>, Failure> {
    member
        .running
        .as_ref()
        .and_then(|running| running.node.upgrade())
        .ok_or_else(|| format!("{} is not running", member.name).into())
}

#[tokio::test]
async fn a_read_of_a_table_missing_a_frame_is_blocked_until_the_frame_arrives()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut issuer = Member::new(root.path(), "issuer", SCHEMA);
            issuer.create(&hub).await?;
            let code = issuer
                .database()?
                .invite(Invite::new(Access::Full))
                .await?
                .code;
            let mut reader = Member::new(root.path(), "reader", SCHEMA);
            reader.join(&hub, &code).await?;
            let mut frames = Vec::new();
            for key in ["first", "second"] {
                frames.extend(committed_frames(&*node(&issuer)?, key).await?);
            }
            let later = frames.pop().ok_or("a later frame")?;
            let receiving = node(&reader)?;
            assert_eq!(
                receiving.replica.receive(later).await?,
                ReceiveStatus::PendingDependencies
            );
            let count = || async {
                reader
                    .database()?
                    .query("SELECT count(*) FROM items", Vec::new())
                    .await?
                    .collect()
                    .await
                    .map_err(Failure::from)
            };
            let refused = match count().await {
                Ok(rows) => return Err(format!("an incomplete table was read: {rows:?}").into()),
                Err(error) => crate::Error::from_failure(&error),
            };
            let ErrorKind::Blocked {
                table: Some(table), ..
            } = refused.kind()
            else {
                return Err(format!("expected an incomplete table, found {refused:?}").into());
            };
            assert_eq!(table, "items");
            for frame in frames {
                receiving.replica.receive(frame).await?;
            }
            let rows = count().await?;
            assert_eq!(
                rows.first().map(|row| row.values().to_vec()),
                Some(vec![SqlValue::Integer(2)]),
                "the read succeeds once the missing frame arrived"
            );
            drop(receiving);
            reader.close().await?;
            issuer.close().await
        })
        .await
}
