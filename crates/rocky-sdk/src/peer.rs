pub(crate) use rocky_credentials::{
    PEER_RPC_VERSION as VERSION, PeerError, PeerReply, PeerReplyFrame as ReplyFrame, PeerRequest,
    PeerRequestFrame as RequestFrame,
};
const REMOVED: &str = "removed";
pub(crate) fn failure(error: &crate::Failure) -> PeerError {
    let failure = crate::node::typed_error(error);
    PeerError {
        code: failure.code().to_owned(),
        message: failure.to_string(),
        retryable: failure.retryable(),
    }
}
pub(crate) fn reply_bytes(result: Result<PeerReply, PeerError>) -> Result<Vec<u8>, crate::Failure> {
    match (ReplyFrame {
        version: VERSION,
        result,
    })
    .to_bytes()
    {
        Ok(bytes) => Ok(bytes),
        Err(error) => {
            tracing::warn!(%error, "peer RPC reply encoding failed");
            let error: crate::Failure = Box::new(error);
            Ok(ReplyFrame {
                version: VERSION,
                result: Err(failure(&error)),
            }
            .to_bytes()?)
        }
    }
}
pub(crate) fn remote(peer: &PeerError) -> crate::Error {
    if peer.code == REMOVED {
        return crate::Error::removed();
    }
    crate::Error::new(
        crate::ErrorKind::Remote {
            retryable: peer.retryable,
        },
        peer.message.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{Connector, memory::Hub};
    use rocky_core::net::Incoming;
    use std::sync::Arc;

    #[tokio::test]
    async fn a_reply_over_the_peer_rpc_quota_reaches_the_caller_as_a_typed_remote_error()
    -> Result<(), crate::Failure> {
        let hub = Arc::new(Hub::default());
        let server = hub.connector("server").start(true, [1; 32]).await?;
        let caller = hub.connector("caller").start(false, [2; 32]).await?;
        let scope = rocky_core::Scope {
            mesh: rocky_core::MeshId([1; 16]),
            app: rocky_core::AppId([2; 16]),
            domain: rocky_core::DomainId([3; 16]),
        };
        server.listen(Some(scope), true)?;
        let oversized =
            PeerReply::TipSchema(Some(vec![0; rocky_credentials::MAX_PEER_RPC_MESSAGE]));
        let answer = async {
            let Some(Incoming::Request(request)) = server.accept().await else {
                return Err::<(), crate::Failure>("request expected".into());
            };
            request.respond(reply_bytes(Ok(oversized))?).await
        };
        let routes = ["memory:server".to_owned()];
        let asked = crate::enrollment::exchange(
            &*caller,
            &routes,
            scope,
            &PeerRequest::TipSchema { manifest: [7; 32] },
        );
        let (asked, answered) = tokio::join!(asked, answer);
        answered?;
        let Err(error) = asked else {
            return Err("an oversized reply cannot be accepted".into());
        };
        let peer = error
            .downcast_ref::<PeerError>()
            .ok_or_else(|| format!("expected a typed peer error, found {error}"))?;
        assert!(peer.message.contains("peer RPC quota"), "{peer}");
        assert!(matches!(
            crate::node::typed_error(&error).kind(),
            crate::ErrorKind::Remote { retryable: false }
        ));
        tokio::join!(caller.close(), server.close());
        Ok(())
    }
}
