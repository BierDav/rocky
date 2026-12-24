use super::*;
use rocky_core::{AppId, DomainId, MeshId};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn scope(byte: u8) -> Scope {
    Scope {
        mesh: MeshId([byte; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    }
}

fn loopback() -> Options {
    Options::new(SocketAddr::from(([127, 0, 0, 1], 0)))
}

async fn served() -> Result<(Attachment, Arc<dyn Transport>, String), Failure> {
    let attachment = loopback().start().await?;
    let port = attachment.transport();
    let address = port.address().await?.ok_or("no route")?;
    Ok((attachment, port, address))
}

async fn dialer() -> Result<Arc<dyn Transport>, Failure> {
    Ok(Options::dialer().start().await?.transport())
}

fn refusal(error: &Failure) -> Option<ScopeRefusal> {
    error.downcast_ref::<ScopeRefusal>().cloned()
}

#[tokio::test]
async fn a_request_reaches_the_listening_scope_and_returns_its_answer() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let answering = port.clone();
    let answer = tokio::spawn(async move {
        match answering.accept().await {
            Some(Incoming::Request(request)) => {
                let reply: Vec<u8> = request.bytes.iter().rev().copied().collect();
                request.respond(reply).await
            }
            _ => Err("expected a request".into()),
        }
    });
    let caller = dialer().await?;
    let reply = caller.request(&[address], scope(1), b"ping").await?;
    assert_eq!(reply, b"gnip");
    answer.await??;
    server.close().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_answer_may_take_longer_than_being_accepted() -> Result<(), Failure> {
    let (server, port, _) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let (dialed, inbound) = tokio::io::duplex(1 << 16);
    let admitting = tokio::spawn(platform::admit(server.0.clone(), inbound));
    let answering = tokio::spawn(async move {
        let Some(Incoming::Request(request)) = port.accept().await else {
            return Err("expected a request".into());
        };
        tokio::time::sleep(TIMEOUT + Duration::from_secs(1)).await;
        request.respond(b"at last".to_vec()).await
    });
    let hello = opening::framed(&Hello {
        version: VERSION,
        protocol: Wire::Rpc,
        scope: Some(scope(1)),
    })?;
    let mut caller = Opening::dialed(Stream::new(dialed), hello);
    framing::write(&mut caller, b"slow").await?;
    assert_eq!(framing::read(&mut caller).await?, b"at last");
    framing::close(&mut caller).await?;
    answering.await??;
    admitting.await??;
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn a_successful_request_closes_inline_without_a_lingering_slot() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let answering = port.clone();
    let answer = tokio::spawn(async move {
        match answering.accept().await {
            Some(Incoming::Request(request)) => request.respond(b"pong".to_vec()).await,
            _ => Err("expected a request".into()),
        }
    });
    let caller = Options::dialer().start().await?;
    let reply = caller
        .transport()
        .request(&[address], scope(1), b"ping")
        .await?;
    assert_eq!(reply, b"pong");
    assert_eq!(
        caller.0.lingering.available_permits(),
        LINGERING,
        "a successful request reads the peer's close itself instead of leaving it to the drop guard"
    );
    answer.await??;
    caller.close().await;
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn a_request_tries_the_next_address_when_one_fails() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let answering = port.clone();
    let answer = tokio::spawn(async move {
        match answering.accept().await {
            Some(Incoming::Request(request)) => request.respond(b"ok".to_vec()).await,
            _ => Err("expected a request".into()),
        }
    });
    let unused = format!(
        "tcp://{}",
        TcpListener::bind("127.0.0.1:0").await?.local_addr()?
    );
    let caller = dialer().await?;
    let reply = caller.request(&[unused, address], scope(1), b"hi").await?;
    assert_eq!(reply, b"ok");
    answer.await??;
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn a_session_hands_its_link_stream_to_accept() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let caller = dialer().await?;
    let mut session = caller.session(&[address], scope(1)).await?;
    framing::write(&mut session, b"hello").await?;
    let Some(Incoming::Stream(Protocol::Link, mut inbound)) = port.accept().await else {
        return Err("expected a link stream".into());
    };
    assert_eq!(framing::read(&mut inbound).await?, b"hello");
    framing::write(&mut inbound, b"back").await?;
    assert_eq!(framing::read(&mut session).await?, b"back");
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn coordination_reaches_the_unscoped_route() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(None, true)?;
    let caller = dialer().await?;
    let mut stream = caller.connect(&address, Protocol::Coordinate, None).await?;
    framing::write(&mut stream, b"vote").await?;
    let Some(Incoming::Stream(Protocol::Coordinate, mut inbound)) = port.accept().await else {
        return Err("expected a coordination stream".into());
    };
    assert_eq!(framing::read(&mut inbound).await?, b"vote");
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn an_unknown_scope_is_refused_and_counted() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let caller = dialer().await?;
    let Err(error) = caller
        .connect(&address, Protocol::Rpc, Some(scope(9)))
        .await
    else {
        return Err("a foreign scope was admitted".into());
    };
    assert_eq!(refusal(&error), Some(ScopeRefusal::UnknownScope));
    assert_eq!(server.refused(), 1);
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn a_scope_that_stopped_listening_is_refused() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let other = server.transport();
    other.listen(Some(scope(2)), true)?;
    other.listen(Some(scope(2)), false)?;
    port.listen(Some(scope(1)), false)?;
    let caller = dialer().await?;
    for scope in [scope(1), scope(2)] {
        let Err(error) = caller.connect(&address, Protocol::Link, Some(scope)).await else {
            return Err("a scope that stopped listening admitted a link".into());
        };
        assert_eq!(refusal(&error), Some(ScopeRefusal::UnknownScope));
    }
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn scoped_protocols_need_a_scope_before_dialing() -> Result<(), Failure> {
    let caller = dialer().await?;
    for protocol in [Protocol::Rpc, Protocol::Link] {
        let Err(error) = caller.connect("tcp://127.0.0.1:1", protocol, None).await else {
            return Err("an unscoped dial was attempted".into());
        };
        assert_eq!(refusal(&error), Some(ScopeRefusal::UnknownScope));
    }
    Ok(())
}

#[tokio::test]
async fn another_port_cannot_take_a_listening_scope() -> Result<(), Failure> {
    let (server, port, _) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let other = server.transport();
    let Err(error) = other.listen(Some(scope(1)), true) else {
        return Err("two ports listened on one scope".into());
    };
    assert_eq!(refusal(&error), Some(ScopeRefusal::AlreadyAttached));
    let Err(error) = port.listen(Some(scope(2)), true) else {
        return Err("a listening port moved to another scope".into());
    };
    assert_eq!(refusal(&error), Some(ScopeRefusal::AlreadyAttached));
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn a_dialer_is_dial_only_names_no_route_and_cannot_listen() -> Result<(), Failure> {
    let dialer = dialer().await?;
    assert!(dialer.dial_only());
    assert_eq!(dialer.address().await?, None);
    assert!(dialer.listen(Some(scope(1)), true).is_err());
    Ok(())
}

#[tokio::test]
async fn a_listener_claims_tcp_routes_and_refuses_other_schemes() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    assert!(!port.dial_only());
    assert!(address.starts_with("tcp://127.0.0.1:"), "{address}");
    assert!(port.claims(&address));
    assert!(port.claims("TCP://10.0.0.2:4000"));
    assert!(!port.claims("iroh:eyJpZCI6IiJ9"));
    assert!(!port.claims("10.0.0.2:4000"));
    let Err(error) = port
        .connect("iroh:eyJpZCI6IiJ9", Protocol::Coordinate, None)
        .await
    else {
        return Err("an iroh: route was dialed over TCP".into());
    };
    assert!(error.to_string().contains("tcp://"), "{error}");
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn the_advertised_address_replaces_the_bound_one() -> Result<(), Failure> {
    let attachment = loopback()
        .advertise("tcp://david-pixel.netbird.cloud:7411")
        .start()
        .await?;
    assert_eq!(
        attachment.transport().address().await?.as_deref(),
        Some("tcp://david-pixel.netbird.cloud:7411")
    );
    attachment.close().await;
    Ok(())
}

#[tokio::test]
async fn an_advertised_route_without_a_scheme_is_refused_at_start() {
    let refused = loopback()
        .advertise("david-pixel.netbird.cloud:7411")
        .start()
        .await;
    assert!(refused.is_err(), "a bare host:port was advertised");
}

#[tokio::test]
async fn an_unsupported_hello_version_is_refused_before_dispatch() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    let mut raw = TcpStream::connect(address.trim_start_matches("tcp://")).await?;
    framing::write(
        &mut raw,
        &rocky_credentials::encode(&Hello {
            version: VERSION + 1,
            protocol: Wire::Link,
            scope: Some(scope(1)),
        })?,
    )
    .await?;
    let reply: Accepted = rocky_credentials::decode_bounded(
        &framing::read_bounded(&mut raw, MAX_HEADER).await?,
        MAX_HEADER,
    )?;
    assert_eq!(reply.result, Err(ScopeRefusal::UnsupportedVersion));
    let mut rest = Vec::new();
    raw.read_to_end(&mut rest).await?;
    assert!(rest.is_empty());
    server.close().await;
    assert!(port.accept().await.is_none());
    Ok(())
}

#[tokio::test]
async fn closing_an_owned_port_ends_accept_and_the_attachment() -> Result<(), Failure> {
    let connected = Connector::start(&loopback(), true, [0; 32]).await?;
    connected.listen(Some(scope(1)), true)?;
    let address = connected.address().await?.ok_or("no route")?;
    let transport = connected.transport.clone();
    let accept = tokio::spawn(async move { transport.accept().await.is_none() });
    connected.close().await;
    assert!(accept.await?, "accept outlived the closed port");
    let caller = dialer().await?;
    assert!(
        caller.request(&[address], scope(1), b"late").await.is_err(),
        "a closed attachment answered"
    );
    Ok(())
}

#[tokio::test]
async fn closing_a_borrowed_port_keeps_the_attachment_serving() -> Result<(), Failure> {
    let (server, port, address) = served().await?;
    port.listen(Some(scope(1)), true)?;
    port.close().await;
    let next = server.transport();
    next.listen(Some(scope(1)), true)?;
    let answering = next.clone();
    let answer = tokio::spawn(async move {
        match answering.accept().await {
            Some(Incoming::Request(request)) => request.respond(b"still here".to_vec()).await,
            _ => Err("expected a request".into()),
        }
    });
    let caller = dialer().await?;
    assert_eq!(
        caller.request(&[address], scope(1), b"?").await?,
        b"still here"
    );
    answer.await??;
    server.close().await;
    Ok(())
}

#[cfg(feature = "websocket")]
mod websocket {
    use super::*;
    use tokio_tungstenite::{
        WebSocketStream,
        tungstenite::{Message, protocol::Role},
    };

    async fn answer_once(port: Arc<dyn Transport>) -> Result<(), Failure> {
        match port.accept().await {
            Some(Incoming::Request(request)) => {
                let reply: Vec<u8> = request.bytes.iter().rev().copied().collect();
                request.respond(reply).await
            }
            _ => Err("expected a request".into()),
        }
    }

    #[tokio::test]
    async fn a_websocket_listener_advertises_a_ws_url_and_answers() -> Result<(), Failure> {
        let server = loopback().websocket().start().await?;
        let port = server.transport();
        let address = port.address().await?.ok_or("no route")?;
        assert!(address.starts_with("ws://127.0.0.1:"), "{address}");
        port.listen(Some(scope(1)), true)?;
        let answer = tokio::spawn(answer_once(port.clone()));
        let caller = dialer().await?;
        assert_eq!(
            caller.request(&[address], scope(1), b"ping").await?,
            b"gnip"
        );
        answer.await??;
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_link_session_carries_frames_larger_than_one_message() -> Result<(), Failure> {
        let server = loopback().websocket().start().await?;
        let port = server.transport();
        port.listen(Some(scope(1)), true)?;
        let caller = dialer().await?;
        let route = port.address().await?.ok_or("no route")?;
        let mut session = caller.session(&[route], scope(1)).await?;
        let large: Vec<u8> = (0..300_000u32).map(|value| (value % 251) as u8).collect();
        framing::write(&mut session, &large).await?;
        let Some(Incoming::Stream(Protocol::Link, mut inbound)) = port.accept().await else {
            return Err("expected a link stream".into());
        };
        assert_eq!(framing::read(&mut inbound).await?, large);
        framing::write(&mut inbound, b"back").await?;
        assert_eq!(framing::read(&mut session).await?, b"back");
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn an_external_attachment_admits_an_upgraded_connection() -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let port = attachment.transport();
        assert_eq!(
            port.address().await?.as_deref(),
            Some("wss://prism.example/rocky")
        );
        port.listen(Some(scope(1)), true)?;
        let (client, upgraded) = tokio::io::duplex(1 << 16);
        let admitting = attachment.clone();
        let admitted = tokio::spawn(async move { admitting.admit_websocket(upgraded).await });
        let mut client = super::super::websocket::Io::new_for_tests(
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
        );
        framing::write(
            &mut client,
            &rocky_credentials::encode(&Hello {
                version: VERSION,
                protocol: Wire::Link,
                scope: Some(scope(1)),
            })?,
        )
        .await?;
        admitted.await??;
        let Some(Incoming::Stream(Protocol::Link, mut inbound)) = port.accept().await else {
            return Err("expected a link stream".into());
        };
        framing::write(&mut client, b"over the proxy").await?;
        assert_eq!(framing::read(&mut inbound).await?, b"over the proxy");
        framing::write(&mut inbound, b"and back").await?;
        let reply: Accepted = rocky_credentials::decode_bounded(
            &framing::read_bounded(&mut client, MAX_HEADER).await?,
            MAX_HEADER,
        )?;
        assert_eq!(reply.result, Ok(()));
        assert_eq!(framing::read(&mut client).await?, b"and back");
        attachment.close().await;
        Ok(())
    }

    struct Recorded<S> {
        inner: S,
        read: Arc<std::sync::Mutex<Vec<u8>>>,
    }
    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Recorded<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            if let std::task::Poll::Ready(Ok(())) = polled {
                self.read
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(&buf.filled()[before..]);
            }
            polled
        }
    }
    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Recorded<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn client_opcodes(mut frames: &[u8]) -> Vec<u8> {
        let mut opcodes = Vec::new();
        while let [first, second, rest @ ..] = frames {
            let (length, rest) = match second & 0x7f {
                126 if rest.len() >= 2 => (
                    usize::from(u16::from_be_bytes([rest[0], rest[1]])),
                    &rest[2..],
                ),
                127 if rest.len() >= 8 => (
                    usize::try_from(u64::from_be_bytes(rest[..8].try_into().unwrap_or_default()))
                        .unwrap_or(usize::MAX),
                    &rest[8..],
                ),
                short => (usize::from(short), rest),
            };
            let mask = if second & 0x80 == 0 { 0 } else { 4 };
            opcodes.push(first & 0x0f);
            frames = rest.get(mask + length..).unwrap_or_default();
        }
        opcodes
    }

    struct HeldRpc {
        client: super::super::websocket::Io<tokio::io::DuplexStream>,
        server_read: Arc<std::sync::Mutex<Vec<u8>>>,
        admitted: tokio::task::JoinHandle<Result<(), Failure>>,
        port: Arc<dyn Transport>,
    }
    async fn held_rpc(
        attachment: &Attachment,
    ) -> Result<(HeldRpc, rocky_core::net::Request), Failure> {
        let port = attachment.transport();
        port.listen(Some(scope(1)), true)?;
        let (client, upgraded) = tokio::io::duplex(1 << 16);
        let server_read = Arc::default();
        let upgraded = Recorded {
            inner: upgraded,
            read: Arc::clone(&server_read),
        };
        let admitting = attachment.clone();
        let admitted = tokio::spawn(async move { admitting.admit_websocket(upgraded).await });
        let mut client = super::super::websocket::Io::new_for_tests(
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
        );
        framing::write(
            &mut client,
            &rocky_credentials::encode(&Hello {
                version: VERSION,
                protocol: Wire::Rpc,
                scope: Some(scope(1)),
            })?,
        )
        .await?;
        let reply: Accepted = rocky_credentials::decode_bounded(
            &framing::read_bounded(&mut client, MAX_HEADER).await?,
            MAX_HEADER,
        )?;
        assert_eq!(reply.result, Ok(()));
        framing::write(&mut client, b"confirm").await?;
        let Some(Incoming::Request(request)) = port.accept().await else {
            return Err("expected a request".into());
        };
        assert_eq!(request.bytes, b"confirm");
        Ok((
            HeldRpc {
                client,
                server_read,
                admitted,
                port,
            },
            request,
        ))
    }
    impl HeldRpc {
        async fn closes_with_a_handshake(mut self) -> Result<Result<(), Failure>, Failure> {
            let mut rest = Vec::new();
            self.client.read_to_end(&mut rest).await.map_err(|error| {
                format!("the server closes with a handshake instead of a reset: {error}")
            })?;
            assert!(rest.is_empty());
            let served = self.admitted.await?;
            let read = self
                .server_read
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            assert_eq!(
                client_opcodes(&read).last(),
                Some(&0x8),
                "the server reads the client's Close acknowledgement before it lets go"
            );
            Ok(served)
        }
    }

    #[tokio::test]
    async fn a_closed_attachment_still_closes_an_upgraded_websocket_with_a_handshake()
    -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let port = attachment.transport();
        attachment.close().await;
        let (client, upgraded) = tokio::io::duplex(1 << 16);
        let server_read = Arc::default();
        let upgraded = Recorded {
            inner: upgraded,
            read: Arc::clone(&server_read),
        };
        let admitting = attachment.clone();
        let admitted = tokio::spawn(async move { admitting.admit_websocket(upgraded).await });
        let client = super::super::websocket::Io::new_for_tests(
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
        );
        let served = HeldRpc {
            client,
            server_read,
            admitted,
            port,
        }
        .closes_with_a_handshake()
        .await?;
        assert!(served.is_err(), "a closed attachment refuses the socket");
        Ok(())
    }

    #[tokio::test]
    async fn an_unreadable_hello_still_closes_the_websocket_with_a_handshake() -> Result<(), Failure>
    {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let port = attachment.transport();
        port.listen(Some(scope(1)), true)?;
        let (client, upgraded) = tokio::io::duplex(1 << 16);
        let server_read = Arc::default();
        let upgraded = Recorded {
            inner: upgraded,
            read: Arc::clone(&server_read),
        };
        let admitting = attachment.clone();
        let admitted = tokio::spawn(async move { admitting.admit_websocket(upgraded).await });
        let mut client = super::super::websocket::Io::new_for_tests(
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
        );
        framing::write(&mut client, b"not a hello").await?;
        let served = HeldRpc {
            client,
            server_read,
            admitted,
            port,
        }
        .closes_with_a_handshake()
        .await?;
        assert!(
            served.is_err(),
            "the attachment refuses the unreadable Hello"
        );
        attachment.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn an_rpc_dropped_unanswered_still_closes_the_websocket_with_a_handshake()
    -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let (held, request) = held_rpc(&attachment).await?;
        drop(request);
        let served = held.closes_with_a_handshake().await?;
        assert!(
            served.is_err(),
            "the attachment reports the unanswered request"
        );
        attachment.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_closing_inbox_ends_a_held_rpc_with_a_websocket_handshake() -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let (held, _request) = held_rpc(&attachment).await?;
        held.port.close().await;
        let served = held.closes_with_a_handshake().await?;
        served?;
        attachment.close().await;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_rpc_past_its_deadline_ends_with_a_websocket_handshake() -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let (held, _request) = held_rpc(&attachment).await?;
        let served = held.closes_with_a_handshake().await?;
        assert!(
            served.is_err_and(|error| error.is::<rocky_platform::time::error::Elapsed>()),
            "the attachment reports the deadline"
        );
        attachment.close().await;
        Ok(())
    }

    const HANG_GUARD: Duration = Duration::from_secs(3600);

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_never_acknowledges_close_still_gets_its_reply_and_frees_the_slot()
    -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let (mut held, request) = held_rpc(&attachment).await?;
        tokio::time::timeout(HANG_GUARD, request.respond(b"linked".to_vec()))
            .await
            .map_err(|_| "the reply waited on the Close acknowledgement")??;
        tokio::time::timeout(HANG_GUARD, &mut held.admitted)
            .await
            .map_err(|_| "a peer that never acknowledges Close held the RPC slot")???;
        assert_eq!(attachment.0.rpc.available_permits(), RPC_REQUESTS);
        assert_eq!(framing::read(&mut held.client).await?, b"linked");
        attachment.close().await;
        Ok(())
    }

    async fn admission_with_a_peer_that_stops_reading(
        hello_scope: Scope,
    ) -> Result<Result<(), Failure>, Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let port = attachment.transport();
        port.listen(Some(scope(1)), true)?;
        let (client, upgraded) = tokio::io::duplex(16);
        let admitting = attachment.clone();
        let admitted = tokio::spawn(async move { admitting.admit_websocket(upgraded).await });
        let mut client = super::super::websocket::Io::new_for_tests(
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
        );
        framing::write(
            &mut client,
            &rocky_credentials::encode(&Hello {
                version: VERSION,
                protocol: Wire::Rpc,
                scope: Some(hello_scope),
            })?,
        )
        .await?;
        let admitted = tokio::time::timeout(HANG_GUARD, admitted)
            .await
            .map_err(|_| "a peer that stopped reading held its admission")??;
        assert_eq!(attachment.0.rpc.available_permits(), RPC_REQUESTS);
        drop(client);
        attachment.close().await;
        Ok(admitted)
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_reading_cannot_hold_an_rpc_admission() -> Result<(), Failure> {
        let admitted = admission_with_a_peer_that_stops_reading(scope(1)).await?;
        assert!(admitted.is_err_and(|error| error.is::<rocky_platform::time::error::Elapsed>()));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_peer_that_stops_reading_cannot_hold_its_connection() -> Result<(), Failure> {
        let admitted = admission_with_a_peer_that_stops_reading(scope(9)).await?;
        assert!(admitted.is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_of_refused_peers_beyond_the_closing_cap_is_dropped_at_once()
    -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let burst = 40;
        let closing_cap = 32;
        let mut silent_clients = Vec::new();
        let mut admissions = Vec::new();
        for _ in 0..burst {
            let (client, upgraded) = tokio::io::duplex(1 << 16);
            let admitting = attachment.clone();
            admissions.push(tokio::spawn(async move {
                admitting.admit_websocket(upgraded).await
            }));
            let mut client = super::super::websocket::Io::new_for_tests(
                WebSocketStream::from_raw_socket(client, Role::Client, None).await,
            );
            framing::write(
                &mut client,
                &rocky_credentials::encode(&Hello {
                    version: VERSION,
                    protocol: Wire::Rpc,
                    scope: Some(scope(9)),
                })?,
            )
            .await?;
            silent_clients.push(client);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        let dropped_at_once = admissions
            .iter()
            .filter(|admission| admission.is_finished())
            .count();
        assert_eq!(
            dropped_at_once,
            burst - closing_cap,
            "only the refusals beyond the closing cap skip the close grace"
        );
        drop(silent_clients);
        for admission in admissions {
            assert!(admission.await?.is_err());
        }
        attachment.close().await;
        Ok(())
    }

    async fn pair() -> (
        WebSocketStream<tokio::io::DuplexStream>,
        super::super::websocket::Io<tokio::io::DuplexStream>,
    ) {
        let (client, server) = tokio::io::duplex(1 << 20);
        let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        (client, crate::websocket::stream(server).await)
    }

    #[tokio::test]
    async fn a_received_close_is_answered_before_eof() -> Result<(), Failure> {
        use futures_util::{SinkExt, StreamExt};
        let (mut client, mut server) = pair().await;
        client.send(Message::Close(None)).await?;
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await?;
        assert!(rest.is_empty());
        drop(server);
        assert!(matches!(client.next().await, Some(Ok(Message::Close(_)))));
        Ok(())
    }

    #[tokio::test]
    async fn an_oversized_message_is_refused_before_admission() -> Result<(), Failure> {
        use futures_util::SinkExt;
        let (mut client, mut server) = pair().await;
        client
            .send(Message::Binary(vec![0; 200_000].into()))
            .await?;
        let mut byte = [0; 1];
        assert!(server.read(&mut byte).await.is_err());
        Ok(())
    }

    struct PrivateCa {
        root: Vec<u8>,
        server: Arc<rustls::ServerConfig>,
    }

    #[expect(
        deprecated,
        reason = "The test server uses the same ring provider as the client"
    )]
    fn private_ca() -> Result<PrivateCa, Failure> {
        let mut authority = rcgen::CertificateParams::new(Vec::<String>::new())?;
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority =
            rcgen::CertifiedIssuer::self_signed(authority, rcgen::KeyPair::generate()?)?;
        let key = rcgen::KeyPair::generate()?;
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?
            .signed_by(&key, &authority)?;
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )?;
        Ok(PrivateCa {
            root: authority.der().to_vec(),
            server: Arc::new(server),
        })
    }

    async fn serve_wss(attachment: &Attachment, ca: &PrivateCa) -> Result<String, Failure> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let route = format!("wss://localhost:{}", listener.local_addr()?.port());
        let acceptor = tokio_rustls::TlsAcceptor::from(ca.server.clone());
        let shared = attachment.0.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    let tls = acceptor.accept(tcp).await?;
                    let socket = tokio_tungstenite::accept_async(tls).await?;
                    platform::admit(shared, super::super::websocket::Io::new_for_tests(socket))
                        .await
                });
            }
        });
        Ok(route)
    }

    #[tokio::test]
    async fn root_certificates_let_wss_trust_a_private_ca() -> Result<(), Failure> {
        let ca = private_ca()?;
        let server = Attachment::external("wss://localhost");
        let port = server.transport();
        port.listen(Some(scope(1)), true)?;
        let route = serve_wss(&server, &ca).await?;

        let public_roots_only = dialer().await?;
        assert!(
            public_roots_only
                .request(std::slice::from_ref(&route), scope(1), b"ping")
                .await
                .is_err(),
            "a certificate from a private CA passed the public web roots"
        );

        let answer = tokio::spawn(answer_once(port.clone()));
        let trusting = Options::dialer()
            .root_certificates([ca.root.clone()])
            .start()
            .await?
            .transport();
        assert_eq!(
            trusting.request(&[route], scope(1), b"ping").await?,
            b"gnip"
        );
        answer.await??;
        server.close().await;
        Ok(())
    }

    async fn trusting(ca: &PrivateCa) -> Result<Arc<dyn Transport>, Failure> {
        Ok(Options::dialer()
            .root_certificates([ca.root.clone()])
            .start()
            .await?
            .transport())
    }

    #[tokio::test]
    async fn a_link_stream_its_acceptor_drops_still_closes_the_websocket_with_a_handshake()
    -> Result<(), Failure> {
        let attachment = Attachment::external("wss://prism.example/rocky");
        let port = attachment.transport();
        port.listen(Some(scope(1)), true)?;
        let (client, upgraded) = tokio::io::duplex(1 << 16);
        let admitting = attachment.clone();
        let admitted = tokio::spawn(async move { admitting.admit_websocket(upgraded).await });
        let mut client = super::super::websocket::Io::new_for_tests(
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
        );
        framing::write(
            &mut client,
            &rocky_credentials::encode(&Hello {
                version: VERSION,
                protocol: Wire::Link,
                scope: Some(scope(1)),
            })?,
        )
        .await?;
        admitted.await??;
        let Some(Incoming::Stream(Protocol::Link, inbound)) = port.accept().await else {
            return Err("expected a link stream".into());
        };
        drop(inbound);
        let reply: Accepted = rocky_credentials::decode_bounded(
            &framing::read_bounded(&mut client, MAX_HEADER).await?,
            MAX_HEADER,
        )?;
        assert_eq!(reply.result, Ok(()));
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.map_err(|error| {
            format!("a dropped link stream closes with a handshake instead of a reset: {error}")
        })?;
        assert!(rest.is_empty());
        attachment.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_wss_session_its_dialer_drops_still_closes_with_a_handshake() -> Result<(), Failure> {
        let ca = private_ca()?;
        let server = Attachment::external("wss://localhost");
        let port = server.transport();
        port.listen(Some(scope(1)), true)?;
        let route = serve_wss(&server, &ca).await?;
        let mut session = trusting(&ca).await?.session(&[route], scope(1)).await?;
        session.flush().await?;
        let Some(Incoming::Stream(Protocol::Link, mut inbound)) = port.accept().await else {
            return Err("expected a link stream".into());
        };
        drop(session);
        let mut rest = Vec::new();
        inbound.read_to_end(&mut rest).await.map_err(|error| {
            format!("a dropped session closes with a handshake instead of a reset: {error}")
        })?;
        assert!(rest.is_empty());
        server.close().await;
        Ok(())
    }

    async fn serve_one_recorded_wss(
        attachment: &Attachment,
        ca: &PrivateCa,
    ) -> Result<
        (
            String,
            Arc<std::sync::Mutex<Vec<u8>>>,
            tokio::task::JoinHandle<Result<(), Failure>>,
        ),
        Failure,
    > {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let route = format!("wss://localhost:{}", listener.local_addr()?.port());
        let acceptor = tokio_rustls::TlsAcceptor::from(ca.server.clone());
        let shared = attachment.0.clone();
        let read = Arc::<std::sync::Mutex<Vec<u8>>>::default();
        let recording = Arc::clone(&read);
        let served = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let tls = Recorded {
                inner: acceptor.accept(tcp).await?,
                read: Arc::clone(&recording),
            };
            let socket = tokio_tungstenite::accept_async(tls).await?;
            recording
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            platform::admit(shared, super::super::websocket::Io::new_for_tests(socket)).await
        });
        Ok((route, read, served))
    }

    #[tokio::test]
    async fn a_wss_rpc_its_caller_abandons_still_closes_with_a_handshake() -> Result<(), Failure> {
        let ca = private_ca()?;
        let server = Attachment::external("wss://localhost");
        let port = server.transport();
        port.listen(Some(scope(1)), true)?;
        let (route, server_read, served) = serve_one_recorded_wss(&server, &ca).await?;
        let caller = trusting(&ca).await?;
        let calling =
            tokio::spawn(async move { caller.request(&[route], scope(1), b"ping").await });
        let Some(Incoming::Request(request)) = port.accept().await else {
            return Err("expected a request".into());
        };
        calling.abort();
        assert!(calling.await.is_err_and(|ended| ended.is_cancelled()));
        let _ = request.respond(b"too late".to_vec()).await;
        let _ = served.await?;
        let read = server_read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(
            client_opcodes(&read).last(),
            Some(&0x8),
            "a caller that gives up on its RPC sends a Close instead of resetting"
        );
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_root_certificate_that_does_not_parse_fails_start() {
        let started = Options::dialer()
            .root_certificates([b"not a certificate".to_vec()])
            .start()
            .await;
        assert!(started.is_err(), "garbage was trusted as a root");
    }

    #[test]
    fn the_accept_key_matches_rfc_6455() {
        assert_eq!(
            websocket_accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
