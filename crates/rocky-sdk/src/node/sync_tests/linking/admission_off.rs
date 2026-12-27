use super::*;

#[tokio::test]
async fn off_stops_an_unregistered_inbound_history_before_its_first_page() -> Result<(), Failure> {
    stop_admission(false).await
}

#[tokio::test]
async fn off_stops_an_unregistered_outbound_history_before_its_first_page() -> Result<(), Failure> {
    stop_admission(true).await
}

async fn stop_admission(outbound: bool) -> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(async {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let owner = Owner::create(root.path(), &hub).await?;
        let a = running(&owner.hosted)?;
        let scope = a.domain().scope;
        let config = configuration(&root.path().join("b"), &hub, "b")?.identity(Arc::new(crate::IdentityKey::generate()));
        let invitation = owner.hosted.database.invite(crate::Invite::new(crate::Access::Full)).await?;
        let receiver = Database::host(&config, Install::Invited { code: invitation.code.clone() }, Arc::default()).await?;
        receiver.database.first_pull_result().await?;
        let b = running(&receiver)?;
        owner.hosted.database.add_peer(&receiver.database.contact().await?.uri).await?;
        let source_key = Settings::node_key(&a.vault)?.public_key();
        b.current().ok_or("receiver")?.live.wait_empty().await;
        let tip = b.replica.followed_tip().await;
        let held = crate::tip_schemas::statement_ids(&b.replica.tip_graph(scope).await?)?;
        a.seal_followed(scope).await?;
        let target = a.replica.followed_tip().await;
        assert_ne!(tip, target);
        let signer = a.hold_chain(a.tip_signer(scope).await?, scope).await?;
        let statements = (0..1600).map(|i| Node::bookmark_move(&signer, scope, &format!("advance-{i}"), None, Some(target))).collect::<Result<Vec<_>, _>>()?;
        drop(signer);
        a.replica.publish_tip_statements(&statements).await?;
        let (dialer, answerer) = if outbound { (&b, &a) } else { (&a, &b) };
        let (peer, contact) = super::super::listing::contact_of(dialer, answerer).await?;
        let accepting = answerer.current().ok_or("acceptor")?;
        let caller = dialer.clone();
        let mut written = hub.written();
        let gate = *written.borrow() + 8192;
        hub.hold_cut.store(true, Ordering::SeqCst);
        hub.cut_after(Some(8192));
        let mut admission = tokio::task::spawn_local(async move {
            let service = caller.current().ok_or("caller")?;
            caller.request_link(&*service.transport, peer, &contact, false).await.map(drop)
        });
        tokio::select! {
            result = &mut admission => return Err(format!("admission ended before the gate: {result:?}").into()),
            ready = written.wait_for(|bytes| *bytes >= gate) => drop(ready?),
        }
        assert!(accepting.live_handshakes.available_permits() < INBOUND);
        assert!(!b.current().ok_or("receiver")?.live.registered(source_key));
        receiver.database.set_sync(SyncMode::Off).await?;
        let at_off = b.replica.followed_tip().await;
        hub.hold_cut.store(false, Ordering::SeqCst);
        hub.cut_after(Some(800 * 1024));
        assert!(admission.await?.is_err());
        let completed = accepting.live_handshakes.clone().acquire_many_owned(INBOUND as u32).await?;
        drop(completed);
        hub.cut_after(None);
        assert_eq!(at_off, tip);
        drop((a,b,accepting));
        receiver.database.close().await?;
        owner.hosted.database.close().await?;
        let reopened = Database::host(&config, Install::Installed, Arc::default()).await?;
        let b = running(&reopened)?;
        assert_eq!(b.replica.followed_tip().await, tip, "admission advanced the tip after Off returned");
        assert_eq!(crate::tip_schemas::statement_ids(&b.replica.tip_graph(scope).await?)?, held);
        drop(b);
        reopened.database.close().await?;
        Ok(())
    }).await
}
