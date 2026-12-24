use super::{link::Greeting, *};
use rocky_core::NodeId;
use rocky_credentials::DiscoverySecret;
use std::{future::Future, pin::Pin};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactHint {
    pub node: PublicKey,
    pub routes: Vec<String>,
    pub trusted: bool,
}
impl ContactHint {
    pub fn validate(&self) -> Result<(), Error> {
        if self.routes.len() > 4
            || self
                .routes
                .iter()
                .any(|route| route.len() > 2048 || rocky_core::net::scheme(route).is_none())
        {
            return Err(denied("invalid contact routes"));
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub enum ContactRequest {
    Handover {
        contacts: Vec<ContactHint>,
    },
    Request {
        node: NodeId,
    },
    Discovery {
        root: Option<Box<DiscoverySecret>>,
        values: Vec<DiscoverySecret>,
        #[serde(with = "rocky_core::byte_arrays::one")]
        after: Option<rocky_core::Commitment>,
    },
}
#[derive(Clone, Serialize, Deserialize)]
pub enum ContactResponse {
    Handover {
        contacts: Vec<ContactHint>,
    },
    Contact {
        contact: Option<ContactHint>,
    },
    Discovery {
        root: Option<Box<DiscoverySecret>>,
        values: Vec<DiscoverySecret>,
        #[serde(with = "rocky_core::byte_arrays::one")]
        next: Option<rocky_core::Commitment>,
    },
}
#[derive(Serialize, Deserialize)]
enum Payload {
    Request(ContactRequest),
    Response(ContactResponse),
}
#[derive(Serialize, Deserialize)]
pub(super) struct ContactMessage(#[serde(with = "serde_bytes")] Vec<u8>);
pub type ContactFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ContactResponse, Error>> + Send + 'a>>;
pub trait ContactHandler: Send + Sync {
    fn answer(&self, peer: PublicKey, request: ContactRequest) -> ContactFuture<'_>;
}
fn validate_handover(contacts: &[ContactHint]) -> Result<(), Error> {
    if contacts.len() > 16 {
        return Err(denied("contact handover limit"));
    }
    contacts.iter().try_for_each(ContactHint::validate)
}
fn validate(request: &ContactRequest) -> Result<(), Error> {
    match request {
        ContactRequest::Handover { contacts } => validate_handover(contacts)?,
        ContactRequest::Discovery { root, values, .. }
            if values.len() > 32
                || root.as_ref().is_some_and(|root| root.statement.is_some())
                || values.iter().any(|value| value.statement.is_none()) =>
        {
            return Err(denied("discovery exchange limit"));
        }
        _ => {}
    }
    Ok(())
}
fn handover_count(payload: &Payload) -> usize {
    match payload {
        Payload::Request(ContactRequest::Handover { contacts })
        | Payload::Response(ContactResponse::Handover { contacts }) => contacts.len(),
        _ => 0,
    }
}
impl NativeSession {
    async fn send_contact(&mut self, payload: Payload) -> Result<(), Error> {
        let count = handover_count(&payload);
        if self.contact_handed + count > 16 {
            return Err(denied("contact handover limit"));
        }
        self.contact_handed += count;
        let sealed = self.seal_contacts(&payload)?;
        self.send(Message::Contacts(sealed)).await
    }
    fn seal_contacts(&self, payload: &impl Serialize) -> Result<ContactMessage, Error> {
        rocky_credentials::seal_discovery(self.contact_key, &encode(payload)?)
            .map(ContactMessage)
            .map_err(credential)
    }
    fn unseal_contacts<T: serde::de::DeserializeOwned + Serialize>(
        &self,
        message: &ContactMessage,
    ) -> Result<T, Error> {
        let bytes =
            rocky_credentials::open_discovery(self.contact_key, &message.0).map_err(credential)?;
        decode(&bytes)
    }
    pub(super) async fn send_greeting(&mut self, greeting: &Greeting) -> Result<(), Error> {
        validate_handover(&greeting.contacts)?;
        let sealed = self.seal_contacts(greeting)?;
        self.send(Message::Ready(sealed)).await
    }
    pub(super) async fn receive_greeting(&mut self) -> Result<Greeting, Error> {
        let Message::Ready(sealed) = self.answered().await? else {
            return Err(denied("link ready response"));
        };
        let greeting: Greeting = self.unseal_contacts(&sealed)?;
        validate_handover(&greeting.contacts)?;
        Ok(greeting)
    }
    fn open_contact(&mut self, message: ContactMessage) -> Result<Payload, Error> {
        let payload = self.unseal_contacts(&message)?;
        let count = handover_count(&payload);
        if self.contact_received + count > 16 {
            return Err(denied("contact handover limit"));
        }
        self.contact_received += count;
        Ok(payload)
    }

    pub async fn exchange_contacts(
        &mut self,
        request: ContactRequest,
    ) -> Result<ContactResponse, Error> {
        validate(&request)?;
        if matches!(request, ContactRequest::Request { .. }) {
            if self.contact_requests >= 8 {
                return Err(denied("contact request limit"));
            }
            self.contact_requests += 1;
        }
        self.send_contact(Payload::Request(request.clone())).await?;
        let Message::Contacts(message) = self.receive().await? else {
            return Err(denied("unexpected contact response"));
        };
        let Payload::Response(response) = self.open_contact(message)? else {
            return Err(denied("unexpected contact response"));
        };
        match (&request, &response) {
            (ContactRequest::Handover { .. }, ContactResponse::Handover { contacts }) => {
                validate(&ContactRequest::Handover {
                    contacts: contacts.clone(),
                })?
            }
            (ContactRequest::Discovery { .. }, ContactResponse::Discovery { root, values, .. }) => {
                validate(&ContactRequest::Discovery {
                    root: root.clone(),
                    values: values.clone(),
                    after: None,
                })?
            }
            (ContactRequest::Request { node }, ContactResponse::Contact { contact }) => {
                if let Some(contact) = contact {
                    contact.validate()?;
                    if crate::secure_node_id(contact.node) != *node {
                        return Err(denied("contact node ID mismatch"));
                    }
                }
            }
            _ => return Err(denied("unexpected contact response")),
        }
        Ok(response)
    }
    pub(super) async fn answer_contact<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        handler: &dyn ContactHandler,
        message: ContactMessage,
    ) -> Result<(), Error> {
        let Payload::Request(request) = self.open_contact(message)? else {
            return Err(denied("unexpected contact request"));
        };
        replica.admit_chain(self.peer, &self.credentials).await?;
        validate(&request)?;
        if matches!(request, ContactRequest::Request { .. }) {
            if self.contact_requests >= 8 {
                return Err(denied("contact request limit"));
            }
            self.contact_requests += 1;
        }
        let response = handler.answer(self.peer, request).await?;
        replica.admit_chain(self.peer, &self.credentials).await?;
        self.send_contact(Payload::Response(response)).await
    }
    pub async fn serve_with_contacts<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        handler: &dyn ContactHandler,
    ) -> Result<(), Error> {
        loop {
            let message = match self.answered_request().await {
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                other => other?,
            };
            match message {
                Message::Contacts(message) => {
                    self.answer_contact(replica, handler, message).await?
                }
                message => self.answer(replica, message).await?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::group_sync_measurement::fixture::Fixture;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Unknown(AtomicUsize);
    impl ContactHandler for Unknown {
        fn answer(&self, _peer: PublicKey, _request: ContactRequest) -> ContactFuture<'_> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Ok(ContactResponse::Contact { contact: None }) })
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn the_server_refuses_a_ninth_request_before_calling_the_handler() {
        let dir = rocky_platform::fs::Scratch::new().await;
        let fixture = Fixture::new(1);
        let client_key = PrivateKey::new();
        let server_key = PrivateKey::new();
        let app = fixture.app();
        let manifest = app.manifest();
        let signed =
            rocky_credentials::SignedManifest::sign(&manifest, &fixture.publisher).unwrap();
        let config = |node: &PrivateKey| {
            let user = crate::tests::identity_of(node);
            let root = rocky_credentials::Authority::owner(&fixture.publisher)
                .issue_person(
                    user.public_key(),
                    rocky_credentials::Granted {
                        grants: vec![rocky_core::ResourceGrant {
                            scope: fixture.scope("products", 0),
                            rows: rocky_core::RowSelection::All,
                            rights: [rocky_core::Right::Read].into(),
                            fields: rocky_core::FieldSelection::Only(Default::default()),
                        }],
                        partitions: vec![],
                        ..Default::default()
                    },
                    rocky_credentials::Validity {
                        issued_at: now().unwrap(),
                        lifetime: std::time::Duration::from_secs(3600),
                        clock_skew: std::time::Duration::from_secs(5),
                    },
                )
                .unwrap();
            SecureConfig {
                publisher: fixture.publisher.public_key(),
                manifest: signed.clone(),
                revocations: fixture.revocations.clone(),
                node: node.clone(),
                credentials: CredentialChain(vec![root]).complete(&user, node).unwrap(),
                keys: vec![],
            }
        };
        let client =
            EncryptedReplica::open(dir.path().join("client"), app.clone(), config(&client_key))
                .await
                .unwrap();
        let server = EncryptedReplica::open(dir.path().join("server"), app, config(&server_key))
            .await
            .unwrap();
        let client_chain = client
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .config
            .credentials
            .clone();
        let server_chain = server
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .config
            .credentials
            .clone();
        let (mut c, mut s) = super::link::testing::sessions(
            (&client, client_key, client_chain),
            (&server, server_key, server_chain),
        )
        .await
        .unwrap();
        let handler = Unknown(AtomicUsize::new(0));
        let ((), error) = tokio::join!(
            async {
                for _ in 0..8 {
                    assert!(matches!(
                        c.exchange_contacts(ContactRequest::Request {
                            node: NodeId([7; 16])
                        })
                        .await
                        .unwrap(),
                        ContactResponse::Contact { contact: None }
                    ));
                }
                c.send_contact(Payload::Request(ContactRequest::Request {
                    node: NodeId([7; 16]),
                }))
                .await
                .expect("a raw send bypasses the client's counter to reach the receiver's bound");
            },
            s.serve_with_contacts(&server, &handler)
        );
        assert!(
            error
                .unwrap_err()
                .to_string()
                .contains("contact request limit")
        );
        assert_eq!(handler.0.load(Ordering::Relaxed), 8);
    }
}
