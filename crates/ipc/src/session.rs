//! The two ends of a session as state machines, without I/O: feed them frame payloads, send what
//! they return.
//!
//! ```text
//! client                                   server (app)
//!   hello {versions, nonce_c}       ──▶
//!                                   ◀──    welcome {v, nonce_s}
//!   ── first time only ──
//!   associate {key, name}           ──▶    [AskUser: dialog with the pairing code]
//!                                   ◀──    associated {id}      (or error denied)
//!   ── every time ──
//!   open {id, proof_c}              ──▶    [checks proof_c with the stored key]
//!                                   ◀──    opened {proof_s}     (or error not_associated / auth_failed)
//!   sealed {seq, data}              ◀─▶    sealed {seq, data}
//! ```
//!
//! Any protocol violation ends the session: the side that sees it sends one `error` envelope
//! and closes the connection. The only errors that keep the session open are the answers to
//! well-formed requests (`locked`, `not_found`, `unknown_type`, ...), sent as sealed `error`
//! responses.

use zeroize::Zeroizing;

use crate::crypto::{self, Direction, Nonce, PairingId, PairingKey, SessionKeys, pairing_code};
use crate::json::MAX_SAFE_INTEGER;
use crate::message::{Event, Inbound, Request, RequestId, Response};
use crate::wire::Envelope;
use crate::{Error, ErrorCode, MAX_PLAINTEXT_LEN, Result, SUPPORTED_VERSIONS};

/// Where the app keeps the approved browsers (step 5.4 decides where).
pub trait PairingStore {
    /// The key of pairing `id`, if it exists.
    fn key(&self, id: &PairingId) -> Option<PairingKey>;
}

impl<F: Fn(&PairingId) -> Option<PairingKey>> PairingStore for F {
    fn key(&self, id: &PairingId) -> Option<PairingKey> {
        self(id)
    }
}

/// What the app must show in the approval dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssociationRequest {
    /// Name the extension gave (`Firefox`).
    pub name: String,
    /// Browser from `hello`.
    pub browser: String,
    /// Confirmation code, also shown by the extension (`1234 5678`).
    pub code: String,
}

/// An approved pairing, for the app to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPairing {
    /// Id chosen by the app.
    pub id: PairingId,
    /// Key chosen by the extension.
    pub key: PairingKey,
    /// Name from `associate`.
    pub name: String,
    /// Browser from `hello`.
    pub browser: String,
    /// Browser version from `hello` (empty when omitted).
    pub browser_version: String,
}

/// What the app does after [`ServerSession::handle`].
#[derive(Debug)]
pub enum ServerAction {
    /// Send this frame payload.
    Send(Zeroizing<Vec<u8>>),
    /// Send this frame payload (an `error` envelope), then close the connection.
    Close(Zeroizing<Vec<u8>>),
    /// The client ended the session with this error; close the connection.
    Ended(ErrorCode),
    /// Ask the user to approve the browser, then call [`ServerSession::approve`] or
    /// [`ServerSession::deny`].
    AskUser(AssociationRequest),
    /// Answer this request with [`ServerSession::respond`].
    Request {
        /// The id to answer.
        id: RequestId,
        /// The request.
        request: Request,
    },
}

enum ServerState {
    AwaitHello,
    AwaitAuth {
        client_nonce: Nonce,
    },
    AwaitApproval {
        client_nonce: Nonce,
        key: PairingKey,
        name: String,
    },
    Open {
        keys: Box<SessionKeys>,
        recv: u64,
        send: u64,
    },
    Closed,
}

/// The app's end of one connection.
pub struct ServerSession {
    app: String,
    nonce: Nonce,
    version: u32,
    browser: String,
    browser_version: String,
    pairing_id: Option<PairingId>,
    state: ServerState,
}

fn highest_supported() -> u32 {
    SUPPORTED_VERSIONS.iter().copied().max().unwrap_or(1)
}

impl ServerSession {
    /// A session for a new connection, with a fresh random nonce. `app` is the app version
    /// sent in `welcome`.
    pub fn new(app: &str) -> Result<Self> {
        Ok(Self::with_nonce(app, crypto::random_nonce()?))
    }

    /// Like [`ServerSession::new`] with a given nonce (tests only: a nonce must never repeat).
    pub fn with_nonce(app: &str, nonce: Nonce) -> Self {
        Self {
            app: app.to_owned(),
            nonce,
            version: highest_supported(),
            browser: String::new(),
            browser_version: String::new(),
            pairing_id: None,
            state: ServerState::AwaitHello,
        }
    }

    /// True once `opened` was sent: requests may arrive.
    pub fn is_open(&self) -> bool {
        matches!(self.state, ServerState::Open { .. })
    }

    /// The negotiated version (before `hello`, the highest supported).
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The browser named in `hello`.
    pub fn browser(&self) -> &str {
        &self.browser
    }

    /// The browser version reported in `hello` (empty when omitted).
    pub fn browser_version(&self) -> &str {
        &self.browser_version
    }

    /// The pairing id that opened this session, if open.
    pub fn pairing_id(&self) -> Option<PairingId> {
        self.pairing_id
    }

    fn fail(&mut self, code: ErrorCode) -> ServerAction {
        self.state = ServerState::Closed;
        let versions = if code == ErrorCode::UnsupportedVersion {
            SUPPORTED_VERSIONS.to_vec()
        } else {
            Vec::new()
        };
        ServerAction::Close(Envelope::Error { code, versions }.encode(self.version))
    }

    /// Handles one frame payload from the client.
    pub fn handle(&mut self, payload: &[u8], store: &dyn PairingStore) -> ServerAction {
        if matches!(self.state, ServerState::Closed) {
            return self.fail(ErrorCode::UnexpectedMessage);
        }
        let (v, envelope) = match Envelope::decode(payload) {
            Ok(decoded) => decoded,
            Err(e) => return self.fail(e.code()),
        };
        if let Envelope::Error { code, .. } = envelope {
            self.state = ServerState::Closed;
            return ServerAction::Ended(code);
        }
        let state = std::mem::replace(&mut self.state, ServerState::Closed);
        match (state, envelope) {
            (
                ServerState::AwaitHello,
                Envelope::Hello {
                    versions,
                    browser,
                    browser_version,
                    nonce,
                    ..
                },
            ) => {
                let Some(version) = versions
                    .iter()
                    .copied()
                    .filter(|v| SUPPORTED_VERSIONS.contains(v))
                    .max()
                else {
                    return self.fail(ErrorCode::UnsupportedVersion);
                };
                self.version = version;
                self.browser = browser;
                self.browser_version = browser_version;
                self.state = ServerState::AwaitAuth {
                    client_nonce: nonce,
                };
                ServerAction::Send(
                    Envelope::Welcome {
                        app: self.app.clone(),
                        nonce: self.nonce,
                    }
                    .encode(version),
                )
            }
            (_, Envelope::Hello { .. }) => self.fail(ErrorCode::UnexpectedMessage),
            _ if v != Some(self.version) => self.fail(ErrorCode::UnsupportedVersion),
            (ServerState::AwaitAuth { client_nonce }, Envelope::Associate { key, name }) => {
                let code = pairing_code(&key, &client_nonce, &self.nonce);
                let request = AssociationRequest {
                    name: name.clone(),
                    browser: self.browser.clone(),
                    code,
                };
                self.state = ServerState::AwaitApproval {
                    client_nonce,
                    key,
                    name,
                };
                ServerAction::AskUser(request)
            }
            (ServerState::AwaitAuth { client_nonce }, Envelope::Open { id, proof }) => {
                let Some(key) = store.key(&id) else {
                    return self.fail(ErrorCode::NotAssociated);
                };
                let keys = SessionKeys::derive(&key, self.version, &client_nonce, &self.nonce, &id);
                if !keys.verify_proof(Direction::ClientToServer, &proof) {
                    return self.fail(ErrorCode::AuthFailed);
                }
                let reply = Envelope::Opened {
                    proof: keys.server_proof(),
                }
                .encode(self.version);
                self.pairing_id = Some(id);
                self.state = ServerState::Open {
                    keys: Box::new(keys),
                    recv: 0,
                    send: 0,
                };
                ServerAction::Send(reply)
            }
            (ServerState::Open { keys, recv, send }, Envelope::Sealed { seq, data }) => {
                if seq != recv {
                    return self.fail(ErrorCode::BadSequence);
                }
                let plain = match keys.open(Direction::ClientToServer, seq, &data) {
                    Ok(plain) => plain,
                    Err(e) => return self.fail(e.code()),
                };
                self.state = ServerState::Open {
                    keys,
                    recv: recv + 1,
                    send,
                };
                match Request::decode(&plain) {
                    Err(e) => self.fail(e.code()),
                    Ok((id, Ok(request))) => ServerAction::Request { id, request },
                    Ok((id, Err(e))) => match self.respond(id, &Response::Error(e.code())) {
                        Ok(frame) => ServerAction::Send(frame),
                        Err(e) => self.fail(e.code()),
                    },
                }
            }
            // Anything else here: a request before `opened`, a message while the dialog is
            // open, `open` twice, a server-only envelope.
            (ServerState::AwaitAuth { .. }, Envelope::Sealed { .. }) => {
                self.fail(ErrorCode::NotAssociated)
            }
            _ => self.fail(ErrorCode::UnexpectedMessage),
        }
    }

    /// The user approved the browser: returns the pairing to store and the `associated` frame.
    /// The client then sends `open` on the same connection.
    pub fn approve(&mut self) -> Result<(NewPairing, Zeroizing<Vec<u8>>)> {
        let ServerState::AwaitApproval {
            client_nonce,
            key,
            name,
        } = std::mem::replace(&mut self.state, ServerState::Closed)
        else {
            return Err(Error::Closed);
        };
        let id = PairingId::generate()?;
        self.state = ServerState::AwaitAuth { client_nonce };
        let frame = Envelope::Associated { id }.encode(self.version);
        Ok((
            NewPairing {
                id,
                key,
                name,
                browser: self.browser.clone(),
                browser_version: self.browser_version.clone(),
            },
            frame,
        ))
    }

    /// The user refused: the `error denied` frame to send before closing.
    pub fn deny(&mut self) -> Zeroizing<Vec<u8>> {
        self.state = ServerState::Closed;
        Envelope::Error {
            code: ErrorCode::Denied,
            versions: Vec::new(),
        }
        .encode(self.version)
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let ServerState::Open { keys, send, .. } = &mut self.state else {
            return Err(Error::Closed);
        };
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::Protocol(ErrorCode::TooLarge, "message too large"));
        }
        if *send > MAX_SAFE_INTEGER {
            return Err(Error::Closed);
        }
        let seq = *send;
        let data = keys.seal(Direction::ServerToClient, seq, plaintext);
        *send += 1;
        Ok(Envelope::Sealed { seq, data }.encode(self.version))
    }

    /// The sealed frame answering request `id`. Fails with `too_large` when the response does
    /// not fit in [`MAX_PLAINTEXT_LEN`] (the app then answers with fewer logins, or an error);
    /// nothing is consumed in that case.
    pub fn respond(&mut self, id: RequestId, response: &Response) -> Result<Zeroizing<Vec<u8>>> {
        self.seal(&response.encode(id))
    }

    /// The sealed frame of an event.
    pub fn event(&mut self, event: Event) -> Result<Zeroizing<Vec<u8>>> {
        self.seal(&event.encode())
    }
}

enum ClientState {
    AwaitWelcome,
    Ready {
        server_nonce: Nonce,
    },
    AwaitAssociated {
        server_nonce: Nonce,
    },
    AwaitOpened {
        keys: Box<SessionKeys>,
    },
    Open {
        keys: Box<SessionKeys>,
        recv: u64,
        send: u64,
    },
    Closed,
}

/// The extension's end, in Rust: the reference for the TypeScript client and the driver of the
/// tests (here and in the steps that build the pipe server and `nm-host`).
pub struct ClientSession {
    nonce: Nonce,
    version: u32,
    versions: Vec<u32>,
    state: ClientState,
    next_id: RequestId,
}

fn remote_or(code: ErrorCode, envelope: Envelope) -> Error {
    match envelope {
        Envelope::Error { code, .. } => Error::Remote(code),
        _ => Error::Protocol(code, "unexpected envelope"),
    }
}

impl ClientSession {
    /// A client speaking every supported version; returns the `hello` frame too.
    pub fn new(browser: &str, extension: &str) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        Ok(Self::with(
            SUPPORTED_VERSIONS.to_vec(),
            browser,
            extension,
            crypto::random_nonce()?,
        ))
    }

    /// A client with a chosen version list and nonce (tests).
    pub fn with(
        versions: Vec<u32>,
        browser: &str,
        extension: &str,
        nonce: Nonce,
    ) -> (Self, Zeroizing<Vec<u8>>) {
        Self::with_browser_version(versions, browser, "", extension, nonce)
    }

    /// A client with a chosen version list, browser version and nonce.
    pub fn with_browser_version(
        versions: Vec<u32>,
        browser: &str,
        browser_version: &str,
        extension: &str,
        nonce: Nonce,
    ) -> (Self, Zeroizing<Vec<u8>>) {
        let hello = Envelope::Hello {
            versions: versions.clone(),
            browser: browser.to_owned(),
            browser_version: browser_version.to_owned(),
            extension: extension.to_owned(),
            nonce,
        }
        .encode(0);
        let client = Self {
            nonce,
            version: 0,
            versions,
            state: ClientState::AwaitWelcome,
            next_id: 1,
        };
        (client, hello)
    }

    /// The negotiated version (0 before `welcome`).
    pub fn version(&self) -> u32 {
        self.version
    }

    fn decode(&mut self, payload: &[u8]) -> Result<Envelope> {
        let decoded = Envelope::decode(payload);
        match decoded {
            Ok((Some(v), envelope)) if self.version == 0 || v == self.version => Ok(envelope),
            Ok((Some(_), Envelope::Error { code, .. })) => {
                self.state = ClientState::Closed;
                Err(Error::Remote(code))
            }
            Ok(_) => {
                self.state = ClientState::Closed;
                Err(Error::Protocol(ErrorCode::UnsupportedVersion, "wrong v"))
            }
            Err(e) => {
                self.state = ClientState::Closed;
                Err(e)
            }
        }
    }

    /// Handles `welcome`.
    pub fn on_welcome(&mut self, payload: &[u8]) -> Result<()> {
        let (v, envelope) = Envelope::decode(payload)?;
        match (&self.state, envelope) {
            (ClientState::AwaitWelcome, Envelope::Welcome { nonce, .. }) => {
                let v = v.unwrap_or(0);
                if !self.versions.contains(&v) {
                    self.state = ClientState::Closed;
                    return Err(Error::Protocol(ErrorCode::UnsupportedVersion, "welcome v"));
                }
                self.version = v;
                self.state = ClientState::Ready {
                    server_nonce: nonce,
                };
                Ok(())
            }
            (_, other) => {
                self.state = ClientState::Closed;
                Err(remote_or(ErrorCode::UnexpectedMessage, other))
            }
        }
    }

    /// Starts an association with a new key. Returns the confirmation code to show the user
    /// and the `associate` frame.
    pub fn associate(
        &mut self,
        key: &PairingKey,
        name: &str,
    ) -> Result<(String, Zeroizing<Vec<u8>>)> {
        let ClientState::Ready { server_nonce } = self.state else {
            return Err(Error::Closed);
        };
        let code = pairing_code(key, &self.nonce, &server_nonce);
        self.state = ClientState::AwaitAssociated { server_nonce };
        let frame = Envelope::Associate {
            key: key.clone(),
            name: name.to_owned(),
        }
        .encode(self.version);
        Ok((code, frame))
    }

    /// Handles `associated`: returns the id to store with the key.
    pub fn on_associated(&mut self, payload: &[u8]) -> Result<PairingId> {
        let envelope = self.decode(payload)?;
        match (&self.state, envelope) {
            (ClientState::AwaitAssociated { server_nonce }, Envelope::Associated { id }) => {
                self.state = ClientState::Ready {
                    server_nonce: *server_nonce,
                };
                Ok(id)
            }
            (_, other) => {
                self.state = ClientState::Closed;
                Err(remote_or(ErrorCode::UnexpectedMessage, other))
            }
        }
    }

    /// The `open` frame for an existing pairing.
    pub fn open(&mut self, id: &PairingId, key: &PairingKey) -> Result<Zeroizing<Vec<u8>>> {
        let ClientState::Ready { server_nonce } = self.state else {
            return Err(Error::Closed);
        };
        let keys = SessionKeys::derive(key, self.version, &self.nonce, &server_nonce, id);
        let frame = Envelope::Open {
            id: *id,
            proof: keys.client_proof(),
        }
        .encode(self.version);
        self.state = ClientState::AwaitOpened {
            keys: Box::new(keys),
        };
        Ok(frame)
    }

    /// Handles `opened`: checks the server's proof (the app knows the key too).
    pub fn on_opened(&mut self, payload: &[u8]) -> Result<()> {
        let envelope = self.decode(payload)?;
        match (
            std::mem::replace(&mut self.state, ClientState::Closed),
            envelope,
        ) {
            (ClientState::AwaitOpened { keys }, Envelope::Opened { proof }) => {
                if !keys.verify_proof(Direction::ServerToClient, &proof) {
                    return Err(Error::Protocol(ErrorCode::AuthFailed, "server proof"));
                }
                self.state = ClientState::Open {
                    keys,
                    recv: 0,
                    send: 0,
                };
                Ok(())
            }
            (_, other) => Err(remote_or(ErrorCode::UnexpectedMessage, other)),
        }
    }

    /// True once `opened` was checked.
    pub fn is_open(&self) -> bool {
        matches!(self.state, ClientState::Open { .. })
    }

    /// A sealed request; returns its id and the frame.
    pub fn request(&mut self, request: &Request) -> Result<(RequestId, Zeroizing<Vec<u8>>)> {
        let id = self.next_id;
        let frame = self.seal_plain(&request.encode(id))?;
        self.next_id += 1;
        Ok((id, frame))
    }

    /// Seals arbitrary plaintext as the next client message (tests of malformed requests).
    pub fn seal_plain(&mut self, plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let ClientState::Open { keys, send, .. } = &mut self.state else {
            return Err(Error::Closed);
        };
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::Protocol(ErrorCode::TooLarge, "message too large"));
        }
        let seq = *send;
        let data = keys.seal(Direction::ClientToServer, seq, plaintext);
        *send += 1;
        Ok(Envelope::Sealed { seq, data }.encode(self.version))
    }

    /// Handles a sealed frame from the app.
    pub fn receive(&mut self, payload: &[u8]) -> Result<Inbound> {
        let envelope = self.decode(payload)?;
        let ClientState::Open { keys, recv, .. } = &mut self.state else {
            return Err(Error::Closed);
        };
        let Envelope::Sealed { seq, data } = envelope else {
            let e = remote_or(ErrorCode::UnexpectedMessage, envelope);
            self.state = ClientState::Closed;
            return Err(e);
        };
        if seq != *recv {
            self.state = ClientState::Closed;
            return Err(Error::Protocol(ErrorCode::BadSequence, "server seq"));
        }
        let plain = match keys.open(Direction::ServerToClient, seq, &data) {
            Ok(plain) => plain,
            Err(e) => {
                self.state = ClientState::Closed;
                return Err(e);
            }
        };
        *recv += 1;
        Inbound::decode(&plain)
    }
}
