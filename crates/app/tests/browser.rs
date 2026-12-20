//! The browser link (step 5.2; D20, D22, D23, D24): a fake transport, the reference client of
//! `aegis-ipc`, the fake GUI and databases made for the tests.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aegis_app::{Event, PairingStorage};
use aegis_ipc::ErrorCode;
use aegis_ipc::crypto::{PairingId, PairingKey};
use aegis_ipc::frame::{self, FrameDecoder};
use aegis_ipc::message::{EntryId as WireId, Event as WireEvent, Inbound, MatchQuality};
use aegis_ipc::message::{Request, Response, Secret};
use aegis_ipc::passkey::{PasskeyCreate, PasskeyGet, UserVerification};
use aegis_ipc::session::ClientSession;
use aegis_platform::VerifierAvailability;
use aegis_platform::browser::{BrowserLink, BrowserLinkEvent, ConnectionId};
use aegis_ui_api::{
    Action, AppAction, Lifecycle, MainAction, PasskeyAction, PasskeyOperation, PasskeyPrompt,
    Surface,
};
use common::{Harness, PASSWORD, standard_db};

// ---- fakes -----------------------------------------------------------------------------------

#[derive(Default)]
struct LinkState {
    /// What the app wrote, per connection, still to be read by the client.
    wire: HashMap<ConnectionId, FrameDecoder>,
    closed: Vec<ConnectionId>,
}

#[derive(Clone, Default)]
struct FakeLink(Arc<Mutex<LinkState>>);

impl FakeLink {
    fn closed(&self) -> Vec<ConnectionId> {
        self.0.lock().unwrap().closed.clone()
    }

    fn next(&self, id: ConnectionId) -> Option<Vec<u8>> {
        let mut state = self.0.lock().unwrap();
        state
            .wire
            .get_mut(&id)?
            .next_frame()
            .unwrap()
            .map(|f| f.to_vec())
    }
}

impl BrowserLink for FakeLink {
    fn send(&mut self, id: ConnectionId, bytes: &[u8]) {
        let mut state = self.0.lock().unwrap();
        state.wire.entry(id).or_default().push(bytes).unwrap();
    }

    fn close(&mut self, id: ConnectionId) {
        self.0.lock().unwrap().closed.push(id);
    }
}

#[derive(Clone, Default)]
struct FakeStorage(Arc<Mutex<Option<Vec<u8>>>>);

impl PairingStorage for FakeStorage {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn save(&self, data: &[u8]) -> std::io::Result<()> {
        *self.0.lock().unwrap() = Some(data.to_vec());
        Ok(())
    }
}

/// A browser extension talking to the app.
struct Peer<'a> {
    h: &'a Harness,
    link: FakeLink,
    id: ConnectionId,
    client: ClientSession,
}

impl<'a> Peer<'a> {
    /// Connects and says hello; the welcome is consumed.
    fn start(h: &'a Harness, link: &FakeLink, id: ConnectionId) -> Self {
        h.event(Event::Browser(BrowserLinkEvent::Connected(id)));
        let (client, hello) = ClientSession::new("firefox", "0.1.0").unwrap();
        let mut peer = Self {
            h,
            link: link.clone(),
            id,
            client,
        };
        peer.write(&hello);
        let welcome = peer.read().expect("welcome");
        peer.client.on_welcome(&welcome).unwrap();
        peer
    }

    fn write(&self, payload: &[u8]) {
        let bytes = frame::header(payload.len()).unwrap();
        let mut all = bytes.to_vec();
        all.extend_from_slice(payload);
        self.h
            .event(Event::Browser(BrowserLinkEvent::Data(self.id, all.into())));
    }

    fn read(&self) -> Option<Vec<u8>> {
        self.link.next(self.id)
    }

    /// Connects with an existing pairing and opens the session.
    fn open(
        h: &'a Harness,
        link: &FakeLink,
        id: ConnectionId,
        pid: &PairingId,
        key: &PairingKey,
    ) -> Self {
        let mut peer = Self::start(h, link, id);
        let open = peer.client.open(pid, key).unwrap();
        peer.write(&open);
        let opened = peer.read().expect("opened");
        peer.client.on_opened(&opened).unwrap();
        peer
    }

    /// Asks and returns the response.
    fn ask(&mut self, request: &Request) -> Response {
        let (id, frame) = self.client.request(request).unwrap();
        self.write(&frame);
        let reply = self.read().expect("a reply");
        match self.client.receive(&reply).unwrap() {
            Inbound::Response { id: got, response } => {
                assert_eq!(got, id);
                response
            }
            other => panic!("{other:?}"),
        }
    }

    /// The events the app sent on its own.
    fn events(&mut self) -> Vec<WireEvent> {
        let mut out = Vec::new();
        while let Some(frame) = self.read() {
            match self.client.receive(&frame).unwrap() {
                Inbound::Event(event) => out.push(event),
                other => panic!("{other:?}"),
            }
        }
        out
    }
}

fn app_with_browser() -> (Harness, FakeLink, FakeStorage) {
    let h = Harness::new();
    let link = FakeLink::default();
    let storage = FakeStorage::default();
    h.app(|app| app.attach_browser(Box::new(link.clone()), Box::new(storage.clone())));
    (h, link, storage)
}

/// Pairs a new browser, approving in the dialog. Returns the pairing.
fn pair(h: &Harness, link: &FakeLink, id: ConnectionId) -> (PairingId, PairingKey) {
    let mut peer = Peer::start(h, link, id);
    let key = PairingKey::generate().unwrap();
    let (code, associate) = peer.client.associate(&key, "Firefox").unwrap();
    peer.write(&associate);
    let dialog = h.ui.top_dialog().expect("the approval dialog");
    assert!(dialog.message.contains(&code), "{}", dialog.message);
    assert!(dialog.message.contains("Firefox"));
    assert_eq!(dialog.default_choice, None, "Enter must not approve");
    h.send(Action::Dialog {
        dialog: dialog.id,
        choice: dialog.choices[0].id,
    });
    let associated = peer.read().expect("associated");
    let pid = peer.client.on_associated(&associated).unwrap();
    (pid, key)
}

fn open_db(h: &Harness) -> std::path::PathBuf {
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    path
}

// ---- approval --------------------------------------------------------------------------------

#[test]
fn a_browser_is_approved_once_and_remembered_across_restarts() {
    let (h, link, storage) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    assert_eq!(
        h.app(|a| a.approved_browsers()),
        vec![("Firefox".to_owned(), "firefox".to_owned())]
    );
    // the file does not hold the key in the clear
    let file = storage.0.lock().unwrap().clone().expect("written");
    assert!(!file.windows(32).any(|w| w == key.as_bytes()));

    // same connection continues with open
    let mut again = Peer::open(&h, &link, 2, &pid, &key);
    assert_eq!(
        again.ask(&Request::Status),
        Response::Status { locked: false }
    );

    // a new app over the same file knows the browser: no dialog
    let h2 = Harness::new();
    let link2 = FakeLink::default();
    h2.app(|app| app.attach_browser(Box::new(link2.clone()), Box::new(storage.clone())));
    assert_eq!(h2.app(|a| a.approved_browsers()).len(), 1);
    h2.start();
    let mut peer = Peer::open(&h2, &link2, 1, &pid, &key);
    assert_eq!(
        peer.ask(&Request::Status),
        Response::Status { locked: true }
    );
    assert!(h2.ui.top_dialog().is_none());
}

#[test]
fn a_refused_browser_is_told_so_and_not_remembered() {
    let (h, link, storage) = app_with_browser();
    h.start();
    let mut peer = Peer::start(&h, &link, 1);
    let key = PairingKey::generate().unwrap();
    let (_, associate) = peer.client.associate(&key, "Edge").unwrap();
    peer.write(&associate);
    let dialog = h.ui.top_dialog().expect("dialog");
    h.send(Action::Dialog {
        dialog: dialog.id,
        choice: dialog.choices[1].id,
    });
    let reply = peer.read().expect("error");
    assert!(peer.client.on_associated(&reply).is_err());
    assert!(link.closed().contains(&1));
    assert!(h.app(|a| a.approved_browsers()).is_empty());
    assert!(storage.0.lock().unwrap().is_none());
    assert_eq!(h.app(|a| a.browser_connections()), 0);
}

#[test]
fn a_client_that_leaves_while_the_dialog_is_open_voids_the_question() {
    let (h, link, _) = app_with_browser();
    h.start();
    let mut peer = Peer::start(&h, &link, 1);
    let key = PairingKey::generate().unwrap();
    let (_, associate) = peer.client.associate(&key, "Firefox").unwrap();
    peer.write(&associate);
    assert!(h.ui.top_dialog().is_some());
    h.event(Event::Browser(BrowserLinkEvent::Closed(1)));
    assert!(h.ui.top_dialog().is_none());
    assert!(h.app(|a| a.approved_browsers()).is_empty());
}

#[test]
fn a_second_approval_while_one_is_open_is_denied() {
    let (h, link, _) = app_with_browser();
    h.start();
    let mut first = Peer::start(&h, &link, 1);
    let key = PairingKey::generate().unwrap();
    let (_, frame) = first.client.associate(&key, "A").unwrap();
    first.write(&frame);
    let mut second = Peer::start(&h, &link, 2);
    let (_, frame) = second.client.associate(&key, "B").unwrap();
    second.write(&frame);
    let reply = second.read().expect("denied");
    assert!(second.client.on_associated(&reply).is_err());
    assert_eq!(h.ui.dialogs().len(), 1);
}

#[test]
fn an_unknown_pairing_or_a_wrong_key_is_refused_and_closed() {
    let (h, link, _) = app_with_browser();
    h.start();
    let mut peer = Peer::start(&h, &link, 1);
    let open = peer
        .client
        .open(&PairingId([9; 16]), &PairingKey::generate().unwrap())
        .unwrap();
    peer.write(&open);
    let reply = peer.read().expect("error");
    assert!(peer.client.on_opened(&reply).is_err());
    assert!(link.closed().contains(&1));
}

#[test]
fn garbage_and_bad_frame_lengths_close_the_connection_without_a_panic() {
    let (h, link, _) = app_with_browser();
    h.start();
    h.event(Event::Browser(BrowserLinkEvent::Connected(1)));
    h.event(Event::Browser(BrowserLinkEvent::Data(
        1,
        vec![0xff, 0xff, 0xff, 0xff, 1, 2].into(),
    )));
    assert!(link.closed().contains(&1));
    h.event(Event::Browser(BrowserLinkEvent::Connected(2)));
    let junk = b"not json at all";
    let mut bytes = frame::header(junk.len()).unwrap().to_vec();
    bytes.extend_from_slice(junk);
    h.event(Event::Browser(BrowserLinkEvent::Data(2, bytes.into())));
    assert!(link.closed().contains(&2));
    // data for a connection that does not exist is ignored
    h.event(Event::Browser(BrowserLinkEvent::Data(
        77,
        vec![1, 2, 3].into(),
    )));
    assert_eq!(h.app(|a| a.browser_connections()), 0);
}

#[test]
fn the_oldest_unopened_connection_makes_room_at_the_limit() {
    let (h, link, _) = app_with_browser();
    h.start();
    for id in 1..=16 {
        h.event(Event::Browser(BrowserLinkEvent::Connected(id)));
    }
    assert_eq!(h.app(|a| a.browser_connections()), 16);
    h.event(Event::Browser(BrowserLinkEvent::Connected(17)));
    assert_eq!(h.app(|a| a.browser_connections()), 16);
    assert_eq!(link.closed(), vec![1]);
}

// ---- requests --------------------------------------------------------------------------------

#[test]
fn logins_credentials_and_totp_follow_the_url_rules() {
    let (h, link, _) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);

    let Response::Logins(logins) = peer.ask(&Request::GetLogins {
        url: "https://bank.example.com/login?next=1".into(),
    }) else {
        panic!("logins");
    };
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].title, "Bank");
    assert_eq!(logins[0].username, "alice");
    assert_eq!(logins[0].quality, MatchQuality::SameHostAndPath);
    assert!(logins[0].has_totp);
    let bank = logins[0].entry;

    // another subdomain of the same domain still matches (D20), as a weaker match
    let Response::Logins(sub) = peer.ask(&Request::GetLogins {
        url: "https://www.example.com/".into(),
    }) else {
        panic!("logins");
    };
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].quality, MatchQuality::SameDomain);

    let Response::Credentials {
        username,
        password,
        totp,
        ..
    } = peer.ask(&Request::GetCredentials {
        url: "https://bank.example.com/login".into(),
        entry: bank,
    })
    else {
        panic!("credentials");
    };
    assert_eq!(username.expose(), "alice");
    assert_eq!(password.expose(), "bank-secret");
    assert_eq!(totp.expect("totp").expose().len(), 6);

    let Response::Totp { code, expires_in } = peer.ask(&Request::GetTotp {
        url: "https://bank.example.com/".into(),
        entry: bank,
    }) else {
        panic!("totp");
    };
    assert_eq!(code.expose().len(), 6);
    assert!((1..=30).contains(&expires_in));

    // the entry of another site is refused, whatever the extension claims
    assert_eq!(
        peer.ask(&Request::GetCredentials {
            url: "https://evil.example/".into(),
            entry: bank,
        }),
        Response::Error(ErrorCode::UrlMismatch)
    );
    assert_eq!(
        peer.ask(&Request::GetTotp {
            url: "https://evil.example/".into(),
            entry: bank,
        }),
        Response::Error(ErrorCode::UrlMismatch)
    );
    // an entry that does not exist
    assert_eq!(
        peer.ask(&Request::GetCredentials {
            url: "https://bank.example.com/".into(),
            entry: WireId([7; 16]),
        }),
        Response::Error(ErrorCode::NotFound)
    );
    // an entry without TOTP
    let Response::Logins(mails) = peer.ask(&Request::GetLogins {
        url: "https://mail.example.net/".into(),
    }) else {
        panic!("logins");
    };
    let mail = mails[0].entry;
    assert_eq!(
        peer.ask(&Request::GetTotp {
            url: "https://mail.example.net/".into(),
            entry: mail,
        }),
        Response::Error(ErrorCode::NoTotp)
    );
    // a passkey request for a site without passkeys is refused before anyone is asked
    let get = PasskeyGet {
        url: "https://mail.example.net/".into(),
        rp_id: None,
        challenge: vec![7; 32],
        allow: Vec::new(),
        user_verification: UserVerification::Preferred,
        cross_origin: false,
    };
    assert_eq!(
        peer.ask(&Request::PasskeyGet(Box::new(get))),
        Response::Error(ErrorCode::NoCredentials)
    );
}

#[test]
fn saving_and_updating_a_login_changes_the_database_and_the_history() {
    let (h, link, _) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);

    let Response::Saved { entry } = peer.ask(&Request::SaveLogin {
        url: "https://news.example.org:8443/sign-in".into(),
        title: None,
        username: "dora".into(),
        password: Secret::new("n3w-pass".into()),
        group: None,
    }) else {
        panic!("saved");
    };
    // the new entry is in the list the GUI shows, titled with the host
    assert_eq!(h.row("news.example.org").id.as_bytes(), &entry.0);
    let Response::Credentials { password, .. } = peer.ask(&Request::GetCredentials {
        url: "https://news.example.org:8443/".into(),
        entry,
    }) else {
        panic!("credentials");
    };
    assert_eq!(password.expose(), "n3w-pass");

    assert_eq!(
        peer.ask(&Request::UpdatePassword {
            url: "https://news.example.org:8443/".into(),
            entry,
            password: Secret::new("second".into()),
        }),
        Response::Saved { entry }
    );
    let Response::Credentials { password, .. } = peer.ask(&Request::GetCredentials {
        url: "https://news.example.org:8443/".into(),
        entry,
    }) else {
        panic!("credentials");
    };
    assert_eq!(password.expose(), "second");
    let versions = h.app(|a| a.has_unsaved_changes()) || h.app(|a| a.save_counts().1) > 0;
    assert!(versions, "the change was saved or is waiting to be");

    // the wrong site cannot update it, a bad URL cannot save
    assert_eq!(
        peer.ask(&Request::UpdatePassword {
            url: "https://evil.example/".into(),
            entry,
            password: Secret::new("x".into()),
        }),
        Response::Error(ErrorCode::UrlMismatch)
    );
    assert_eq!(
        peer.ask(&Request::SaveLogin {
            url: "javascript:alert(1)".into(),
            title: None,
            username: "u".into(),
            password: Secret::new("p".into()),
            group: None,
        }),
        Response::Error(ErrorCode::Malformed)
    );
}

#[test]
fn a_generated_password_comes_from_the_editors_generator_even_with_the_database_locked() {
    // D151: 20 characters of every class, a new one each time, nothing written anywhere
    let (h, link, _) = app_with_browser();
    let path = open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let before = std::fs::read(&path).unwrap();
    let mut seen = Vec::new();
    for locked in [false, true] {
        if locked {
            h.send(Action::App(AppAction::Lock));
            assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
            assert_eq!(peer.events(), vec![WireEvent::Locked]);
        }
        let Response::Generated { password } = peer.ask(&Request::GeneratePassword) else {
            panic!("a password");
        };
        let p = password.expose().to_owned();
        assert_eq!(p.chars().count(), 20, "{p}");
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| c.is_ascii_punctuation()));
        assert!(!seen.contains(&p), "a new one each time");
        seen.push(p);
    }
    assert_eq!(
        h.ui.lifecycle(),
        Some(Lifecycle::Locked),
        "nothing was unlocked"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the file is untouched"
    );
}

/// The title and password of every entry in the file on disk.
fn logins_in_file(path: &std::path::Path) -> Vec<(String, String)> {
    let file = common::read_db(path);
    file.vault()
        .entries()
        .filter(|e| !e.in_recycle_bin())
        .map(|e| {
            let password = e.password();
            let password = password.as_ref().map_or("", |p| p.as_str()).to_owned();
            (e.title().to_owned(), password)
        })
        .collect()
}

#[test]
fn the_bars_save_and_update_write_the_file_unless_other_changes_wait() {
    // D149: the bar's "Save" and "Update" also save the file, when nothing else was waiting
    let (h, link, _) = app_with_browser();
    let path = open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let attempts = h.app(|a| a.save_counts().0);

    let Response::Saved { entry } = peer.ask(&Request::SaveLogin {
        url: "https://news.example.org/sign-in".into(),
        title: None,
        username: "dora".into(),
        password: Secret::new("n3w-pass".into()),
        group: None,
    }) else {
        panic!("saved");
    };
    assert!(!h.app(|a| a.has_unsaved_changes()), "written at once");
    assert_eq!(h.app(|a| a.save_counts()).0, attempts + 1);
    let found = |title: &str| {
        logins_in_file(&path)
            .into_iter()
            .find(|(t, _)| t == title)
            .map(|(_, p)| p)
    };
    assert_eq!(found("news.example.org").as_deref(), Some("n3w-pass"));

    assert_eq!(
        peer.ask(&Request::UpdatePassword {
            url: "https://news.example.org/".into(),
            entry,
            password: Secret::new("second".into()),
        }),
        Response::Saved { entry }
    );
    assert!(!h.app(|a| a.has_unsaved_changes()));
    assert_eq!(found("news.example.org").as_deref(), Some("second"));
    // the same password again changes nothing: no save
    let before = h.app(|a| a.save_counts());
    peer.ask(&Request::UpdatePassword {
        url: "https://news.example.org/".into(),
        entry,
        password: Secret::new("second".into()),
    });
    assert_eq!(h.app(|a| a.save_counts()), before);

    // a change made in Aegis and not saved: what comes from the bar waits with it
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert!(h.app(|a| a.has_unsaved_changes()));
    let saves = h.app(|a| a.save_counts());
    let Response::Saved { .. } = peer.ask(&Request::SaveLogin {
        url: "https://shop.example.net/".into(),
        title: None,
        username: "eve".into(),
        password: Secret::new("waits".into()),
        group: None,
    }) else {
        panic!("saved in Aegis");
    };
    assert_eq!(
        peer.ask(&Request::UpdatePassword {
            url: "https://news.example.org/".into(),
            entry,
            password: Secret::new("third".into()),
        }),
        Response::Saved { entry }
    );
    assert_eq!(h.app(|a| a.save_counts()), saves, "nothing written");
    assert!(h.app(|a| a.has_unsaved_changes()));
    assert_eq!(found("shop.example.net"), None);
    assert_eq!(found("news.example.org").as_deref(), Some("second"));
    assert!(found("Bank").is_some(), "the deletion was not saved either");
}

#[test]
fn a_saved_login_keeps_no_query_fragment_or_credentials_of_the_page_url() {
    // D108/613: the app trims the URL, whatever the client sends
    let (h, link, _) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let Response::Saved { entry } = peer.ask(&Request::SaveLogin {
        url: "https://dora:hunter2@news.example.org:8443/sign-in?token=one-time#access_token=t0k"
            .into(),
        title: None,
        username: "dora".into(),
        password: Secret::new("n3w-pass".into()),
        group: None,
    }) else {
        panic!("saved");
    };
    let row = h.row("news.example.org");
    assert_eq!(row.id.as_bytes(), &entry.0, "titled with the host only");
    h.send(Action::Main(aegis_ui_api::MainAction::SelectEntry(Some(
        row.id,
    ))));
    let detail = h
        .snapshot()
        .main
        .expect("main")
        .detail
        .expect("a detail pane");
    assert_eq!(detail.url, "https://news.example.org:8443/sign-in");
    // the trimmed URL still serves the page it came from, with the path ranking it first
    let Response::Logins(logins) = peer.ask(&Request::GetLogins {
        url: "https://news.example.org:8443/sign-in?again=1".into(),
    }) else {
        panic!("logins");
    };
    let saved = logins.iter().find(|l| l.entry == entry).expect("found");
    assert_eq!(saved.quality, MatchQuality::SameHostAndPath);
}

#[test]
fn check_password_answers_only_yes_or_no_with_the_url_rules() {
    let (h, link, _) = app_with_browser();
    let path = open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let Response::Logins(logins) = peer.ask(&Request::GetLogins {
        url: "https://bank.example.com/login".into(),
    }) else {
        panic!("logins");
    };
    let bank = logins[0].entry;
    let mut check = |url: &str, entry: WireId, password: &str| {
        peer.ask(&Request::CheckPassword {
            url: url.into(),
            entry,
            password: Secret::new(password.into()),
        })
    };
    let url = "https://bank.example.com/login";
    assert_eq!(
        check(url, bank, "bank-secret"),
        Response::PasswordChecked {
            entry: bank,
            same: true
        }
    );
    for other in [
        "bank-secre",
        "bank-secret ",
        "Bank-secret",
        "bank-secret2",
        "",
    ] {
        assert_eq!(
            check(url, bank, other),
            Response::PasswordChecked {
                entry: bank,
                same: false
            },
            "{other:?}"
        );
    }
    // the entry of another site is refused, and so is one that does not exist
    assert_eq!(
        check("https://evil.example/", bank, "bank-secret"),
        Response::Error(ErrorCode::UrlMismatch)
    );
    assert_eq!(
        check(url, WireId([7; 16]), "bank-secret"),
        Response::Error(ErrorCode::NotFound)
    );
    // nothing was changed or saved by asking
    assert!(!h.app(|a| a.has_unsaved_changes()));

    // locked: no answer about the password
    h.send(Action::App(AppAction::Lock));
    assert_eq!(peer.events(), vec![WireEvent::Locked]);
    assert_eq!(
        peer.ask(&Request::CheckPassword {
            url: url.into(),
            entry: bank,
            password: Secret::new("bank-secret".into()),
        }),
        Response::Error(ErrorCode::Locked)
    );
    h.unlock(&path, PASSWORD);
}

#[test]
fn a_locked_database_answers_locked_and_the_events_follow_the_lock() {
    let (h, link, _) = app_with_browser();
    let path = open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    assert!(peer.events().is_empty());

    h.send(Action::App(AppAction::Lock));
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(peer.events(), vec![WireEvent::Locked]);
    assert_eq!(
        peer.ask(&Request::Status),
        Response::Status { locked: true }
    );
    assert_eq!(
        peer.ask(&Request::GetLogins {
            url: "https://bank.example.com/".into()
        }),
        Response::Error(ErrorCode::Locked)
    );
    assert_eq!(
        peer.ask(&Request::SaveLogin {
            url: "https://a.example/".into(),
            title: None,
            username: "u".into(),
            password: Secret::new("p".into()),
            group: None,
        }),
        Response::Error(ErrorCode::Locked)
    );

    h.unlock(&path, PASSWORD);
    assert_eq!(peer.events(), vec![WireEvent::Unlocked]);
    assert_eq!(
        peer.ask(&Request::Status),
        Response::Status { locked: false }
    );
}

#[test]
fn unlock_brings_the_window_out_of_the_tray_and_answers_even_when_unlocked() {
    let (h, link, _) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    assert_eq!(peer.ask(&Request::Unlock), Response::UnlockShown);

    h.send(Action::App(AppAction::Lock));
    h.event(Event::HideToTray);
    assert!(
        !h.app(|a| a.gui_is_built()),
        "in the tray the GUI is released"
    );
    assert_eq!(peer.events(), vec![WireEvent::Locked]);
    // the link answers with no GUI at all
    assert_eq!(
        peer.ask(&Request::Status),
        Response::Status { locked: true }
    );
    assert_eq!(peer.ask(&Request::Unlock), Response::UnlockShown);
    assert!(h.app(|a| a.is_shown() && a.gui_is_built()));
}

#[test]
fn requests_are_served_while_the_window_is_in_the_tray() {
    let (h, link, _) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    assert!(!h.app(|a| a.gui_is_built()));
    // parked in the tray (step 4.8): still unlocked for the extension
    assert!(h.app(|a| a.is_parked()));
    assert_eq!(
        peer.ask(&Request::Status),
        Response::Status { locked: false }
    );
    assert!(h.app(|a| a.is_parked()), "the status needs no database");
    let Response::Logins(logins) = peer.ask(&Request::GetLogins {
        url: "https://bank.example.com/login".into(),
    }) else {
        panic!("logins");
    };
    assert_eq!(logins.len(), 1);
    assert!(
        !h.app(|a| a.gui_is_built()),
        "the link did not bring the window back"
    );
    assert!(
        !h.app(|a| a.is_parked()),
        "the model stays in memory after the answer (D96/433)"
    );
    h.advance(31);
    assert!(h.app(|a| a.is_parked()), "parked again after 30 s");
    assert_eq!(peer.events(), vec![], "no lock or unlock event");
    // a lock while in the tray still reaches the extension
    h.event(Event::ScreenLocked);
    assert_eq!(peer.events(), vec![WireEvent::Locked]);
}

#[test]
fn the_model_stays_30_seconds_after_the_last_request_served_while_parked() {
    let (h, link, _) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    assert!(h.app(|a| a.is_parked()));
    let ask = |peer: &mut Peer| {
        let Response::Logins(_) = peer.ask(&Request::GetLogins {
            url: "https://bank.example.com/login".into(),
        }) else {
            panic!("logins");
        };
    };
    ask(&mut peer);
    assert!(!h.app(|a| a.is_parked()));
    assert!(
        h.app(|a| a.pending_timers())
            .iter()
            .any(|(t, _)| *t == aegis_app::Timer::ParkHold)
    );
    h.advance(20);
    assert!(!h.app(|a| a.is_parked()));
    // a further request restarts the 30 s
    ask(&mut peer);
    h.advance(20);
    assert!(!h.app(|a| a.is_parked()), "20 s after the second request");
    h.advance(11);
    assert!(h.app(|a| a.is_parked()), "31 s after the second request");
    assert!(
        !h.app(|a| a.pending_timers())
            .iter()
            .any(|(t, _)| *t == aegis_app::Timer::ParkHold)
    );
    // a request that needs no database does not hold the model
    assert_eq!(
        peer.ask(&Request::Status),
        Response::Status { locked: false }
    );
    assert!(h.app(|a| a.is_parked()));
}

#[test]
fn a_lock_during_the_hold_wipes_everything() {
    let (h, link, _) = app_with_browser();
    open_db(&h);
    let (pid, key) = pair(&h, &link, 1);
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    let _ = peer.ask(&Request::GetLogins {
        url: "https://bank.example.com/login".into(),
    });
    h.event(Event::ScreenLocked);
    assert!(!h.app(|a| a.is_parked()));
    assert!(
        !h.app(|a| a.pending_timers())
            .iter()
            .any(|(t, _)| *t == aegis_app::Timer::ParkHold)
    );
    h.advance(31);
    assert!(
        !h.app(|a| a.is_parked()),
        "a locked app is not parked again"
    );
}

#[test]
fn a_browser_approved_in_the_tray_brings_the_window_for_the_question() {
    let (h, link, _) = app_with_browser();
    h.start();
    h.event(Event::HideToTray);
    let mut peer = Peer::start(&h, &link, 1);
    let key = PairingKey::generate().unwrap();
    let (_, frame) = peer.client.associate(&key, "Firefox").unwrap();
    peer.write(&frame);
    assert!(h.app(|a| a.gui_is_built()));
    assert!(h.ui.top_dialog().is_some());
}

// ---- passkeys: confirmed in the app's window, no Windows Hello (step 7.4, D122, D124, D126) --------------

const PASSKEY_SITE: &str = "https://login.example.org/signin";
const PASSKEY_CREDENTIAL: &[u8] = b"credential-id-0001";

impl Peer<'_> {
    /// Sends a request and returns its id without waiting for the answer.
    fn send(&mut self, request: &Request) -> aegis_ipc::message::RequestId {
        let (id, frame) = self.client.request(request).unwrap();
        self.write(&frame);
        id
    }

    /// Sends a passkey request, checks that the app waits for the user, confirms in the window
    /// and returns the answer.
    fn ask_confirmed(&mut self, request: &Request) -> Response {
        let id = self.send(request);
        assert!(self.answer(id).is_none(), "the app waits for the user");
        assert!(self.h.ui.is_open(Surface::PasskeyPrompt));
        self.h.send(Action::Passkey(PasskeyAction::Confirm));
        assert!(
            !self.h.ui.is_open(Surface::PasskeyPrompt),
            "the window closed"
        );
        self.answer(id).expect("the answer after the confirmation")
    }

    /// The answer to request `id`, if the app has sent it.
    fn answer(&mut self, id: aegis_ipc::message::RequestId) -> Option<Response> {
        let reply = self.read()?;
        match self.client.receive(&reply).unwrap() {
            Inbound::Response { id: got, response } => {
                assert_eq!(got, id);
                Some(response)
            }
            other => panic!("{other:?}"),
        }
    }
}

fn create_request(rp: Option<&str>) -> Request {
    Request::PasskeyCreate(Box::new(PasskeyCreate {
        url: PASSKEY_SITE.into(),
        rp_id: rp.map(str::to_owned),
        rp_name: "Example".into(),
        user_id: vec![9; 16],
        user_name: "casey".into(),
        challenge: vec![5; 32],
        algorithms: vec![-7],
        exclude: Vec::new(),
        user_verification: UserVerification::Required,
        cross_origin: false,
    }))
}

fn get_request() -> Request {
    Request::PasskeyGet(Box::new(PasskeyGet {
        url: PASSKEY_SITE.into(),
        rp_id: Some("example.org".into()),
        challenge: vec![6; 32],
        allow: Vec::new(),
        user_verification: UserVerification::Required,
        cross_origin: false,
    }))
}

/// A database with one passkey for example.org (user casey), Hello available, a paired browser
/// with an open session.
fn passkey_setup() -> (Harness, FakeLink, std::path::PathBuf, PairingId, PairingKey) {
    passkey_setup_with(&[("casey", PASSKEY_CREDENTIAL)])
}

/// The same with the given accounts (user name, credential id) for example.org.
fn passkey_setup_with(
    accounts: &[(&str, &[u8])],
) -> (Harness, FakeLink, std::path::PathBuf, PairingId, PairingKey) {
    let (h, link, _) = app_with_browser();
    let path = common::make_db(&h.dir, "pk.kdbx", PASSWORD, |vault| {
        let root = vault.root().id();
        for (user, credential) in accounts {
            let key = aegis_core::passkey::PasskeyKey::generate().expect("key");
            vault
                .create_passkey_entry(
                    root,
                    "Example (Passkey)",
                    "https://example.org",
                    &aegis_core::vault::NewPasskey {
                        relying_party: "example.org",
                        username: user,
                        credential_id: credential,
                        user_handle: b"handle-0001",
                        key: &key,
                    },
                    "Passkey",
                )
                .expect("passkey entry");
        }
    });
    h.open(&path);
    h.verifier.set_availability(VerifierAvailability::Available);
    let (pid, key) = pair(&h, &link, 1);
    (h, link, path, pid, key)
}

fn passkeys_on_disk(path: &std::path::Path, rp: &str) -> usize {
    common::read_db(path).vault().passkey_entries(rp).len()
}

/// Flag byte of the authenticator data: bit 0x04 is "user verified".
fn user_verified(authenticator_data: &[u8]) -> bool {
    authenticator_data[32] & 0x04 != 0
}

#[test]
fn a_creation_waits_for_the_window_then_saves_the_database() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    let id = peer.send(&create_request(None));
    // nothing is answered or made before the user decides
    assert!(peer.answer(id).is_none());
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    let prompt = prompt(&h);
    assert_eq!(prompt.operation, PasskeyOperation::Create);
    assert_eq!(prompt.site, "login.example.org");
    assert_eq!(
        prompt.message,
        "Save a new passkey for login.example.org as casey?"
    );
    assert!(prompt.accounts.is_empty());
    h.check_sync();
    h.send(Action::Passkey(PasskeyAction::Confirm));
    let Some(Response::PasskeyCreated(created)) = peer.answer(id) else {
        panic!("a created passkey");
    };
    assert!(user_verified(&created.authenticator_data));
    assert!(h.verifier.requests().is_empty(), "Windows Hello not asked");
    // saved before the answer, whatever the setting of the automatic save
    assert!(!h.app(|a| a.has_unsaved_changes()));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 1);
    assert_eq!(
        passkeys_on_disk(&path, "example.org"),
        1,
        "the old one stays"
    );
    // no dialog, and the window is gone
    assert!(h.ui.top_dialog().is_none());
    assert!(!h.ui.is_open(Surface::PasskeyPrompt));
    h.check_sync();
}

/// The passkey window as the GUI has it.
fn prompt(h: &Harness) -> PasskeyPrompt {
    *h.ui
        .snapshot()
        .and_then(|s| s.passkey_prompt)
        .expect("the passkey window is open")
}

#[test]
fn a_new_passkey_for_the_same_account_is_added_not_replaced() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    for _ in 0..2 {
        assert!(matches!(
            peer.ask_confirmed(&create_request(Some("example.org"))),
            Response::PasskeyCreated(_)
        ));
    }
    assert_eq!(passkeys_on_disk(&path, "example.org"), 3);
}

#[test]
fn a_use_asks_for_each_signature_and_sets_the_verification_flag() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    for _ in 0..2 {
        let id = peer.send(&get_request());
        assert_eq!(prompt(&h).message, "Use the passkey casey on example.org?");
        assert_eq!(prompt(&h).operation, PasskeyOperation::Use);
        h.send(Action::Passkey(PasskeyAction::Confirm));
        let Some(Response::PasskeyAsserted(asserted)) = peer.answer(id) else {
            panic!("an assertion");
        };
        assert_eq!(asserted.credential_id, PASSKEY_CREDENTIAL);
        assert!(user_verified(&asserted.authenticator_data));
        assert!(!asserted.signature.is_empty());
    }
    assert!(h.verifier.requests().is_empty(), "Windows Hello not asked");
}

#[test]
fn windows_hello_does_not_matter_to_the_passkeys() {
    for availability in [
        VerifierAvailability::Available,
        VerifierAvailability::NotConfigured,
        VerifierAvailability::DeviceNotPresent,
        VerifierAvailability::DisabledByPolicy,
        VerifierAvailability::DeviceBusy,
        VerifierAvailability::Unknown,
    ] {
        let (h, link, path, pid, key) = passkey_setup();
        h.verifier.set_availability(availability);
        h.verifier.set_refusing(true);
        let mut peer = Peer::open(&h, &link, 2, &pid, &key);
        assert!(
            matches!(
                peer.ask_confirmed(&create_request(None)),
                Response::PasskeyCreated(_)
            ),
            "{availability:?}"
        );
        assert!(
            matches!(
                peer.ask_confirmed(&get_request()),
                Response::PasskeyAsserted(_)
            ),
            "{availability:?}"
        );
        assert!(h.verifier.requests().is_empty());
        assert_eq!(passkeys_on_disk(&path, "login.example.org"), 1);
    }
}

#[test]
fn a_locked_database_answers_locked() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.send(Action::App(AppAction::Lock));
    peer.events();
    for request in [create_request(None), get_request()] {
        assert_eq!(peer.ask(&request), Response::Error(ErrorCode::Locked));
    }
    assert!(h.verifier.requests().is_empty());
}

// ---- passkeys with the database parked in the tray (step 7.6, D113/681) ---------------------

fn parked(h: &Harness) -> bool {
    h.app(|a| a.is_parked())
}

fn hold_pending(h: &Harness) -> bool {
    h.app(|a| a.pending_timers())
        .iter()
        .any(|(t, _)| *t == aegis_app::Timer::ParkHold)
}

#[test]
fn a_creation_with_the_database_parked_opens_it_saves_and_parks_again() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    assert!(parked(&h));
    let releases = h.memory.releases();
    let id = peer.send(&create_request(None));
    // the window is built for the request alone, over nothing else (V2: no main surface)
    assert!(h.app(|a| a.gui_is_built()));
    assert!(!h.app(|a| a.is_shown()));
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    assert!(!h.ui.is_open(Surface::Main));
    assert!(peer.answer(id).is_none());
    // the database is held for as long as the window is open
    h.advance(120);
    assert!(!parked(&h), "held while the window is open");
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    h.send(Action::Passkey(PasskeyAction::Confirm));
    let Some(Response::PasskeyCreated(created)) = peer.answer(id) else {
        panic!("a created passkey");
    };
    // nothing is on screen any more: the GUI is released again
    assert!(!h.app(|a| a.gui_is_built()));
    assert!(user_verified(&created.authenticator_data));
    assert!(h.verifier.requests().is_empty());
    // saved before the answer, as with the window open
    assert!(!h.app(|a| a.has_unsaved_changes()));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 1);
    // held 30 s (D96/433) from the end of the window, then parked again with the new passkey in
    // the bytes kept
    assert!(!parked(&h));
    assert!(hold_pending(&h));
    h.advance(29);
    assert!(!parked(&h), "29 s after the answer");
    h.advance(2);
    assert!(parked(&h), "parked again after 30 s");
    assert!(!hold_pending(&h));
    assert!(h.memory.releases() > releases, "memory given back again");
    assert_eq!(
        h.app(|a| a.parked_file_bytes()),
        Some(std::fs::read(&path).unwrap().len())
    );
    assert!(h.ui.top_dialog().is_none());
    assert_eq!(peer.events(), vec![], "no lock or unlock event");
    // the passkey made in the tray is there for the next use, from the parked state again
    let Request::PasskeyGet(mut get) = get_request() else {
        unreachable!()
    };
    get.rp_id = Some("login.example.org".into());
    let Response::PasskeyAsserted(asserted) = peer.ask_confirmed(&Request::PasskeyGet(get)) else {
        panic!("an assertion");
    };
    assert_eq!(asserted.credential_id, created.credential_id);
}

#[test]
fn a_use_with_the_database_parked_signs_and_parks_again() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    assert!(parked(&h));
    let Response::PasskeyAsserted(asserted) = peer.ask_confirmed(&get_request()) else {
        panic!("an assertion");
    };
    assert_eq!(asserted.credential_id, PASSKEY_CREDENTIAL);
    assert!(user_verified(&asserted.authenticator_data));
    assert!(!h.app(|a| a.gui_is_built()), "the window is gone");
    assert!(!parked(&h), "held for 30 s");
    assert!(hold_pending(&h));
    h.advance(31);
    assert!(parked(&h), "parked again after 30 s");
    assert_eq!(peer.events(), vec![]);
}

#[test]
fn a_passkey_request_restarts_the_30_seconds_as_the_other_requests() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    let Response::Logins(_) = peer.ask(&Request::GetLogins {
        url: "https://example.org/".into(),
    }) else {
        panic!("logins");
    };
    assert!(!parked(&h));
    h.advance(20);
    // a passkey request while the model is held: the 30 s start again
    assert!(matches!(
        peer.ask_confirmed(&get_request()),
        Response::PasskeyAsserted(_)
    ));
    h.advance(25);
    assert!(
        !parked(&h),
        "45 s after the first request, 25 s after the answer"
    );
    // a passkey request that fails restarts them too
    let Request::PasskeyGet(mut get) = get_request() else {
        unreachable!()
    };
    get.rp_id = Some("login.example.org".into());
    assert_eq!(
        peer.ask(&Request::PasskeyGet(get.clone())),
        Response::Error(ErrorCode::NoCredentials)
    );
    h.advance(20);
    assert!(!parked(&h), "20 s after the refused request");
    h.advance(11);
    assert!(parked(&h));
    // and when parked, the same refusal opens the database and holds it
    assert_eq!(
        peer.ask(&Request::PasskeyGet(get)),
        Response::Error(ErrorCode::NoCredentials)
    );
    assert!(!parked(&h));
    h.advance(31);
    assert!(parked(&h));
}

#[test]
fn a_locked_database_in_the_tray_answers_locked_and_stays_locked() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    h.event(Event::ScreenLocked);
    assert_eq!(peer.events(), vec![WireEvent::Locked]);
    for request in [create_request(None), get_request()] {
        assert_eq!(peer.ask(&request), Response::Error(ErrorCode::Locked));
    }
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    assert!(!hold_pending(&h));
    h.advance(31);
    assert!(!parked(&h), "a locked app is not parked again");
}

#[test]
fn a_request_that_would_fail_fails_with_its_code() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    // the account already has this credential
    let Request::PasskeyCreate(mut create) = create_request(Some("example.org")) else {
        unreachable!()
    };
    create.exclude = vec![PASSKEY_CREDENTIAL.to_vec()];
    assert_eq!(
        peer.ask(&Request::PasskeyCreate(create)),
        Response::Error(ErrorCode::Excluded)
    );
    // a relying party of another site
    assert_eq!(
        peer.ask(&create_request(Some("example.com"))),
        Response::Error(ErrorCode::UrlMismatch)
    );
    // no passkey for the site
    let Request::PasskeyGet(mut get) = get_request() else {
        unreachable!()
    };
    get.rp_id = Some("login.example.org".into());
    assert_eq!(
        peer.ask(&Request::PasskeyGet(get)),
        Response::Error(ErrorCode::NoCredentials)
    );
    assert!(h.verifier.requests().is_empty());
}

// the attribute is the Windows read-only flag; the warning is about Unix permissions
#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn a_creation_that_cannot_be_saved_is_undone_and_answers_internal() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    // the file is read-only when the creation tries to save it
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions.clone()).unwrap();
    let reply = peer.ask_confirmed(&create_request(None));
    permissions.set_readonly(false);
    std::fs::set_permissions(&path, permissions).unwrap();
    assert_eq!(reply, Response::Error(ErrorCode::Internal));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    // the page was told nothing of a passkey, and none is left in memory either
    assert!(matches!(
        peer.ask_confirmed(&get_request()),
        Response::PasskeyAsserted(_)
    ));
    let reply = peer.ask(&Request::PasskeyGet(Box::new(PasskeyGet {
        url: PASSKEY_SITE.into(),
        rp_id: None,
        challenge: vec![1; 32],
        allow: Vec::new(),
        user_verification: UserVerification::Preferred,
        cross_origin: false,
    })));
    assert_eq!(reply, Response::Error(ErrorCode::NoCredentials));
}

// ---- the window (D126, step 7.8) -------------------------------------------------------------

/// A database with two passkeys for example.org (casey and dana) and one for another site.
fn two_passkeys_setup() -> (Harness, FakeLink, PairingId, PairingKey) {
    let (h, link, _, pid, key) = passkey_setup_with(&[
        ("casey", PASSKEY_CREDENTIAL),
        ("dana", b"credential-id-0002"),
    ]);
    (h, link, pid, key)
}

#[test]
fn cancelling_a_creation_answers_not_allowed_and_makes_nothing() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&create_request(None));
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    h.send(Action::Passkey(PasskeyAction::Cancel));
    assert_eq!(
        peer.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
    assert!(!h.ui.is_open(Surface::PasskeyPrompt));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    assert!(!h.app(|a| a.has_unsaved_changes()));
    // the same through the close button of the window
    let id = peer.send(&create_request(None));
    h.send(Action::App(AppAction::CloseRequested(
        Surface::PasskeyPrompt,
    )));
    assert_eq!(
        peer.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    h.check_sync();
}

#[test]
fn cancelling_a_use_answers_not_allowed() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&get_request());
    h.send(Action::Passkey(PasskeyAction::Cancel));
    assert_eq!(
        peer.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
    assert!(!h.ui.is_open(Surface::PasskeyPrompt));
}

#[test]
fn with_several_passkeys_the_window_lists_the_accounts_and_the_choice_signs() {
    let (h, link, pid, key) = two_passkeys_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&get_request());
    let shown = prompt(&h);
    assert_eq!(shown.accounts, vec!["casey".to_owned(), "dana".to_owned()]);
    assert_eq!(shown.selected, 0, "the first is selected");
    assert_eq!(shown.message, "Choose the passkey to use on example.org");
    // a position out of the list changes nothing
    h.send(Action::Passkey(PasskeyAction::Select(7)));
    assert_eq!(prompt(&h).selected, 0);
    h.send(Action::Passkey(PasskeyAction::Select(1)));
    assert_eq!(prompt(&h).selected, 1);
    h.check_sync();
    h.send(Action::Passkey(PasskeyAction::Confirm));
    let Some(Response::PasskeyAsserted(asserted)) = peer.answer(id) else {
        panic!("an assertion");
    };
    assert_eq!(asserted.credential_id, b"credential-id-0002");
    // without a choice the first signs
    let id = peer.send(&get_request());
    h.send(Action::Passkey(PasskeyAction::Confirm));
    let Some(Response::PasskeyAsserted(asserted)) = peer.answer(id) else {
        panic!("an assertion");
    };
    assert_eq!(asserted.credential_id, PASSKEY_CREDENTIAL);
}

#[test]
fn a_second_request_while_the_window_is_open_is_busy() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let mut other = Peer::open(&h, &link, 3, &pid, &key);
    let first = peer.send(&create_request(None));
    // the same connection and another one
    assert_eq!(peer.ask(&get_request()), Response::Error(ErrorCode::Busy));
    assert_eq!(
        other.ask(&create_request(None)),
        Response::Error(ErrorCode::Busy)
    );
    // the first is still waiting
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    assert!(peer.answer(first).is_none());
    h.send(Action::Passkey(PasskeyAction::Confirm));
    assert!(matches!(
        peer.answer(first),
        Some(Response::PasskeyCreated(_))
    ));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 1);
}

#[test]
fn a_request_that_ends_closes_the_window_and_makes_nothing() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&create_request(None));
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    // the page timed out or was aborted: the extension closed the connection
    h.event(Event::Browser(BrowserLinkEvent::Closed(2)));
    assert!(!h.ui.is_open(Surface::PasskeyPrompt));
    assert!(peer.answer(id).is_none());
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    // a late click does nothing, and the next request is served
    h.send(Action::Passkey(PasskeyAction::Confirm));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    let mut again = Peer::open(&h, &link, 3, &pid, &key);
    assert!(matches!(
        again.ask_confirmed(&create_request(None)),
        Response::PasskeyCreated(_)
    ));
    // the connection of ANOTHER request closing leaves the window alone
    let mut third = Peer::open(&h, &link, 4, &pid, &key);
    let id = third.send(&get_request());
    h.event(Event::Browser(BrowserLinkEvent::Closed(3)));
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    h.send(Action::Passkey(PasskeyAction::Confirm));
    assert!(matches!(
        third.answer(id),
        Some(Response::PasskeyAsserted(_))
    ));
}

#[test]
fn the_window_gives_up_after_10_minutes_and_the_request_is_not_allowed() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&create_request(None));
    // the deadline is a timer of the app (D127/851)
    let wait = h
        .app(|a| a.pending_timers())
        .into_iter()
        .find(|(t, _)| *t == aegis_app::Timer::PasskeyTimeout)
        .map(|(_, w)| w);
    assert_eq!(wait, Some(std::time::Duration::from_secs(600)));
    assert!(
        h.app(|a| a.next_wakeup())
            .is_some_and(|w| w <= std::time::Duration::from_secs(600))
    );
    // 9:59: still open, and Confirm still works
    h.advance(599);
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    assert!(peer.answer(id).is_none());
    h.send(Action::Passkey(PasskeyAction::Confirm));
    assert!(matches!(peer.answer(id), Some(Response::PasskeyCreated(_))));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 1);
    // a later request is not touched by the old deadline
    let mut again = Peer::open(&h, &link, 3, &pid, &key);
    let id = again.send(&get_request());
    h.advance(599);
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    h.advance(2);
    assert_eq!(
        again.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
    assert!(!h.ui.is_open(Surface::PasskeyPrompt));
    assert!(!h.app(|a| a.passkey_prompt_open()));
    assert!(h.app(|a| a.snapshot()).passkey_prompt.is_none());
    assert!(
        !h.app(|a| a.pending_timers())
            .iter()
            .any(|(t, _)| *t == aegis_app::Timer::PasskeyTimeout)
    );
    // the 30 s of the tray start again
    assert!(hold_pending(&h));
}

#[test]
fn the_expiry_in_the_tray_releases_the_gui_and_parks_the_database_again() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    assert!(parked(&h));
    let id = peer.send(&get_request());
    assert!(h.app(|a| a.gui_is_built()));
    h.advance(599);
    assert!(!parked(&h));
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    h.advance(2);
    assert_eq!(
        peer.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
    assert!(!h.app(|a| a.gui_is_built()), "the GUI is released");
    assert!(!parked(&h), "held for 30 s");
    assert!(hold_pending(&h));
    h.advance(31);
    assert!(parked(&h), "parked again after 30 s");
}

#[test]
fn a_request_that_would_fail_opens_no_window() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let Request::PasskeyCreate(mut create) = create_request(Some("example.org")) else {
        unreachable!()
    };
    create.exclude = vec![PASSKEY_CREDENTIAL.to_vec()];
    assert_eq!(
        peer.ask(&Request::PasskeyCreate(create)),
        Response::Error(ErrorCode::Excluded)
    );
    assert!(!h.ui.is_open(Surface::PasskeyPrompt));
    assert!(!h.app(|a| a.passkey_prompt_open()));
}

#[test]
fn locking_with_the_window_open_refuses_the_request() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&create_request(None));
    h.send(Action::App(AppAction::Lock));
    assert_eq!(
        peer.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
    assert!(!h.ui.is_open(Surface::PasskeyPrompt));
    assert!(!h.app(|a| a.passkey_prompt_open()));
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    h.check_sync();
}

#[test]
fn the_window_over_the_main_window_leaves_the_main_window_and_the_tray_alone() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    assert!(h.ui.is_open(Surface::Main));
    let id = peer.send(&get_request());
    assert!(h.ui.is_open(Surface::Main));
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    h.send(Action::Passkey(PasskeyAction::Confirm));
    assert!(peer.answer(id).is_some());
    // the main window is still there, and the GUI was not released
    assert!(h.ui.is_open(Surface::Main));
    assert!(h.app(|a| a.gui_is_built()));
}

#[test]
fn the_window_in_the_tray_is_cancelled_with_the_tray_state_unchanged() {
    let (h, link, path, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    h.event(Event::HideToTray);
    assert!(parked(&h));
    let id = peer.send(&create_request(None));
    assert!(h.ui.is_open(Surface::PasskeyPrompt));
    h.send(Action::Passkey(PasskeyAction::Cancel));
    assert_eq!(
        peer.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
    assert!(!h.app(|a| a.gui_is_built()), "released again");
    assert_eq!(passkeys_on_disk(&path, "login.example.org"), 0);
    // held 30 s from the end of the window, then parked again
    assert!(!parked(&h));
    h.advance(31);
    assert!(parked(&h));
}

// ---- the group of the entries saved from the browser (step 6.20, D137) -------------------------

use aegis_ipc::message::GroupId as WireGroupId;

/// The groups of a database for the browser tests: `Mail`, `Mail/Work`, and `Old` in the
/// recycle bin; the default group named in the file's custom data is `default` (a text written
/// as it is, so that a broken one can be tried too).
struct Groups {
    root: aegis_core::vault::GroupId,
    mail: aegis_core::vault::GroupId,
    work: aegis_core::vault::GroupId,
    old: aegis_core::vault::GroupId,
}

fn wire(id: aegis_core::vault::GroupId) -> WireGroupId {
    WireGroupId(*id.as_bytes())
}

fn groups_setup(
    default: impl FnOnce(&Groups) -> Option<String>,
) -> (
    Harness,
    FakeLink,
    std::path::PathBuf,
    Groups,
    PairingId,
    PairingKey,
) {
    let (h, link, _) = app_with_browser();
    let mut made = None;
    let path = common::make_db(&h.dir, "groups.kdbx", PASSWORD, |vault| {
        let root = vault.root().id();
        let mail = vault.create_group(root, "Mail").expect("group");
        let work = vault.create_group(mail, "Work").expect("group");
        let old = vault.create_group(root, "Old").expect("group");
        vault.delete_group(old).expect("to the recycle bin");
        let groups = Groups {
            root,
            mail,
            work,
            old,
        };
        if let Some(text) = default(&groups) {
            vault
                .set_custom_data(aegis_app::BROWSER_GROUP_KEY, Some(&text))
                .expect("custom data");
        }
        made = Some(groups);
    });
    h.open(&path);
    let (pid, key) = pair(&h, &link, 1);
    (h, link, path, made.expect("built"), pid, key)
}

/// The group path of the entry `title`, found by a search (the list shows one group).
fn group_of(h: &Harness, title: &str) -> String {
    h.ui.search(title);
    h.row(title).group_path.to_string()
}

fn save(peer: &mut Peer<'_>, title: &str, group: Option<WireGroupId>) -> WireId {
    let Response::Saved { entry } = peer.ask(&Request::SaveLogin {
        url: format!("https://{}.example.com/login", title.to_lowercase()),
        title: Some(title.into()),
        username: "u".into(),
        password: Secret::new("p".into()),
        group,
    }) else {
        panic!("saved");
    };
    entry
}

#[test]
fn get_groups_lists_the_groups_without_the_recycle_bin_and_names_the_default() {
    let (h, link, _, g, pid, key) = groups_setup(|g| Some(g.work.to_string()));
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let Response::Groups { groups, default } = peer.ask(&Request::GetGroups) else {
        panic!("groups");
    };
    let paths: Vec<&str> = groups.iter().map(|g| g.path.as_str()).collect();
    assert_eq!(
        paths,
        ["Root", "Mail", "Mail/Work"],
        "root first, no recycle bin"
    );
    let ids: Vec<WireGroupId> = groups.iter().map(|g| g.group).collect();
    assert_eq!(ids, [wire(g.root), wire(g.mail), wire(g.work)]);
    assert_eq!(default, wire(g.work));
    assert!(!ids.contains(&wire(g.old)));

    // only with the database unlocked, like the other requests
    h.send(Action::App(AppAction::Lock));
    let told = peer.read().expect("the locked event");
    assert_eq!(
        peer.client.receive(&told).unwrap(),
        Inbound::Event(WireEvent::Locked)
    );
    assert_eq!(
        peer.ask(&Request::GetGroups),
        Response::Error(ErrorCode::Locked)
    );
}

#[test]
fn save_login_uses_the_chosen_group_or_else_the_default_one() {
    let (h, link, _, g, pid, key) = groups_setup(|g| Some(g.work.to_string()));
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    // an older extension names no group: the default one
    save(&mut peer, "Plain", None);
    assert_eq!(group_of(&h, "Plain"), "Mail/Work");
    // the group chosen in the bar
    save(&mut peer, "Chosen", Some(wire(g.mail)));
    assert_eq!(group_of(&h, "Chosen"), "Mail");
    save(&mut peer, "Top", Some(wire(g.root)));
    assert_eq!(group_of(&h, "Top"), "");
    // a group in the recycle bin, or one that does not exist: the default one, no error
    save(&mut peer, "Binned", Some(wire(g.old)));
    assert_eq!(group_of(&h, "Binned"), "Mail/Work");
    save(&mut peer, "Nowhere", Some(WireGroupId([0x5a; 16])));
    assert_eq!(group_of(&h, "Nowhere"), "Mail/Work");

    // updating a password does not move the entry
    let entry = save(&mut peer, "Moved", Some(wire(g.mail)));
    assert_eq!(
        peer.ask(&Request::UpdatePassword {
            url: "https://moved.example.com/login".into(),
            entry,
            password: Secret::new("second".into()),
        }),
        Response::Saved { entry }
    );
    assert_eq!(group_of(&h, "Moved"), "Mail");
}

#[test]
fn a_default_that_is_missing_broken_gone_or_in_the_recycle_bin_is_the_root() {
    type Stored = fn(&Groups) -> Option<String>;
    let cases: [(&str, Stored); 4] = [
        ("missing", |_| None),
        ("broken", |_| Some("not a uuid".into())),
        ("gone", |_| {
            Some("5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a".into())
        }),
        ("binned", |g| Some(g.old.to_string())),
    ];
    for (case, default) in cases {
        let (h, link, _, g, pid, key) = groups_setup(default);
        let mut peer = Peer::open(&h, &link, 2, &pid, &key);
        let Response::Groups { default, .. } = peer.ask(&Request::GetGroups) else {
            panic!("groups ({case})");
        };
        assert_eq!(default, wire(g.root), "{case}");
        save(&mut peer, "Plain", None);
        assert_eq!(group_of(&h, "Plain"), "", "{case}");
    }
}

#[test]
fn a_new_passkey_goes_to_the_group_chosen_in_the_window() {
    let (h, link, path, g, pid, key) = groups_setup(|g| Some(g.mail.to_string()));
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&create_request(None));
    assert!(peer.answer(id).is_none());
    let shown = prompt(&h);
    assert_eq!(shown.groups, ["Root", "Mail", "Mail/Work"]);
    assert_eq!(shown.group, 1, "the default group is selected");
    h.send(Action::Passkey(PasskeyAction::SelectGroup(2)));
    assert_eq!(prompt(&h).group, 2);
    // a position out of the list changes nothing
    h.send(Action::Passkey(PasskeyAction::SelectGroup(9)));
    assert_eq!(prompt(&h).group, 2);
    h.send(Action::Passkey(PasskeyAction::Confirm));
    let Some(Response::PasskeyCreated(_)) = peer.answer(id) else {
        panic!("a created passkey");
    };
    let file = common::read_db(&path);
    let vault = file.vault();
    let made = vault.passkey_entries("login.example.org");
    assert_eq!(made.len(), 1);
    assert_eq!(vault.entry(made[0]).expect("entry").group(), g.work);

    // without a choice the default group takes it
    let mut create = create_request(None);
    if let Request::PasskeyCreate(c) = &mut create {
        c.user_name = "dana".into();
        c.user_id = vec![8; 16];
    }
    let made = peer.ask_confirmed(&create);
    assert!(matches!(made, Response::PasskeyCreated(_)), "{made:?}");
    let file = common::read_db(&path);
    let vault = file.vault();
    let dana = vault
        .passkey_entries("login.example.org")
        .into_iter()
        .filter_map(|id| vault.entry(id))
        .find(|e| e.username() == "dana")
        .expect("dana");
    assert_eq!(dana.group(), g.mail);
}

#[test]
fn the_window_offers_no_groups_for_the_use_of_a_passkey() {
    let (h, link, _, pid, key) = passkey_setup();
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&get_request());
    assert!(peer.answer(id).is_none());
    let shown = prompt(&h);
    assert_eq!(shown.operation, PasskeyOperation::Use);
    assert!(shown.groups.is_empty());
    h.send(Action::Passkey(PasskeyAction::SelectGroup(0)));
    h.send(Action::Passkey(PasskeyAction::Cancel));
    assert_eq!(
        peer.answer(id),
        Some(Response::Error(ErrorCode::NotAllowed))
    );
}

#[test]
fn a_group_chosen_in_the_window_and_then_deleted_gives_the_default_one() {
    let (h, link, path, g, pid, key) = groups_setup(|g| Some(g.mail.to_string()));
    let mut peer = Peer::open(&h, &link, 2, &pid, &key);
    let id = peer.send(&create_request(None));
    assert!(peer.answer(id).is_none());
    h.send(Action::Passkey(PasskeyAction::SelectGroup(2)));
    // the group goes to the recycle bin while the window is open
    h.send(Action::Main(aegis_ui_api::MainAction::DeleteGroup(
        aegis_ui_api::GroupId::from_bytes(*g.work.as_bytes()),
    )));
    assert!(h.ui.answer_top_dialog_with_role(aegis_ui_api::ChoiceRole::Destructive));
    assert!(h.app(|a| a.has_unsaved_changes()) || h.app(|a| a.save_counts().1) > 0);
    h.send(Action::Passkey(PasskeyAction::Confirm));
    let Some(Response::PasskeyCreated(_)) = peer.answer(id) else {
        panic!("a created passkey");
    };
    let file = common::read_db(&path);
    let vault = file.vault();
    let made = vault.passkey_entries("login.example.org");
    assert_eq!(vault.entry(made[0]).expect("entry").group(), g.mail);
}

#[test]
fn settings_lists_authorized_browsers_ordered_by_date_and_removes_them() {
    let (h, link, storage) = app_with_browser();
    open_db(&h);

    let start_with_version = |id: ConnectionId, browser: &str, version: &str, nonce: [u8; 32]| {
        h.event(Event::Browser(BrowserLinkEvent::Connected(id)));
        let (client, hello) =
            ClientSession::with_browser_version(vec![1], browser, version, "0.2.3", nonce);
        let mut peer = Peer {
            h: &h,
            link: link.clone(),
            id,
            client,
        };
        peer.write(&hello);
        let welcome = peer.read().expect("welcome");
        peer.client.on_welcome(&welcome).unwrap();
        peer
    };

    // Pair first browser (Firefox 135.0) at t0
    let mut p1 = start_with_version(10, "firefox", "135.0", [11; 32]);
    let key1 = PairingKey::generate().unwrap();
    let (_, frame1) = p1.client.associate(&key1, "Firefox").unwrap();
    p1.write(&frame1);
    assert!(h.ui.answer_top_dialog_with_role(aegis_ui_api::ChoiceRole::Primary));
    let pid1 = p1
        .client
        .on_associated(&p1.read().expect("associated"))
        .unwrap();

    // Advance clock by 1 hour and pair second browser (Chrome 131.0.6778.86)
    h.advance(3600);
    let mut p2 = start_with_version(11, "chrome", "131.0.6778.86", [22; 32]);
    let key2 = PairingKey::generate().unwrap();
    let (_, frame2) = p2.client.associate(&key2, "Chrome").unwrap();
    p2.write(&frame2);
    assert!(h.ui.answer_top_dialog_with_role(aegis_ui_api::ChoiceRole::Primary));
    let pid2 = p2
        .client
        .on_associated(&p2.read().expect("associated"))
        .unwrap();

    // Open an active session for Firefox so we can verify revocation closes it
    let _active_p1 = Peer::open(&h, &link, 12, &pid1, &key1);
    assert!(h.app(|a| a.browser_connections()) >= 1);

    // Open settings and check table order (oldest first), names, versions and dates
    h.send(Action::App(AppAction::OpenSettings));
    let settings =
        h.ui.snapshot()
            .and_then(|s| s.settings)
            .expect("settings open");
    assert_eq!(settings.approved_browsers.len(), 2);
    assert_eq!(settings.approved_browsers[0].id, pid1.to_hex());
    assert_eq!(settings.approved_browsers[0].name, "Firefox");
    assert_eq!(settings.approved_browsers[0].version, "135.0");
    assert_ne!(settings.approved_browsers[0].added_at, "—");
    assert_eq!(settings.approved_browsers[1].id, pid2.to_hex());
    assert_eq!(settings.approved_browsers[1].name, "Chrome");
    assert_eq!(settings.approved_browsers[1].version, "131.0.6778.86");
    assert_ne!(
        settings.approved_browsers[0].added_at,
        settings.approved_browsers[1].added_at
    );

    // Request removal of Firefox -> confirmation dialog -> confirm
    h.send(Action::Settings(
        aegis_ui_api::SettingsAction::RemoveBrowser(pid1.to_hex()),
    ));
    assert!(h.ui.top_dialog().is_some(), "removal asks for confirmation");
    assert!(h.ui.answer_top_dialog_with_role(aegis_ui_api::ChoiceRole::Destructive));

    // Firefox is gone from settings and its active connection was closed
    let settings =
        h.ui.snapshot()
            .and_then(|s| s.settings)
            .expect("settings still open");
    assert_eq!(settings.approved_browsers.len(), 1);
    assert_eq!(settings.approved_browsers[0].id, pid2.to_hex());
    assert_eq!(settings.approved_browsers[0].name, "Chrome");
    assert!(
        link.closed().contains(&12),
        "active session of removed browser was closed"
    );

    // Persisted storage has data
    assert!(storage.0.lock().unwrap().is_some());
}
