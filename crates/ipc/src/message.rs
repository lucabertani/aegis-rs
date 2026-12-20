//! The application messages carried, encrypted, in `sealed` envelopes.
//!
//! A request is `{"id": n, "type": "...", ...}` with `n` from 1 and growing; its response has the
//! same `id`. An event, sent by the app on its own, has a `type` and no `id`. Unknown fields are
//! ignored. An unknown request type gets an `error` response with code `unknown_type` and the
//! session stays open, so a newer extension can probe an older app.
//!
//! The page URL in a request is the URL of the tab or frame as the browser reports it to the
//! extension's background script, never a value supplied by the page. The app matches it against
//! the entries itself (D20) and refuses to hand out an entry that does not match.

use std::fmt;

use zeroize::Zeroizing;

use crate::json::{MAX_SAFE_INTEGER, Value};
use crate::passkey::{PasskeyAsserted, PasskeyCreate, PasskeyCreated, PasskeyGet};
use crate::{Error, ErrorCode, Result};

/// Longest URL accepted, in bytes.
pub const MAX_URL_LEN: usize = 8 * 1024;
/// Longest title, user name, password or TOTP code accepted, in bytes.
pub const MAX_FIELD_LEN: usize = 16 * 1024;

/// A request id: from 1 to `2^53 - 1`.
pub type RequestId = u64;

/// A secret string (password, TOTP code); wiped when dropped, never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Wraps a string.
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    /// The text.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Self::new(s.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// An entry's UUID, written on the wire in the usual hyphenated lowercase form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryId(pub [u8; 16]);

impl EntryId {
    /// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
    pub fn to_text(&self) -> String {
        let hex = crate::encoding::hex_encode(&self.0);
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    }

    /// Reads the hyphenated lowercase form.
    pub fn from_text(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
            return None;
        }
        let compact: String = text.chars().filter(|&c| c != '-').collect();
        crate::encoding::hex_decode_array(&compact).map(Self)
    }
}

/// A group's UUID, written on the wire like an entry's (step 6.20, D137).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GroupId(pub [u8; 16]);

impl GroupId {
    /// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
    pub fn to_text(&self) -> String {
        EntryId(self.0).to_text()
    }

    /// Reads the hyphenated lowercase form.
    pub fn from_text(text: &str) -> Option<Self> {
        EntryId::from_text(text).map(|id| Self(id.0))
    }
}

/// One group in a `groups` response: what the extension needs to offer a choice of the group a
/// new entry goes to (step 6.20, D137). The recycle bin and what is inside it are never listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfo {
    /// The group.
    pub group: GroupId,
    /// Its readable path ("Mail/Work"), or for the root group its name (the database's).
    pub path: String,
}

/// How well an entry matches the page (D20, `aegis_core::urlmatch::Quality`), best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchQuality {
    /// Same host, and the page is at or below the entry URL's path (`path`).
    SameHostAndPath,
    /// Same host, scheme and port (`host`).
    SameHost,
    /// Same registrable domain (`domain`).
    SameDomain,
}

impl MatchQuality {
    fn as_str(self) -> &'static str {
        match self {
            Self::SameHostAndPath => "path",
            Self::SameHost => "host",
            Self::SameDomain => "domain",
        }
    }

    fn from_wire(s: &str) -> Option<Self> {
        match s {
            "path" => Some(Self::SameHostAndPath),
            "host" => Some(Self::SameHost),
            "domain" => Some(Self::SameDomain),
            _ => None,
        }
    }
}

/// One entry in a `logins` response: what the extension needs to offer a choice, without the
/// password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// The entry.
    pub entry: EntryId,
    /// Its title.
    pub title: String,
    /// Its user name.
    pub username: String,
    /// How well it matches the page.
    pub quality: MatchQuality,
    /// Whether it has a TOTP.
    pub has_totp: bool,
}

/// A request from the extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `status`: is the database locked?
    Status,
    /// `unlock`: show the app's unlock prompt (D23). Answered at once with `unlock_shown`;
    /// the outcome arrives later as an `unlocked` event.
    Unlock,
    /// `get_logins`: the entries matching the page (D20, step 1.10), best first.
    GetLogins {
        /// Page URL.
        url: String,
    },
    /// `get_credentials`: user name, password and current TOTP code of one entry, to fill.
    GetCredentials {
        /// Page URL; the entry must match it.
        url: String,
        /// The entry, from a previous `logins` response.
        entry: EntryId,
    },
    /// `get_totp`: the current TOTP code of one entry (for a second login page, D22).
    GetTotp {
        /// Page URL; the entry must match it.
        url: String,
        /// The entry.
        entry: EntryId,
    },
    /// `get_groups`: the groups a new entry can go to, and the default one (step 6.20, D137).
    GetGroups,
    /// `save_login`: create an entry for new credentials the user chose to save (D22).
    SaveLogin {
        /// Page URL, stored as the entry URL.
        url: String,
        /// Title; when absent the app uses the page host.
        title: Option<String>,
        /// User name.
        username: String,
        /// Password.
        password: Secret,
        /// The group the entry goes to (step 6.20, D137); absent, unknown or in the recycle bin:
        /// the default group of the database.
        group: Option<GroupId>,
    },
    /// `update_password`: replace the password of an existing entry (D22); the old one goes to
    /// the entry history.
    UpdatePassword {
        /// Page URL; the entry must match it.
        url: String,
        /// The entry.
        entry: EntryId,
        /// New password.
        password: Secret,
    },
    /// `check_password`: is this the password saved in the entry? (D102/531, step 5.7.) The
    /// extension asks it before proposing to update a password; the app compares and answers
    /// only yes or no, so the saved password never leaves the app.
    CheckPassword {
        /// Page URL; the entry must match it.
        url: String,
        /// The entry, from a previous `logins` response.
        entry: EntryId,
        /// The password typed in the page.
        password: Secret,
    },
    /// `generate_password`: a new password from the app's generator, for a new account or a
    /// password change in the page (D151). No URL: nothing of the database is read or written.
    GeneratePassword,
    /// `passkey_create`: register a new passkey for the page (step 7.2; the app asks the user
    /// first, step 7.4).
    PasskeyCreate(Box<PasskeyCreate>),
    /// `passkey_get`: sign an assertion with a passkey of the page's relying party.
    PasskeyGet(Box<PasskeyGet>),
}

/// A response from the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `status`
    Status {
        /// The database is locked (or none is open).
        locked: bool,
    },
    /// `unlock_shown`: the unlock prompt is on screen (or the database was already unlocked).
    UnlockShown,
    /// `logins`
    Logins(Vec<Login>),
    /// `credentials`
    Credentials {
        /// The entry.
        entry: EntryId,
        /// User name.
        username: Secret,
        /// Password.
        password: Secret,
        /// Current TOTP code, when the entry has one.
        totp: Option<Secret>,
    },
    /// `totp`
    Totp {
        /// The code.
        code: Secret,
        /// Seconds until it changes.
        expires_in: u32,
    },
    /// `saved`: the entry created or updated.
    Saved {
        /// The entry.
        entry: EntryId,
    },
    /// `groups`: the answer to `get_groups`.
    Groups {
        /// The groups, root first, in tree order, without the recycle bin.
        groups: Vec<GroupInfo>,
        /// The group `save_login` uses when it names none: one of `groups`.
        default: GroupId,
    },
    /// `password_checked`: the answer to `check_password`.
    PasswordChecked {
        /// The entry.
        entry: EntryId,
        /// The password sent is the one saved in the entry.
        same: bool,
    },
    /// `generated`: the answer to `generate_password`.
    Generated {
        /// The new password.
        password: Secret,
    },
    /// `passkey_created`: the registration's result.
    PasskeyCreated(Box<PasskeyCreated>),
    /// `passkey_asserted`: the assertion.
    PasskeyAsserted(Box<PasskeyAsserted>),
    /// `error`
    Error(ErrorCode),
}

/// A message the app sends on its own (D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `locked`: the database was locked (by hand, by the timer, or closed).
    Locked,
    /// `unlocked`: the database was unlocked.
    Unlocked,
}

impl Event {
    fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Unlocked => "unlocked",
        }
    }
}

/// What a client receives in a sealed envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// The answer to request `id`.
    Response {
        /// The request it answers.
        id: RequestId,
        /// The answer.
        response: Response,
    },
    /// An event.
    Event(Event),
}

pub(crate) fn text(root: &mut Value, key: &'static str, max: usize) -> Result<String> {
    let s = root
        .get_mut(key)
        .and_then(Value::take_str)
        .ok_or(Error::malformed(key))?;
    if s.len() > max {
        return Err(Error::Protocol(ErrorCode::TooLarge, key));
    }
    Ok(s)
}

fn secret(root: &mut Value, key: &'static str) -> Result<Secret> {
    // Wrapped at once so that every exit path wipes it.
    let s = Secret::new(
        root.get_mut(key)
            .and_then(Value::take_str)
            .ok_or(Error::malformed(key))?,
    );
    if s.expose().len() > MAX_FIELD_LEN {
        return Err(Error::Protocol(ErrorCode::TooLarge, key));
    }
    Ok(s)
}

pub(crate) fn url(root: &mut Value) -> Result<String> {
    let s = text(root, "url", MAX_URL_LEN)?;
    if s.is_empty() || s.chars().any(char::is_control) {
        return Err(Error::malformed("url"));
    }
    Ok(s)
}

fn group(root: &Value, key: &'static str) -> Result<GroupId> {
    root.get(key)
        .and_then(Value::as_str)
        .and_then(GroupId::from_text)
        .ok_or(Error::malformed(key))
}

fn entry(root: &Value, key: &'static str) -> Result<EntryId> {
    root.get(key)
        .and_then(Value::as_str)
        .and_then(EntryId::from_text)
        .ok_or(Error::malformed(key))
}

fn request_id(root: &Value) -> Result<RequestId> {
    root.get("id")
        .and_then(Value::as_u64)
        .filter(|&n| n >= 1)
        .ok_or(Error::malformed("id"))
}

fn secret_value(s: &Secret) -> Value {
    Value::str(s.expose())
}

impl Request {
    /// The `type` name.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Unlock => "unlock",
            Self::GetLogins { .. } => "get_logins",
            Self::GetCredentials { .. } => "get_credentials",
            Self::GetTotp { .. } => "get_totp",
            Self::GetGroups => "get_groups",
            Self::SaveLogin { .. } => "save_login",
            Self::UpdatePassword { .. } => "update_password",
            Self::CheckPassword { .. } => "check_password",
            Self::GeneratePassword => "generate_password",
            Self::PasskeyCreate(_) => "passkey_create",
            Self::PasskeyGet(_) => "passkey_get",
        }
    }

    /// The plaintext of request `id`.
    pub fn encode(&self, id: RequestId) -> Zeroizing<Vec<u8>> {
        let mut fields = vec![
            ("id".to_owned(), Value::Int(id)),
            ("type".to_owned(), Value::str(self.type_name())),
        ];
        let mut add = |k: &str, v: Value| fields.push((k.to_owned(), v));
        match self {
            Self::Status | Self::Unlock | Self::GetGroups | Self::GeneratePassword => {}
            Self::PasskeyCreate(req) => req.encode_into(&mut fields),
            Self::PasskeyGet(req) => req.encode_into(&mut fields),
            Self::GetLogins { url } => add("url", Value::str(url)),
            Self::GetCredentials { url, entry } | Self::GetTotp { url, entry } => {
                add("url", Value::str(url));
                add("entry", Value::Str(entry.to_text()));
            }
            Self::SaveLogin {
                url,
                title,
                username,
                password,
                group,
            } => {
                add("url", Value::str(url));
                if let Some(title) = title {
                    add("title", Value::str(title));
                }
                add("username", Value::str(username));
                add("password", secret_value(password));
                if let Some(group) = group {
                    add("group", Value::Str(group.to_text()));
                }
            }
            Self::UpdatePassword {
                url,
                entry,
                password,
            }
            | Self::CheckPassword {
                url,
                entry,
                password,
            } => {
                add("url", Value::str(url));
                add("entry", Value::Str(entry.to_text()));
                add("password", secret_value(password));
            }
        }
        Value::Object(fields).to_bytes()
    }

    /// Reads a request plaintext. The outer error means there is no usable id (the session must
    /// end); the inner one is the error to answer to that id (unknown type, bad field).
    pub fn decode(plaintext: &[u8]) -> Result<(RequestId, Result<Request>)> {
        let mut root =
            Value::parse(plaintext).map_err(|_| Error::malformed("not a JSON object"))?;
        let id = request_id(&root)?;
        Ok((id, Self::decode_fields(&mut root)))
    }

    fn decode_fields(root: &mut Value) -> Result<Request> {
        let ty = root
            .get("type")
            .and_then(Value::as_str)
            .ok_or(Error::malformed("type"))?
            .to_owned();
        Ok(match ty.as_str() {
            "status" => Self::Status,
            "unlock" => Self::Unlock,
            "get_logins" => Self::GetLogins { url: url(root)? },
            "get_credentials" => Self::GetCredentials {
                entry: entry(root, "entry")?,
                url: url(root)?,
            },
            "get_totp" => Self::GetTotp {
                entry: entry(root, "entry")?,
                url: url(root)?,
            },
            "get_groups" => Self::GetGroups,
            "save_login" => {
                let password = secret(root, "password")?;
                let title = if root.get("title").is_some() {
                    Some(text(root, "title", MAX_FIELD_LEN)?)
                } else {
                    None
                };
                let group = if root.get("group").is_some() {
                    Some(group(root, "group")?)
                } else {
                    None
                };
                Self::SaveLogin {
                    url: url(root)?,
                    title,
                    username: text(root, "username", MAX_FIELD_LEN)?,
                    password,
                    group,
                }
            }
            "update_password" => {
                let password = secret(root, "password")?;
                Self::UpdatePassword {
                    entry: entry(root, "entry")?,
                    url: url(root)?,
                    password,
                }
            }
            "check_password" => {
                let password = secret(root, "password")?;
                Self::CheckPassword {
                    entry: entry(root, "entry")?,
                    url: url(root)?,
                    password,
                }
            }
            "generate_password" => Self::GeneratePassword,
            "passkey_create" => Self::PasskeyCreate(Box::new(PasskeyCreate::decode(root)?)),
            "passkey_get" => Self::PasskeyGet(Box::new(PasskeyGet::decode(root)?)),
            _ => {
                return Err(Error::Protocol(
                    ErrorCode::UnknownType,
                    "unknown request type",
                ));
            }
        })
    }
}

impl Response {
    /// The `type` name.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Status { .. } => "status",
            Self::UnlockShown => "unlock_shown",
            Self::Logins(_) => "logins",
            Self::Credentials { .. } => "credentials",
            Self::Totp { .. } => "totp",
            Self::Saved { .. } => "saved",
            Self::Groups { .. } => "groups",
            Self::PasswordChecked { .. } => "password_checked",
            Self::Generated { .. } => "generated",
            Self::PasskeyCreated(_) => "passkey_created",
            Self::PasskeyAsserted(_) => "passkey_asserted",
            Self::Error(_) => "error",
        }
    }

    /// The plaintext of the answer to request `id`.
    pub fn encode(&self, id: RequestId) -> Zeroizing<Vec<u8>> {
        let mut fields = vec![
            ("id".to_owned(), Value::Int(id)),
            ("type".to_owned(), Value::str(self.type_name())),
        ];
        let mut add = |k: &str, v: Value| fields.push((k.to_owned(), v));
        match self {
            Self::Status { locked } => add("locked", Value::Bool(*locked)),
            Self::UnlockShown => {}
            Self::Logins(logins) => add(
                "logins",
                Value::Array(
                    logins
                        .iter()
                        .map(|l| {
                            Value::object([
                                ("entry", Value::Str(l.entry.to_text())),
                                ("title", Value::str(&l.title)),
                                ("username", Value::str(&l.username)),
                                ("match", Value::str(l.quality.as_str())),
                                ("totp", Value::Bool(l.has_totp)),
                            ])
                        })
                        .collect(),
                ),
            ),
            Self::Credentials {
                entry,
                username,
                password,
                totp,
            } => {
                add("entry", Value::Str(entry.to_text()));
                add("username", secret_value(username));
                add("password", secret_value(password));
                if let Some(code) = totp {
                    add("totp", secret_value(code));
                }
            }
            Self::Totp { code, expires_in } => {
                add("code", secret_value(code));
                add("expires_in", Value::Int(u64::from(*expires_in)));
            }
            Self::Saved { entry } => add("entry", Value::Str(entry.to_text())),
            Self::Groups { groups, default } => {
                add(
                    "groups",
                    Value::Array(
                        groups
                            .iter()
                            .map(|g| {
                                Value::object([
                                    ("group", Value::Str(g.group.to_text())),
                                    ("path", Value::str(&g.path)),
                                ])
                            })
                            .collect(),
                    ),
                );
                add("default", Value::Str(default.to_text()));
            }
            Self::PasswordChecked { entry, same } => {
                add("entry", Value::Str(entry.to_text()));
                add("same", Value::Bool(*same));
            }
            Self::Generated { password } => add("password", secret_value(password)),
            Self::PasskeyCreated(r) => r.encode_into(&mut fields),
            Self::PasskeyAsserted(r) => r.encode_into(&mut fields),
            Self::Error(code) => add("code", Value::str(code.as_str())),
        }
        Value::Object(fields).to_bytes()
    }
}

impl Event {
    /// The plaintext of the event.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        Value::object([("type", Value::str(self.as_str()))]).to_bytes()
    }
}

impl Inbound {
    /// Reads what the app sent (client side).
    pub fn decode(plaintext: &[u8]) -> Result<Inbound> {
        let mut root =
            Value::parse(plaintext).map_err(|_| Error::malformed("not a JSON object"))?;
        let ty = root
            .get("type")
            .and_then(Value::as_str)
            .ok_or(Error::malformed("type"))?
            .to_owned();
        if root.get("id").is_none() {
            return match ty.as_str() {
                "locked" => Ok(Inbound::Event(Event::Locked)),
                "unlocked" => Ok(Inbound::Event(Event::Unlocked)),
                _ => Err(Error::Protocol(
                    ErrorCode::UnknownType,
                    "unknown event type",
                )),
            };
        }
        let id = request_id(&root)?;
        let response = match ty.as_str() {
            "status" => Response::Status {
                locked: root
                    .get("locked")
                    .and_then(Value::as_bool)
                    .ok_or(Error::malformed("locked"))?,
            },
            "unlock_shown" => Response::UnlockShown,
            "logins" => {
                let items = root
                    .get_mut("logins")
                    .and_then(Value::as_array_mut)
                    .ok_or(Error::malformed("logins"))?;
                let mut logins = Vec::with_capacity(items.len());
                for item in items.iter_mut() {
                    logins.push(Login {
                        entry: entry(item, "entry")?,
                        title: text(item, "title", MAX_FIELD_LEN)?,
                        username: text(item, "username", MAX_FIELD_LEN)?,
                        quality: item
                            .get("match")
                            .and_then(Value::as_str)
                            .and_then(MatchQuality::from_wire)
                            .ok_or(Error::malformed("match"))?,
                        has_totp: item
                            .get("totp")
                            .and_then(Value::as_bool)
                            .ok_or(Error::malformed("totp"))?,
                    });
                }
                Response::Logins(logins)
            }
            "credentials" => {
                let totp = if root.get("totp").is_some() {
                    Some(secret(&mut root, "totp")?)
                } else {
                    None
                };
                Response::Credentials {
                    entry: entry(&root, "entry")?,
                    username: secret(&mut root, "username")?,
                    password: secret(&mut root, "password")?,
                    totp,
                }
            }
            "totp" => Response::Totp {
                code: secret(&mut root, "code")?,
                expires_in: root
                    .get("expires_in")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(Error::malformed("expires_in"))?,
            },
            "saved" => Response::Saved {
                entry: entry(&root, "entry")?,
            },
            "groups" => {
                let items = root
                    .get_mut("groups")
                    .and_then(Value::as_array_mut)
                    .ok_or(Error::malformed("groups"))?;
                let mut groups = Vec::with_capacity(items.len());
                for item in items.iter_mut() {
                    groups.push(GroupInfo {
                        group: group(item, "group")?,
                        path: text(item, "path", MAX_FIELD_LEN)?,
                    });
                }
                Response::Groups {
                    groups,
                    default: group(&root, "default")?,
                }
            }
            "password_checked" => Response::PasswordChecked {
                entry: entry(&root, "entry")?,
                same: root
                    .get("same")
                    .and_then(Value::as_bool)
                    .ok_or(Error::malformed("same"))?,
            },
            "generated" => Response::Generated {
                password: secret(&mut root, "password")?,
            },
            "passkey_created" => {
                Response::PasskeyCreated(Box::new(PasskeyCreated::decode(&mut root)?))
            }
            "passkey_asserted" => {
                Response::PasskeyAsserted(Box::new(PasskeyAsserted::decode(&mut root)?))
            }
            "error" => Response::Error(
                root.get("code")
                    .and_then(Value::as_str)
                    .map(ErrorCode::from_wire)
                    .ok_or(Error::malformed("code"))?,
            ),
            _ => {
                return Err(Error::Protocol(
                    ErrorCode::UnknownType,
                    "unknown response type",
                ));
            }
        };
        Ok(Inbound::Response { id, response })
    }
}

/// Largest request id accepted.
pub const MAX_REQUEST_ID: RequestId = MAX_SAFE_INTEGER;
