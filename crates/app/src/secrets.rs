//! Revealing and concealing secrets, TOTP codes, and delivering values (copy, type).
//!
//! A secret leaves the core only here, as a [`Transient`] for the GUI on request, or straight
//! to the clipboard and auto-type. The app keeps no revealed value: it remembers only *that* a
//! target is revealed and when to mask it again (30 s, D58/144).

use aegis_core::vault::{self as core, Timestamp};
use aegis_platform::PlatformErrorKind;
use aegis_ui_api::{
    ChoiceRole, Credential, Delivery, DialogKind, EntryId, NoticeKind, RevealTarget, SecretText,
    TextKey, TotpCode, TotpOwner, Transient,
};

use crate::App;
use crate::convert::core_entry_id;
use crate::dialogs::{Label, Pending};
use crate::errors::platform_msg;
use crate::settings::REVEAL_TIMEOUT_SECONDS;
use crate::text::{Msg, What};

/// A value shown in the GUI, and when it is masked again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reveal {
    pub target: RevealTarget,
    pub deadline_ms: u64,
}

/// A TOTP code the GUI shows and the app refreshes every second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TotpWatch {
    pub owner: TotpOwner,
    /// The wall-clock second of the last code sent.
    pub last_second: i64,
}

/// True for a reveal that belongs to the detail pane (not the editor or the generator).
fn is_detail_target(target: RevealTarget) -> bool {
    matches!(
        target,
        RevealTarget::EntryPassword(_)
            | RevealTarget::EntryField(..)
            | RevealTarget::VersionPassword(_)
            | RevealTarget::VersionField(..)
    )
}

impl App {
    // ---- reveal --------------------------------------------------------------------------

    pub(crate) fn reveal(&mut self, target: RevealTarget) {
        if !self.gui_built || !self.shown {
            return;
        }
        let Some(value) = self.secret_for(target) else {
            return;
        };
        let deadline_ms = self.services.clock.monotonic_ms() + REVEAL_TIMEOUT_SECONDS * 1000;
        self.reveals.retain(|r| r.target != target);
        self.reveals.push(Reveal {
            target,
            deadline_ms,
        });
        self.transient(Transient::Reveal { target, value });
    }

    pub(crate) fn conceal(&mut self, target: RevealTarget) {
        self.reveals.retain(|r| r.target != target);
        self.transient(Transient::Conceal(target));
    }

    /// Masks the values of the detail pane (the entry or version shown changes, or the ids of
    /// its fields may point elsewhere).
    pub(crate) fn conceal_detail_reveals(&mut self) {
        self.conceal_where(is_detail_target);
    }

    /// Masks the values of the editor and the generator.
    pub(crate) fn conceal_editor_reveals(&mut self) {
        self.conceal_where(|target| !is_detail_target(target));
    }

    fn conceal_where(&mut self, matches: impl Fn(RevealTarget) -> bool) {
        let targets: Vec<RevealTarget> = self
            .reveals
            .iter()
            .map(|r| r.target)
            .filter(|t| matches(*t))
            .collect();
        self.reveals.retain(|r| !matches(r.target));
        for target in targets {
            self.transient(Transient::Conceal(target));
        }
    }

    pub(crate) fn expire_reveals(&mut self, now_ms: u64) {
        let due: Vec<RevealTarget> = self
            .reveals
            .iter()
            .filter(|r| r.deadline_ms <= now_ms)
            .map(|r| r.target)
            .collect();
        if due.is_empty() {
            return;
        }
        self.reveals.retain(|r| r.deadline_ms > now_ms);
        for target in due {
            self.transient(Transient::Conceal(target));
        }
    }

    /// The text behind a target, copied into a buffer wiped when dropped.
    fn secret_for(&self, target: RevealTarget) -> Option<SecretText> {
        let db = self.db.as_ref()?;
        let vault = db.vault();
        let field_name = |entry: &core::EntryView<'_>, position: u64| -> Option<String> {
            entry
                .custom_fields()
                .filter(crate::db::is_listed)
                .nth(usize::try_from(position).ok()?)
                .map(|f| f.name.to_owned())
        };
        match target {
            RevealTarget::EntryPassword(id) => {
                let secret = vault.entry(core_entry_id(id))?.password()?;
                Some(SecretText::copy_of(secret.as_str()))
            }
            RevealTarget::EntryField(id, field) => {
                let entry = vault.entry(core_entry_id(id))?;
                let name = field_name(&entry, field.get())?;
                let secret = entry.field_secret(&name)?;
                Some(SecretText::copy_of(secret.as_str()))
            }
            RevealTarget::VersionPassword(version) => {
                let entry = vault.entry(db.selected?)?;
                let version = entry.history_version(usize::try_from(version.get()).ok()?)?;
                let secret = version.password()?;
                Some(SecretText::copy_of(secret.as_str()))
            }
            RevealTarget::VersionField(version, field) => {
                let entry = vault.entry(db.selected?)?;
                let version = entry.history_version(usize::try_from(version.get()).ok()?)?;
                let name = version
                    .custom_fields()
                    .filter(crate::db::is_listed)
                    .nth(usize::try_from(field.get()).ok()?)?
                    .name
                    .to_owned();
                let secret = version.field_secret(&name)?;
                Some(SecretText::copy_of(secret.as_str()))
            }
            RevealTarget::EditorPassword
            | RevealTarget::EditorField(_)
            | RevealTarget::EditorTotpSecret
            | RevealTarget::GeneratorPreview => self.editor_secret(target),
        }
    }

    // ---- TOTP ----------------------------------------------------------------------------

    pub(crate) fn watch_totp(&mut self, owner: Option<TotpOwner>) {
        let Some(owner) = owner else {
            self.stop_totp_watch();
            return;
        };
        if !self.gui_built || !self.shown {
            return;
        }
        self.totp_watch.retain(|w| w.owner != owner);
        if self.totp_code(owner).is_none() {
            // nothing to show: say so, so that the GUI does not wait for a code
            self.transient(Transient::TotpHidden(owner));
            self.notify(NoticeKind::Warning, Msg::NoTotp);
            return;
        }
        let now = self.services.clock.unix_seconds();
        self.totp_watch.push(TotpWatch {
            owner,
            last_second: now,
        });
        self.send_totp(owner);
    }

    /// Stops showing every TOTP code.
    pub(crate) fn stop_totp_watch(&mut self) {
        let owners: Vec<TotpOwner> = self.totp_watch.drain(..).map(|w| w.owner).collect();
        for owner in owners {
            self.transient(Transient::TotpHidden(owner));
        }
    }

    /// Stops showing the code of the entry in the detail pane.
    pub(crate) fn stop_entry_totp(&mut self) {
        self.stop_totp_where(|owner| matches!(owner, TotpOwner::Entry(_)));
    }

    /// Stops showing the editor's code.
    pub(crate) fn stop_editor_totp(&mut self) {
        self.stop_totp_where(|owner| matches!(owner, TotpOwner::Editor));
    }

    fn stop_totp_where(&mut self, matches: impl Fn(TotpOwner) -> bool) {
        let owners: Vec<TotpOwner> = self
            .totp_watch
            .iter()
            .map(|w| w.owner)
            .filter(|o| matches(*o))
            .collect();
        self.totp_watch.retain(|w| !matches(w.owner));
        for owner in owners {
            self.transient(Transient::TotpHidden(owner));
        }
    }

    /// After a change of the database or the draft: stops watching a code that is gone.
    pub(crate) fn validate_totp_watch(&mut self) {
        let gone: Vec<TotpOwner> = self
            .totp_watch
            .iter()
            .map(|w| w.owner)
            .filter(|owner| self.totp_code(*owner).is_none())
            .collect();
        self.totp_watch.retain(|w| !gone.contains(&w.owner));
        for owner in gone {
            self.transient(Transient::TotpHidden(owner));
        }
    }

    /// Sends the codes of every watch whose second has passed.
    pub(crate) fn refresh_totp(&mut self) {
        if self.totp_watch.is_empty() {
            return;
        }
        let now = self.services.clock.unix_seconds();
        let due: Vec<TotpOwner> = self
            .totp_watch
            .iter()
            .filter(|w| w.last_second != now)
            .map(|w| w.owner)
            .collect();
        for owner in due {
            if let Some(watch) = self.totp_watch.iter_mut().find(|w| w.owner == owner) {
                watch.last_second = now;
            }
            self.send_totp(owner);
        }
    }

    fn send_totp(&mut self, owner: TotpOwner) {
        match self.totp_code(owner) {
            Some(code) => self.transient(Transient::TotpCode(code)),
            None => {
                self.totp_watch.retain(|w| w.owner != owner);
                self.transient(Transient::TotpHidden(owner));
            }
        }
    }

    /// The code of `owner` now, with its countdown.
    fn totp_code(&self, owner: TotpOwner) -> Option<TotpCode> {
        let now = self.services.clock.unix_seconds();
        match owner {
            TotpOwner::Entry(id) => {
                let entry = self.db.as_ref()?.vault().entry(core_entry_id(id))?;
                let code = entry.totp_code_at(Timestamp::from_unix_seconds(now)).ok()?;
                Some(TotpCode {
                    owner,
                    code: SecretText::copy_of(&code.code),
                    seconds_remaining: code.seconds_remaining,
                    period: code.period,
                })
            }
            TotpOwner::Editor => {
                let config = self.draft.as_ref()?.totp_config()?;
                let seconds = u64::try_from(now).ok()?;
                Some(TotpCode {
                    owner,
                    code: SecretText::copy_of(&config.code_at(seconds)),
                    seconds_remaining: config.seconds_remaining(seconds),
                    period: config.period(),
                })
            }
        }
    }

    // ---- deliver -------------------------------------------------------------------------

    /// Copies or types a value of an entry. The value goes from the core to the platform
    /// service; it never reaches the GUI.
    pub(crate) fn deliver(&mut self, entry: EntryId, credential: Credential, delivery: Delivery) {
        let now = self.services.clock.unix_seconds();
        let (what, value, sensitive) =
            match self.delivery_value(core_entry_id(entry), credential, now) {
                Ok(found) => found,
                Err(Some(msg)) => {
                    self.notify(NoticeKind::Warning, msg);
                    return;
                }
                Err(None) => return,
            };
        match delivery {
            Delivery::Copy => self.copy_value(what, &value, sensitive),
            Delivery::Type => {
                // the popup closes first, so that the focus goes back to where the text is typed
                if self.popup.is_some() {
                    self.close_popup();
                }
                match self.services.autotype.type_text(value.as_str()) {
                    Ok(()) => self.notify(NoticeKind::Success, Msg::Typed(what)),
                    Err(error) if error.kind == PlatformErrorKind::PermissionNeeded => {
                        self.ask_typing_permission();
                    }
                    Err(error) => self.notify(NoticeKind::Error, platform_msg(&error)),
                }
            }
        }
    }

    /// The user has to allow Aegis to type, in the system's settings: a dialog that stays, with a
    /// button that opens them, and not a notice that goes away. There is one at most, however many
    /// times the user tries.
    fn ask_typing_permission(&mut self) {
        let asked = self
            .dialogs
            .iter()
            .any(|dialog| dialog.title == Msg::TypePermissionTitle);
        if !asked {
            self.open_dialog(
                DialogKind::Info,
                Msg::TypePermissionTitle,
                Msg::TypePermissionText,
                None,
                vec![
                    (
                        Label::Msg(Msg::ButtonOpenSystemSettings),
                        ChoiceRole::Primary,
                        Pending::OpenTypingSettings,
                    ),
                    (
                        Label::Key(TextKey::Cancel),
                        ChoiceRole::Cancel,
                        Pending::Nothing,
                    ),
                ],
                Some(0),
                Some(1),
            );
        }
        // the window may be open behind the program the text was for
        self.show_main();
    }

    /// The button of that dialog. If the page does not open, a notice says where to go by hand.
    pub(crate) fn open_typing_settings(&mut self) {
        if self.services.autotype.open_permission_settings().is_err() {
            self.notify(NoticeKind::Error, Msg::TypeTargetElevated);
        }
    }

    /// The value to deliver, what it is, and whether it is a secret. `Err(None)`: nothing to do;
    /// `Err(Some(msg))`: tell the user why not.
    fn delivery_value(
        &self,
        id: core::EntryId,
        credential: Credential,
        now: i64,
    ) -> Result<(What, SecretText, bool), Option<Msg>> {
        let found = self
            .db
            .as_ref()
            .and_then(|db| db.vault().entry(id))
            .ok_or(None)?;
        let (what, value, sensitive) = match credential {
            Credential::Username => (What::Username, SecretText::copy_of(found.username()), false),
            Credential::Url => (What::Url, SecretText::copy_of(found.url()), false),
            Credential::OtherUrl(url) => {
                let url = crate::db::other_url(&found, url).ok_or(None)?;
                (What::Url, SecretText::copy_of(&url), false)
            }
            Credential::Password => {
                let secret = found.password().ok_or(Some(Msg::NothingToDeliver))?;
                (What::Password, SecretText::copy_of(secret.as_str()), true)
            }
            Credential::Totp => {
                let code = found
                    .totp_code_at(Timestamp::from_unix_seconds(now))
                    .map_err(|_| Some(Msg::NoTotp))?;
                (What::Totp, SecretText::copy_of(&code.code), true)
            }
            Credential::Field(field) => {
                let (name, protected) = found
                    .custom_fields()
                    .filter(crate::db::is_listed)
                    .nth(usize::try_from(field.get()).unwrap_or(usize::MAX))
                    .map(|f| (f.name.to_owned(), f.protected))
                    .ok_or(None)?;
                let secret = found.field_secret(&name).ok_or(None)?;
                (What::Field, SecretText::copy_of(secret.as_str()), protected)
            }
        };
        if value.is_empty() {
            return Err(Some(Msg::NothingToDeliver));
        }
        Ok((what, value, sensitive))
    }

    fn copy_value(&mut self, what: What, value: &SecretText, sensitive: bool) {
        match self.services.clipboard.copy(value.as_str(), sensitive) {
            Ok(()) => {
                let seconds = self.settings.values.clipboard_clear_seconds;
                let now = self.services.clock.monotonic_ms();
                self.clipboard_clear_at = Some(now + u64::from(seconds) * 1000);
                self.notify(NoticeKind::Success, Msg::Copied(what, seconds));
            }
            Err(error) => self.notify(NoticeKind::Error, platform_msg(&error)),
        }
    }

    pub(crate) fn clear_clipboard_if_due(&mut self, now_ms: u64) {
        if self.clipboard_clear_at.is_some_and(|at| at <= now_ms) {
            self.clipboard_clear_at = None;
            self.services.clipboard.clear();
            self.notify(NoticeKind::Info, Msg::ClipboardCleared);
        }
    }
}
