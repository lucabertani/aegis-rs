//! The passkey confirmation window (D126, step 7.8): the part that touches Slint.
//!
//! A window of its own, without a frame, always on top, not in the taskbar, like the quick-search
//! popup (`popup.rs`), whose way of finding its place and of taking the keyboard it shares. It
//! exists only while the app's state has a prompt. The keys are handled by its markup
//! (`passkey.slint`); here the window is filled from the state and its three callbacks go to the
//! app. It does not cancel when it loses the focus (D126): it stays until answered.

use std::rc::Rc;
use std::sync::Arc;

use aegis_ui_api::{Action, PasskeyAction, TextKey};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, VecModel};

use super::generated::{PasskeyPromptWindow, Skin};
use super::popup::{BorrowedKeyboard, finish_native_window, raise_popup};
use super::{SlintFrontend, label};
use crate::passkey::PromptChange;

/// The window, its list of accounts and, for a creation, its list of groups.
pub(crate) struct PasskeyWindow {
    ui: PasskeyPromptWindow,
    accounts: Rc<VecModel<SharedString>>,
    groups: Rc<VecModel<SharedString>>,
    keyboard: BorrowedKeyboard,
}

impl Drop for PasskeyWindow {
    fn drop(&mut self) {
        self.keyboard.give_back(&self.ui);
        super::put_away(&self.ui);
    }
}

impl SlintFrontend {
    /// Brings the window in line with the state, after an update that [`PromptChange`] says
    /// touches it.
    pub(super) fn sync_passkey(&mut self, change: PromptChange) {
        if !change.any() {
            return;
        }
        let opened = self
            .inner
            .core
            .borrow()
            .state()
            .is_some_and(|state| state.passkey_prompt.is_some());
        if !opened {
            self.passkey = None;
            return;
        }
        let fresh = self.passkey.is_none();
        if fresh && !self.build_passkey() {
            return;
        }
        // filled before it is shown: the first frame is the right one
        self.fill_passkey();
        let Some(window) = &self.passkey else {
            return;
        };
        if fresh {
            if window.ui.show().is_err() {
                self.passkey = None;
                return;
            }
            finish_native_window(window.ui.as_weak(), 0);
            window
                .ui
                .set_focus_token(window.ui.get_focus_token().wrapping_add(1));
            raise_popup(&window.ui);
        } else if change.raise {
            raise_popup(&window.ui);
        }
    }

    fn build_passkey(&mut self) -> bool {
        let keyboard = BorrowedKeyboard::remember();
        let Ok(ui) = PasskeyPromptWindow::new() else {
            // nothing to draw into; the next update tries again
            return false;
        };
        super::set_fonts(&ui.global::<Skin>());
        let accounts = Rc::new(VecModel::<SharedString>::default());
        ui.set_accounts(ModelRc::from(Rc::clone(&accounts)));
        let groups = Rc::new(VecModel::<SharedString>::default());
        ui.set_groups(ModelRc::from(Rc::clone(&groups)));
        let actions = Arc::clone(&self.inner.actions);
        ui.on_select({
            let actions = Arc::clone(&actions);
            move |position| {
                if let Ok(position) = usize::try_from(position) {
                    actions.send(Action::Passkey(PasskeyAction::Select(position)));
                }
            }
        });
        ui.on_select_group({
            let actions = Arc::clone(&actions);
            move |position| {
                if let Ok(position) = usize::try_from(position) {
                    actions.send(Action::Passkey(PasskeyAction::SelectGroup(position)));
                }
            }
        });
        ui.on_confirm({
            let actions = Arc::clone(&actions);
            move || actions.send(Action::Passkey(PasskeyAction::Confirm))
        });
        ui.on_cancel({
            let actions = Arc::clone(&actions);
            move || actions.send(Action::Passkey(PasskeyAction::Cancel))
        });
        ui.window().on_close_requested({
            let actions = Arc::clone(&actions);
            move || {
                actions.send(Action::Passkey(PasskeyAction::Cancel));
                CloseRequestResponse::KeepWindowShown
            }
        });
        self.passkey = Some(PasskeyWindow {
            ui,
            accounts,
            groups,
            keyboard,
        });
        true
    }

    fn fill_passkey(&self) {
        let core = self.inner.core.borrow();
        let Some((state, prompt)) = core.state().and_then(|state| {
            state
                .passkey_prompt
                .as_deref()
                .map(|prompt| (state, prompt))
        }) else {
            return;
        };
        let Some(window) = &self.passkey else {
            return;
        };
        let ui = &window.ui;
        ui.global::<Skin>()
            .set_dark(crate::model::is_dark(state.appearance.theme));
        let catalog = &state.catalog;
        ui.set_message(prompt.message.as_str().into());
        ui.set_site(prompt.site.as_str().into());
        ui.set_confirm_text(prompt.confirm.as_str().into());
        ui.set_cancel_text(label(catalog, TextKey::Cancel));
        ui.set_hint(label(catalog, TextKey::PasskeyPromptHint));
        ui.set_group_label(label(catalog, TextKey::PasskeyPromptGroup));
        // a refresh with the same names keeps the lists as they are
        refill(&window.accounts, &prompt.accounts);
        refill(&window.groups, &prompt.groups);
        ui.set_selected(i32::try_from(prompt.selected).unwrap_or(0));
        ui.set_group(i32::try_from(prompt.group).unwrap_or(0));
    }
}

/// Puts `names` in `model`, unless it already holds them.
fn refill(model: &VecModel<SharedString>, names: &[String]) {
    let same = model.row_count() == names.len()
        && names
            .iter()
            .enumerate()
            .all(|(at, name)| model.row_data(at).is_some_and(|row| row == name.as_str()));
    if !same {
        model.set_vec(
            names
                .iter()
                .map(|name| SharedString::from(name.as_str()))
                .collect::<Vec<_>>(),
        );
    }
}
