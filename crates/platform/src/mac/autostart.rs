//! Open at login: the program itself as a login item, with `SMAppService` (Q12 of
//! `PLAN-MACOS.md`).
//!
//! - macOS keeps the entry: there is no file of ours. It starts the bundle the program runs from,
//!   wherever the user keeps it, and lists it in System Settings > General > Login Items &
//!   Extensions, where the user can turn it off.
//! - Turned off there, the item is registered and does not start: for Aegis that is "no", and its
//!   own setting follows at the next start, as on Windows when the entry is taken away.
//! - Turning it on again from Aegis is then up to the user, in System Settings: macOS does not let
//!   a program undo that choice. [`enable`](Autostart::enable) says so with an error.
//! - Outside a bundle (a build started from the terminal) there is nothing macOS could start: it is
//!   off, and turning it on is an error.

use std::path::PathBuf;

use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::NSObject;
use objc2::{ClassType as _, extern_class, msg_send};
use objc2_foundation::NSError;

use crate::{Autostart, PlatformError};

/// `kSMErrorJobNotFound`, `kSMErrorLaunchDeniedByUser` and `kSMErrorAlreadyRegistered`
/// (`ServiceManagement/SMErrors.h`).
const JOB_NOT_FOUND: isize = 6;
const DENIED_BY_USER: isize = 11;
const ALREADY_REGISTERED: isize = 12;

#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {}

extern_class!(
    /// `SMAppService`: a program macOS starts by itself.
    #[unsafe(super(NSObject))]
    struct SMAppService;
);

/// What macOS says of the login item (`SMAppServiceStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    NotRegistered,
    Enabled,
    /// Registered, and turned off by the user in System Settings.
    RequiresApproval,
    /// macOS has no such program: it does not run from a bundle.
    NotFound,
}

/// The login item of the program: macOS, or a pretended one in the tests.
trait LoginItem: Send {
    fn status(&self) -> Status;
    /// The code of the error of macOS on a failure.
    fn register(&self) -> Result<(), isize>;
    fn unregister(&self) -> Result<(), isize>;
}

/// The item of the bundle the program runs from.
struct MainApp;

impl MainApp {
    fn service() -> Retained<SMAppService> {
        // SAFETY: a class property of `SMAppService` (macOS 13), which gives back an object that is
        // never null.
        unsafe { msg_send![SMAppService::class(), mainAppService] }
    }
}

impl LoginItem for MainApp {
    fn status(&self) -> Status {
        // SAFETY: a property of the object, an `NSInteger`.
        let status: isize = autoreleasepool(|_| unsafe { msg_send![&*Self::service(), status] });
        match status {
            0 => Status::NotRegistered,
            1 => Status::Enabled,
            2 => Status::RequiresApproval,
            _ => Status::NotFound,
        }
    }

    fn register(&self) -> Result<(), isize> {
        // SAFETY: the method takes only the place for the error, which `msg_send!` gives it.
        autoreleasepool(|_| {
            let result: Result<(), Retained<NSError>> =
                unsafe { msg_send![&*Self::service(), registerAndReturnError: _] };
            result.map_err(|error| error.code())
        })
    }

    fn unregister(&self) -> Result<(), isize> {
        // SAFETY: as in `register`.
        autoreleasepool(|_| {
            let result: Result<(), Retained<NSError>> =
                unsafe { msg_send![&*Self::service(), unregisterAndReturnError: _] };
            result.map_err(|error| error.code())
        })
    }
}

/// The item of a trial run: there is none, and nothing can make one.
struct Nothing;

impl LoginItem for Nothing {
    fn status(&self) -> Status {
        Status::NotFound
    }

    fn register(&self) -> Result<(), isize> {
        Err(JOB_NOT_FOUND)
    }

    fn unregister(&self) -> Result<(), isize> {
        Ok(())
    }
}

/// [`Autostart`] as a login item of macOS.
pub struct MacAutostart {
    item: Box<dyn LoginItem>,
}

impl std::fmt::Debug for MacAutostart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacAutostart").finish_non_exhaustive()
    }
}

impl MacAutostart {
    /// Autostart of the running program.
    ///
    /// # Errors
    ///
    /// None on macOS.
    pub fn for_current_executable() -> Result<Self, PlatformError> {
        Ok(Self {
            item: Box::new(MainApp),
        })
    }

    /// Autostart of the running program: macOS takes it from the bundle, not from `exe`.
    pub fn for_program(exe: impl Into<PathBuf>) -> Self {
        let _ = exe.into();
        Self {
            item: Box::new(MainApp),
        }
    }

    /// Autostart for a trial run that keeps to `root`: always off, the real item is not touched.
    pub fn under_root(root: &str, exe: impl Into<PathBuf>) -> Self {
        let _ = (root, exe.into());
        Self {
            item: Box::new(Nothing),
        }
    }
}

/// The user turned the item off in System Settings, where only the user can turn it on.
fn turned_off_by_the_user() -> PlatformError {
    PlatformError::failed(
        "it is turned off in System Settings > General > Login Items & Extensions",
    )
}

impl Autostart for MacAutostart {
    fn enable(&mut self) -> Result<(), PlatformError> {
        if self.item.status() == Status::Enabled {
            return Ok(());
        }
        match self.item.register() {
            Ok(()) | Err(ALREADY_REGISTERED) => {}
            Err(DENIED_BY_USER) => return Err(turned_off_by_the_user()),
            Err(code) => {
                return Err(PlatformError::failed(format!(
                    "macOS refused to open Aegis at login: {code}"
                )));
            }
        }
        // registering also succeeds for an item the user has turned off, and it stays off
        match self.item.status() {
            Status::Enabled => Ok(()),
            Status::RequiresApproval => Err(turned_off_by_the_user()),
            Status::NotRegistered | Status::NotFound => Err(PlatformError::failed(
                "macOS does not list Aegis among the login items",
            )),
        }
    }

    fn disable(&mut self) -> Result<(), PlatformError> {
        if matches!(self.item.status(), Status::NotRegistered | Status::NotFound) {
            return Ok(());
        }
        match self.item.unregister() {
            Ok(()) | Err(JOB_NOT_FOUND) => Ok(()),
            Err(code) => Err(PlatformError::failed(format!(
                "macOS refused to stop opening Aegis at login: {code}"
            ))),
        }
    }

    fn is_enabled(&self) -> Result<bool, PlatformError> {
        Ok(self.item.status() == Status::Enabled)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A pretended macOS: the status, what registering answers and leads to, and the calls made.
    #[derive(Debug, Clone)]
    struct Pretended {
        status: Status,
        answer: Result<(), isize>,
        after_register: Status,
        calls: Vec<&'static str>,
    }

    #[derive(Clone)]
    struct Item(Arc<Mutex<Pretended>>);

    impl LoginItem for Item {
        fn status(&self) -> Status {
            self.0.lock().unwrap().status
        }

        fn register(&self) -> Result<(), isize> {
            let mut state = self.0.lock().unwrap();
            state.calls.push("register");
            if state.answer.is_ok() {
                state.status = state.after_register;
            }
            state.answer
        }

        fn unregister(&self) -> Result<(), isize> {
            let mut state = self.0.lock().unwrap();
            state.calls.push("unregister");
            if state.answer.is_ok() {
                state.status = Status::NotRegistered;
            }
            state.answer
        }
    }

    fn autostart(status: Status, answer: Result<(), isize>) -> (MacAutostart, Item) {
        let item = Item(Arc::new(Mutex::new(Pretended {
            status,
            answer,
            after_register: Status::Enabled,
            calls: Vec::new(),
        })));
        let autostart = MacAutostart {
            item: Box::new(item.clone()),
        };
        (autostart, item)
    }

    fn calls(item: &Item) -> Vec<&'static str> {
        item.0.lock().unwrap().calls.clone()
    }

    #[test]
    fn on_then_off() {
        let (mut autostart, item) = autostart(Status::NotRegistered, Ok(()));
        assert!(!autostart.is_enabled().unwrap());
        autostart.enable().unwrap();
        assert!(autostart.is_enabled().unwrap());
        // already on: macOS is not asked again
        autostart.enable().unwrap();
        autostart.disable().unwrap();
        assert!(!autostart.is_enabled().unwrap());
        // already off
        autostart.disable().unwrap();
        assert_eq!(calls(&item), ["register", "unregister"]);
    }

    #[test]
    fn turned_off_in_system_settings_is_off_and_only_the_user_can_undo_it() {
        for answer in [Ok(()), Err(DENIED_BY_USER), Err(ALREADY_REGISTERED)] {
            let (mut autostart, item) = autostart(Status::RequiresApproval, answer);
            item.0.lock().unwrap().after_register = Status::RequiresApproval;
            assert!(!autostart.is_enabled().unwrap());
            let error = autostart.enable().unwrap_err();
            assert!(error.detail.contains("Login Items"), "{answer:?}: {error}");
        }
        // the entry itself can be taken away
        let (mut autostart, item) = autostart(Status::RequiresApproval, Ok(()));
        autostart.disable().unwrap();
        assert_eq!(calls(&item), ["unregister"]);
    }

    #[test]
    fn a_refusal_is_an_error_with_the_code_of_macos() {
        let (mut off, _) = autostart(Status::NotRegistered, Err(3));
        assert!(off.enable().unwrap_err().detail.contains('3'));
        assert!(!off.is_enabled().unwrap());
        let (mut on, _) = autostart(Status::Enabled, Err(3));
        assert!(on.disable().unwrap_err().detail.contains('3'));
        assert!(on.is_enabled().unwrap());
        // gone meanwhile: what was asked is done
        let (mut gone, _) = autostart(Status::Enabled, Err(JOB_NOT_FOUND));
        gone.disable().unwrap();
    }

    #[test]
    fn registered_and_still_not_there_is_an_error() {
        let (mut autostart, item) = autostart(Status::NotFound, Ok(()));
        item.0.lock().unwrap().after_register = Status::NotFound;
        assert!(autostart.enable().is_err());
    }

    #[test]
    fn a_trial_run_has_no_login_item() {
        let mut trial = MacAutostart::under_root("/tmp/somewhere", "aegis");
        assert!(!trial.is_enabled().unwrap());
        assert!(trial.enable().is_err());
        trial.disable().unwrap();
    }

    #[test]
    fn macos_knows_no_item_for_a_program_outside_a_bundle() {
        // the real call, which only reads: the program of the tests is not in a bundle
        let autostart = MacAutostart::for_current_executable().unwrap();
        assert!(!autostart.is_enabled().unwrap());
    }
}
