//! Safari's extension as Aegis sees it (M5.6 of `PLAN-MACOS.md`): whether the user has it on, and
//! the page of Safari's settings where it is turned on.
//!
//! Only Safari knows, and it tells the application the extension is in, through SafariServices.
//! That framework is loaded at the first question, never at the start: an Aegis without the
//! extension, or whose settings are never opened, does not have it in memory.
//!
//! At the start an Aegis in a folder "Applications" with the extension inside tells macOS where the
//! extension is (`pluginkit -a`, in the background). macOS does not always find it alone: seen on
//! 27.3 (M5.9), after moving Aegis to Applications neither opening it from there nor `lsregister -f`
//! made Safari list the extension, and the user could not turn it on; `pluginkit -a` did at once.

use std::ffi::CStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::NonNull;
use std::sync::Arc;
use std::thread;

use block2::{ManualBlockEncoding, RcBlock};
use objc2::msg_send;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2_app_kit::NSApplicationDidBecomeActiveNotification;
use objc2_foundation::{NSError, NSNotification, NSNotificationCenter, NSString};

use crate::{PlatformError, SafariExtension, SafariExtensionEvent, SafariExtensionHandler};

/// The identifier of the extension: the one `tools/package-macos.sh` gives it.
const IDENTIFIER: &str = "io.github.lucabertani.aegis.safari";

/// Where it is, from the folder `Contents` of the application.
const BUNDLE: &str = "PlugIns/AegisSafari.appex";

/// The program of macOS that registers the extensions of an application (PlugInKit).
const PLUGINKIT: &str = "/usr/bin/pluginkit";

/// The types of the blocks below. They are called by another process of macOS through XPC, which
/// reads them from the block and stops the program when they are missing.
struct StateAndError;

// SAFETY: the types of `void (^)(SFSafariExtensionState *, NSError *)`.
unsafe impl ManualBlockEncoding for StateAndError {
    type Arguments = (*mut AnyObject, *mut NSError);
    type Return = ();
    const ENCODING_CSTR: &'static CStr = c"v24@?0@\"SFSafariExtensionState\"8@\"NSError\"16";
}

struct OnlyError;

// SAFETY: the types of `void (^)(NSError *)`.
unsafe impl ManualBlockEncoding for OnlyError {
    type Arguments = (*mut NSError,);
    type Return = ();
    const ENCODING_CSTR: &'static CStr = c"v16@?0@\"NSError\"8";
}

/// A class of SafariServices, loading the framework when it is not there yet.
fn class(name: &CStr) -> Option<&'static AnyClass> {
    const FRAMEWORK: &CStr = c"/System/Library/Frameworks/SafariServices.framework/SafariServices";
    // SAFETY: a framework of the system, which is never unloaded: its classes live for ever.
    let loaded = unsafe { libc::dlopen(FRAMEWORK.as_ptr(), libc::RTLD_LAZY) };
    if loaded.is_null() {
        return None;
    }
    AnyClass::get(name)
}

/// Asks Safari whether `identifier` is on; the answer goes to `handler`, from another thread.
fn ask(identifier: &str, handler: &Arc<SafariExtensionHandler>) {
    let Some(manager) = class(c"SFSafariExtensionManager") else {
        return handler(SafariExtensionEvent::Unknown);
    };
    let handler = Arc::clone(handler);
    let answer = RcBlock::with_encoding::<_, _, _, StateAndError>(
        move |state: *mut AnyObject, _error: *mut NSError| {
            // SAFETY: an SFSafariExtensionState that lives for the call, or nil with an error.
            let on = unsafe { state.as_ref() }.map(|state| -> Bool {
                // SAFETY: `isEnabled` takes nothing and gives a BOOL.
                unsafe { msg_send![state, isEnabled] }
            });
            handler(match on.map(Bool::as_bool) {
                Some(true) => SafariExtensionEvent::On,
                Some(false) => SafariExtensionEvent::Off,
                // typically SFErrorNoExtensionFound: Safari has not looked at the application yet
                None => SafariExtensionEvent::Unknown,
            });
        },
    );
    // SAFETY: a class method that takes a string and a block with the types above, and copies both.
    let () = unsafe {
        msg_send![
            manager,
            getStateOfSafariExtensionWithIdentifier: &*NSString::from_str(identifier),
            completionHandler: &*answer
        ]
    };
}

/// Tells the observer of the activations of Aegis apart from any other object.
struct Activations(Retained<AnyObject>);

// SAFETY: the object is only given back to the notification centre, from any thread as it allows.
unsafe impl Send for Activations {}

impl Activations {
    fn observe(then: impl Fn() + 'static) -> Self {
        let block = RcBlock::new(move |_: NonNull<NSNotification>| then());
        // SAFETY: the arguments documented: a constant of AppKit, any sender, the thread of the
        // sender (the main one), and a block that takes the notice; the centre copies the block.
        let observer: Retained<AnyObject> = unsafe {
            msg_send![
                &*NSNotificationCenter::defaultCenter(),
                addObserverForName: NSApplicationDidBecomeActiveNotification,
                object: None::<&AnyObject>,
                queue: None::<&AnyObject>,
                usingBlock: &*block
            ]
        };
        Self(observer)
    }
}

impl Drop for Activations {
    fn drop(&mut self) {
        // SAFETY: the object `observe` got from the same centre.
        unsafe { NSNotificationCenter::defaultCenter().removeObserver(&self.0) };
    }
}

/// The extension inside this application. See the [module documentation](self).
pub struct MacSafariExtension {
    included: bool,
    handler: Arc<SafariExtensionHandler>,
    activations: Option<Activations>,
}

impl MacSafariExtension {
    /// The extension of the running application; what Safari says goes to `handler`.
    pub fn new(handler: SafariExtensionHandler) -> Self {
        let exe = std::env::current_exe().ok();
        if let Some(extension) = exe.as_deref().and_then(to_register) {
            register(extension);
        }
        Self {
            included: exe.as_deref().is_some_and(|exe| bundle(exe).is_some()),
            handler: Arc::new(handler),
            activations: None,
        }
    }
}

/// The extension to make known to macOS when the program `exe` starts: the one inside an
/// application that is in a folder "Applications" (`/Applications`, `~/Applications` or a folder
/// in them), where the guide puts it. Never for a copy macOS made to run it once (*app
/// translocation*), which goes away with the program, nor for a build elsewhere, such as the folder
/// `dist` of the repository: two copies registered with the same identifier would take turns.
fn to_register(exe: &Path) -> Option<PathBuf> {
    if crate::nativehost::is_temporary_copy(exe) {
        return None;
    }
    let extension = bundle(exe)?;
    exe.ancestors()
        .any(|folder| folder.file_name() == Some("Applications".as_ref()))
        .then_some(extension)
}

/// `pluginkit -a <extension>`, on a thread of its own: the start of Aegis does not wait for it.
/// Registering again an extension macOS already knows changes nothing, and the state the user chose
/// in Safari stays. A failure is left alone: Safari then says it does not know the extension, and
/// the settings of Aegis say so (`SafariExtensionEvent::Unknown`).
fn register(extension: PathBuf) {
    thread::spawn(move || {
        let _ = Command::new(PLUGINKIT)
            .arg("-a")
            .arg(&extension)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    });
}

/// The extension next to the executable `exe` (`Contents/MacOS/aegis`), if it is there.
fn bundle(exe: &Path) -> Option<PathBuf> {
    let folder = exe.parent()?;
    let bundle = folder.parent()?.join(BUNDLE);
    (folder.ends_with("Contents/MacOS") && bundle.is_dir()).then_some(bundle)
}

impl SafariExtension for MacSafariExtension {
    fn is_included(&self) -> bool {
        self.included
    }

    fn watch(&mut self, on: bool) {
        if !on || !self.included {
            self.activations = None;
            return;
        }
        if self.activations.is_some() {
            return;
        }
        // not on this thread, nor on the one of the windows: the first time a framework is loaded
        let question = {
            let handler = Arc::clone(&self.handler);
            move || {
                let handler = Arc::clone(&handler);
                thread::spawn(move || autoreleasepool(|_| ask(IDENTIFIER, &handler)));
            }
        };
        question();
        self.activations = Some(Activations::observe(question));
    }

    fn open_settings(&mut self) -> Result<(), PlatformError> {
        if !self.included {
            return Err(PlatformError::unavailable("no extension for Safari"));
        }
        let handler = Arc::clone(&self.handler);
        thread::spawn(move || {
            autoreleasepool(|_| {
                let Some(application) = class(c"SFSafariApplication") else {
                    return handler(SafariExtensionEvent::SettingsNotOpened);
                };
                let done =
                    RcBlock::with_encoding::<_, _, _, OnlyError>(move |error: *mut NSError| {
                        if !error.is_null() {
                            handler(SafariExtensionEvent::SettingsNotOpened);
                        }
                    });
                // SAFETY: a class method that takes a string and a block with the types above, and
                // copies both.
                let () = unsafe {
                    msg_send![
                        application,
                        showPreferencesForExtensionWithIdentifier: &*NSString::from_str(IDENTIFIER),
                        completionHandler: &*done
                    ]
                };
            });
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_extension_is_looked_for_where_the_package_puts_it() {
        let script = include_str!("../../../../tools/package-macos.sh");
        assert!(script.contains("AegisSafari.appex"));
        assert!(script.contains(IDENTIFIER) || script.contains("$IDENTIFIER.safari"));

        let root = std::env::temp_dir().join(format!("aegis-safariext-{}", std::process::id()));
        let contents = root.join("Aegis.app/Contents");
        let exe = contents.join("MacOS/aegis");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        assert_eq!(bundle(&exe), None, "an application without it");
        fs::create_dir_all(contents.join(BUNDLE)).unwrap();
        assert_eq!(bundle(&exe), Some(contents.join(BUNDLE)));
        fs::create_dir_all(root.join("PlugIns/AegisSafari.appex")).unwrap();
        assert_eq!(
            bundle(&root.join("release/aegis")),
            None,
            "not an application"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_extension_is_registered_only_from_a_folder_applications() {
        let root = std::env::temp_dir().join(format!("aegis-safarireg-{}", std::process::id()));
        let place = |folder: &str| {
            let contents = root.join(folder).join("Aegis.app/Contents");
            fs::create_dir_all(contents.join("MacOS")).unwrap();
            fs::create_dir_all(contents.join(BUNDLE)).unwrap();
            (contents.join("MacOS/aegis"), contents.join(BUNDLE))
        };
        let (exe, extension) = place("Applications");
        assert_eq!(to_register(&exe), Some(extension));
        let (exe, extension) = place("Users/someone/Applications/Tools");
        assert_eq!(
            to_register(&exe),
            Some(extension),
            "~/Applications and its folders"
        );
        let (exe, _) = place("dist");
        assert_eq!(to_register(&exe), None, "a build in the repository");
        let (exe, _) = place("AppTranslocation/0A1B/d/Applications");
        assert_eq!(to_register(&exe), None, "a copy macOS made to run it once");
        let contents = root.join("Applications/Plain.app/Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        assert_eq!(
            to_register(&contents.join("MacOS/aegis")),
            None,
            "an application without the extension"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_program_that_registers_is_the_one_of_macos() {
        assert!(Path::new(PLUGINKIT).is_file());
    }

    #[test]
    fn a_program_without_the_extension_asks_nothing() {
        let mut safari = MacSafariExtension::new(Box::new(|event| panic!("{event:?}")));
        assert!(!safari.is_included());
        safari.watch(true);
        assert!(safari.activations.is_none());
        assert!(safari.open_settings().is_err());
    }

    /// The block with its types crosses to the process of macOS that answers, and back.
    #[test]
    fn an_extension_safari_does_not_know_is_unknown() {
        let (sender, receiver) = mpsc::channel();
        let handler: Arc<SafariExtensionHandler> =
            Arc::new(Box::new(move |event| sender.send(event).unwrap()));
        ask("io.github.lucabertani.aegis.nothing", &handler);
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(30)),
            Ok(SafariExtensionEvent::Unknown)
        );
    }
}
