//! The side of Safari of the native component of the extension (M5.4 of `PLAN-MACOS.md`).
//!
//! The component is a program inside `Aegis.app` (`Contents/PlugIns/AegisSafari.appex`) that Safari
//! starts, in a sandbox, when the extension calls `sendNativeMessage` or `connectNative`. For each
//! message Foundation makes an object of the class its `Info.plist` names, [`CLASS_NAME`], and
//! gives it a request; the answer completes the request. What the messages say is not known here.

use std::ffi::{CStr, OsStr, c_char, c_int};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::thread;

use block2::DynBlock;
use objc2::rc::{Allocated, Retained, autoreleasepool};
use objc2::runtime::{AnyObject, Bool, NSObject, NSObjectProtocol};
use objc2::{ClassType as _, Message as _, define_class, msg_send};
use objc2_foundation::{
    NSArray, NSDictionary, NSExtensionContext, NSExtensionItem, NSExtensionRequestHandling,
    NSString, ns_string,
};

/// What `NSExtensionPrincipalClass` says in the `Info.plist` of the component.
pub const CLASS_NAME: &str = "AegisSafariRequest";

type Answer = dyn Fn(&str) -> String + Send + Sync;

/// What answers the messages: Foundation makes the objects, so it cannot be handed to them.
static ANSWER: OnceLock<Arc<Answer>> = OnceLock::new();

/// The key of the message in the request and in the answer: the value of `SFExtensionMessageKey`.
/// Taken from SafariServices it would load that framework in Aegis too (a test compares them).
fn message_key() -> &'static NSString {
    ns_string!("message")
}

unsafe extern "C" {
    /// The `main` of every extension: serves the system and does not come back.
    fn NSExtensionMain(argc: c_int, argv: *const *const c_char) -> c_int;
}

/// A request on its way to the thread that answers it.
struct Request(Retained<NSExtensionContext>);

// SAFETY: a request is made to be completed later, from any thread; nothing else is done with it.
unsafe impl Send for Request {}

define_class!(
    // SAFETY: NSObject asks nothing of its subclasses, and this one has no `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "AegisSafariRequest"]
    struct RequestHandler;

    impl RequestHandler {
        #[unsafe(method_id(init))]
        fn init(this: Allocated<Self>) -> Option<Retained<Self>> {
            let this = this.set_ivars(());
            // SAFETY: the `init` of NSObject takes nothing.
            unsafe { msg_send![super(this), init] }
        }
    }

    // SAFETY: NSObjectProtocol asks nothing more.
    unsafe impl NSObjectProtocol for RequestHandler {}

    // SAFETY: the signature is the one of the protocol.
    unsafe impl NSExtensionRequestHandling for RequestHandler {
        #[unsafe(method(beginRequestWithExtensionContext:))]
        fn begin(&self, context: &NSExtensionContext) {
            let message = message_of(context).unwrap_or_default();
            let request = Request(context.retain());
            // the thread of the system is never held: an answer may take half a minute
            thread::spawn(move || {
                let request = request;
                let answer = ANSWER.get().map_or_else(String::new, |answer| answer(&message));
                autoreleasepool(|_| complete(&request.0, &answer));
            });
        }
    }
);

/// The text the extension sent. `None` when it is not text: no message of ours.
fn message_of(context: &NSExtensionContext) -> Option<String> {
    // SAFETY: no arguments, and an array of NSExtensionItem as documented.
    let items: Retained<NSArray<NSExtensionItem>> = unsafe { msg_send![context, inputItems] };
    let item = items.firstObject()?;
    // SAFETY: no arguments; a dictionary, or nil. Its keys are text.
    let info: Option<Retained<NSDictionary<NSString, AnyObject>>> =
        unsafe { msg_send![&*item, userInfo] };
    let message = info?.objectForKey(message_key())?;
    Some(message.downcast::<NSString>().ok()?.to_string())
}

fn complete(context: &NSExtensionContext, answer: &str) {
    let info = NSDictionary::from_slices(&[message_key()], &[&*NSString::from_str(answer)]);
    let item = NSExtensionItem::new();
    // SAFETY: a dictionary of property list values, as `userInfo` asks.
    let () = unsafe { msg_send![&*item, setUserInfo: &*info] };
    let items = NSArray::from_retained_slice(&[item]);
    let nothing_after: Option<&DynBlock<dyn Fn(Bool)>> = None;
    // SAFETY: an array of NSExtensionItem and no block, both as documented.
    let () = unsafe {
        msg_send![context, completeRequestReturningItems: &*items, completionHandler: nothing_after]
    };
}

/// Answers the messages of the extension with `answer`, called on a thread of its own for each of
/// them. To be called from `main`, once; it does not come back.
pub fn serve_safari(answer: impl Fn(&str) -> String + Send + Sync + 'static) -> ! {
    let _ = ANSWER.set(Arc::new(answer));
    // a class of ours is made when it is first used, and Foundation looks for it by its name: this
    // use makes it, so it must not be in a `debug_assert`, which the release does not run
    assert_eq!(
        RequestHandler::class().name().to_bytes(),
        CLASS_NAME.as_bytes()
    );
    let name = c"AegisSafari".as_ptr();
    let arguments = [name, std::ptr::null()];
    // SAFETY: one argument and the null that ends them, alive for the whole call.
    let code = unsafe { NSExtensionMain(1, arguments.as_ptr()) };
    std::process::exit(code)
}

/// The home folder of the user. In the sandbox `HOME` is the folder of the component instead.
pub fn home_folder() -> Option<PathBuf> {
    // SAFETY: the record belongs to the system library, which changes it only at the next call of
    // this kind on the same thread; the path is copied before.
    unsafe {
        let user = libc::getpwuid(libc::getuid()).as_ref()?;
        let home = user.pw_dir.as_ref()?;
        Some(PathBuf::from(OsStr::from_bytes(
            CStr::from_ptr(home).to_bytes(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_of_the_message_is_the_one_of_safari() {
        const FRAMEWORK: &CStr =
            c"/System/Library/Frameworks/SafariServices.framework/SafariServices";
        // SAFETY: a framework of the system, and a constant of it that is an NSString for ever.
        let key = unsafe {
            let framework = libc::dlopen(FRAMEWORK.as_ptr(), libc::RTLD_LAZY);
            assert!(!framework.is_null());
            let key = libc::dlsym(framework, c"SFExtensionMessageKey".as_ptr());
            &**key.cast::<*const NSString>().as_ref().unwrap()
        };
        assert_eq!(key.to_string(), message_key().to_string());
    }

    #[test]
    fn the_class_has_the_name_the_bundle_says() {
        assert_eq!(
            RequestHandler::class().name().to_bytes(),
            CLASS_NAME.as_bytes()
        );
        let script = include_str!("../../../../tools/package-macos.sh");
        assert!(script.contains(&format!("<string>{CLASS_NAME}</string>")));
    }

    #[test]
    fn the_home_folder_does_not_come_from_the_environment() {
        // the tests run outside the sandbox, where the two are the same
        assert_eq!(home_folder(), std::env::home_dir());
    }
}
