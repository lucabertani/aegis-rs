//! Touch ID (M2.9 of `PLAN-MACOS.md`): the `LAContext` of the LocalAuthentication framework.
//!
//! - **What is asked**: that the owner of the Mac is there, with the finger, an Apple Watch or,
//!   where they cannot be used, the password of the Mac (Q11). macOS chooses and shows the
//!   prompt, which belongs to no window of ours.
//! - **Availability** shows nothing. It is asked to another process of macOS, so a short-lived
//!   thread waits for the answer, and the caller at most [`AVAILABILITY_TIMEOUT`].
//! - **Verification** ([`UserVerifier::request`]) starts a thread and returns at once. The thread
//!   makes the context, waits for the answer and calls the [`VerificationHandler`]: the context
//!   never leaves it.
//! - **One request at a time**: another one is refused, until just before the handler is called.
//! - Dropping the verifier takes the prompt away, as the program that asked is ending.
//! - **Only a success verifies.** Every error, known to this code or not, is not.
//!
//! What macOS gives is a yes or a no, with no secret in it: the key is the one Aegis keeps in
//! memory (C4), as with Windows Hello.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use block2::RcBlock;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{Bool, NSObject};
use objc2::{ClassType, extern_class, msg_send};
use objc2_foundation::{NSError, NSString};

use crate::{
    PlatformError, UserVerifier, Verification, VerificationHandler, VerificationOutcome,
    VerifierAvailability, VerifyToken,
};

/// The longest wait of [`UserVerifier::availability`] for the answer of macOS.
const AVAILABILITY_TIMEOUT: Duration = Duration::from_secs(3);

/// `LAPolicyDeviceOwnerAuthentication`: Touch ID, Apple Watch or the password of the Mac.
const OWNER_OF_THE_MAC: isize = 2;

/// The domain of the errors below.
const ERROR_DOMAIN: &str = "com.apple.LocalAuthentication";

// `LAError`, from `LAPublicDefines.h`
const USER_CANCEL: isize = -2;
const USER_FALLBACK: isize = -3;
const SYSTEM_CANCEL: isize = -4;
const PASSCODE_NOT_SET: isize = -5;
const BIOMETRY_NOT_AVAILABLE: isize = -6;
const BIOMETRY_NOT_ENROLLED: isize = -7;
const BIOMETRY_LOCKOUT: isize = -8;
const APP_CANCEL: isize = -9;
const COMPANION_NOT_AVAILABLE: isize = -11;
const BIOMETRY_NOT_PAIRED: isize = -12;
const BIOMETRY_DISCONNECTED: isize = -13;

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}

extern_class!(
    /// One question to macOS about who is at the Mac.
    #[unsafe(super(NSObject))]
    struct LAContext;
);

/// The code of an error of LocalAuthentication; that of any other error is not one of ours.
fn code(error: &NSError) -> Option<isize> {
    (error.domain().to_string() == ERROR_DOMAIN).then(|| error.code())
}

/// What an error of the prompt means; `None` is an error this code does not know.
fn outcome(error: Option<isize>) -> VerificationOutcome {
    let detail = |what: &str| format!("LocalAuthentication: {what} ({error:?})");
    match error {
        // the fallback button is a way to say "not with the finger"
        Some(USER_CANCEL | USER_FALLBACK | SYSTEM_CANCEL | APP_CANCEL) => {
            VerificationOutcome::Cancelled
        }
        Some(PASSCODE_NOT_SET) => {
            VerificationOutcome::Unavailable(detail("the user has no password"))
        }
        Some(
            BIOMETRY_NOT_AVAILABLE
            | BIOMETRY_NOT_ENROLLED
            | BIOMETRY_NOT_PAIRED
            | COMPANION_NOT_AVAILABLE,
        ) => VerificationOutcome::Unavailable(detail("nothing to verify the user with")),
        _ => VerificationOutcome::Failed(detail("not verified")),
    }
}

/// What an error of the availability means.
fn availability(error: Option<isize>) -> VerifierAvailability {
    match error {
        Some(PASSCODE_NOT_SET | BIOMETRY_NOT_ENROLLED) => VerifierAvailability::NotConfigured,
        Some(
            BIOMETRY_NOT_AVAILABLE
            | BIOMETRY_NOT_PAIRED
            | BIOMETRY_DISCONNECTED
            | COMPANION_NOT_AVAILABLE,
        ) => VerifierAvailability::DeviceNotPresent,
        Some(BIOMETRY_LOCKOUT) => VerifierAvailability::DeviceBusy,
        _ => VerifierAvailability::Unknown,
    }
}

/// What the thread of a request waits for.
enum Word {
    /// The prompt was answered.
    Answer(VerificationOutcome),
    /// The verifier is gone: nobody waits for the answer any more.
    Gone,
}

/// The two questions to macOS, so that the tests can answer in its place.
trait Authority: Send + Sync + 'static {
    /// Whether the owner of the Mac can be verified. Shows nothing.
    fn check(&self) -> VerifierAvailability;
    /// Shows the prompt. Its answer, or the end of the verifier, arrives from `words`; `answers`
    /// is the other end.
    fn ask(
        &self,
        message: &str,
        answers: Sender<Word>,
        words: &Receiver<Word>,
    ) -> VerificationOutcome;
}

/// macOS itself.
struct Mac;

impl Mac {
    fn context() -> Retained<LAContext> {
        // SAFETY: `new` of `NSObject`, which every class has; a context can be made on any thread.
        unsafe { msg_send![LAContext::class(), new] }
    }
}

impl Authority for Mac {
    fn check(&self) -> VerifierAvailability {
        autoreleasepool(|_| {
            let context = Self::context();
            // SAFETY: the policy is one of `LAPolicy`, an `NSInteger`; the method returns a `BOOL`
            // and gives the error through its last argument, which is what `error: _` asks for.
            let answer: Result<(), Retained<NSError>> =
                unsafe { msg_send![&context, canEvaluatePolicy: OWNER_OF_THE_MAC, error: _] };
            match answer {
                Ok(()) => VerifierAvailability::Available,
                Err(error) => availability(code(&error)),
            }
        })
    }

    fn ask(
        &self,
        message: &str,
        answers: Sender<Word>,
        words: &Receiver<Word>,
    ) -> VerificationOutcome {
        autoreleasepool(|_| {
            let context = Self::context();
            let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
                let outcome = if success.as_bool() {
                    VerificationOutcome::Verified
                } else {
                    // SAFETY: null, or an error that lives as long as this call.
                    outcome(unsafe { error.as_ref() }.and_then(code))
                };
                // nobody may be waiting any more
                let _ = answers.send(Word::Answer(outcome));
            });
            // SAFETY: the types are those of the header: the policy an `NSInteger`, the reason a
            // string that is not empty (`request` refuses an empty one), the reply a block with a
            // `BOOL` and an error that may be null. macOS copies the block and calls it once, on
            // a thread of its own: what it holds is the end of a channel, which can be sent.
            unsafe {
                let () = msg_send![
                    &context,
                    evaluatePolicy: OWNER_OF_THE_MAC,
                    localizedReason: &*NSString::from_str(message),
                    reply: &*reply,
                ];
            }
            match words.recv() {
                Ok(Word::Answer(outcome)) => outcome,
                Ok(Word::Gone) | Err(_) => {
                    // SAFETY: no arguments and no result. The prompt goes away.
                    unsafe {
                        let () = msg_send![&context, invalidate];
                    }
                    VerificationOutcome::Cancelled
                }
            }
        })
    }
}

/// Clears the flag of the pending request when dropped, also when its thread panics.
struct Pending(Arc<AtomicBool>);

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Touch ID for [`UserVerifier`]. See the [module documentation](self).
pub struct MacUserVerifier {
    authority: Arc<dyn Authority>,
    handler: Arc<Mutex<VerificationHandler>>,
    pending: Arc<AtomicBool>,
    /// Where to tell the thread of the last request that the verifier is gone.
    last: Option<Sender<Word>>,
}

impl MacUserVerifier {
    /// A verifier whose answers go to `handler`. Starts nothing until asked.
    pub fn new(handler: VerificationHandler) -> Self {
        Self::with_authority(Arc::new(Mac), handler)
    }

    fn with_authority(authority: Arc<dyn Authority>, handler: VerificationHandler) -> Self {
        Self {
            authority,
            handler: Arc::new(Mutex::new(handler)),
            pending: Arc::new(AtomicBool::new(false)),
            last: None,
        }
    }
}

impl UserVerifier for MacUserVerifier {
    fn availability(&mut self) -> VerifierAvailability {
        let (sender, answer) = mpsc::channel();
        let authority = Arc::clone(&self.authority);
        let started = thread::Builder::new()
            .name("aegis-touchid-check".to_owned())
            .spawn(move || {
                // the caller may have stopped waiting
                let _ = sender.send(authority.check());
            });
        if started.is_err() {
            return VerifierAvailability::Unknown;
        }
        answer
            .recv_timeout(AVAILABILITY_TIMEOUT)
            .unwrap_or(VerifierAvailability::Unknown)
    }

    fn request(
        &mut self,
        token: VerifyToken,
        message: &str,
        _window: Option<isize>,
    ) -> Result<(), PlatformError> {
        if message.is_empty() {
            // macOS raises an exception, which would end the program
            return Err(PlatformError::failed("the prompt needs a message"));
        }
        if self.pending.swap(true, Ordering::AcqRel) {
            return Err(PlatformError::failed(
                "a verification is already being asked",
            ));
        }
        let pending = Pending(Arc::clone(&self.pending));
        let authority = Arc::clone(&self.authority);
        let handler = Arc::clone(&self.handler);
        let message = message.to_owned();
        let (sender, words) = mpsc::channel();
        let answers = sender.clone();
        thread::Builder::new()
            .name("aegis-touchid".to_owned())
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    authority.ask(&message, answers, &words)
                }))
                .unwrap_or_else(|_| {
                    VerificationOutcome::Failed("the verification panicked".to_owned())
                });
                // free for the next request before the app hears the answer
                drop(pending);
                let handler = handler.lock().unwrap_or_else(PoisonError::into_inner);
                handler(Verification { token, outcome });
            })
            .map_err(|e| {
                // the closure is gone, and the flag with it
                PlatformError::failed(format!("the verification thread could not start: {e}"))
            })?;
        self.last = Some(sender);
        Ok(())
    }
}

impl Drop for MacUserVerifier {
    fn drop(&mut self) {
        if let Some(last) = self.last.take() {
            // a request that was answered has nobody listening
            let _ = last.send(Word::Gone);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_error_verifies_the_user() {
        for error in (-1100..=20).chain([isize::MIN, isize::MAX]).map(Some) {
            assert!(!outcome(error).is_verified(), "{error:?}");
            assert!(!availability(error).is_available(), "{error:?}");
        }
        assert!(!outcome(None).is_verified());
        assert!(!availability(None).is_available());
    }

    #[test]
    fn each_error_has_its_outcome() {
        for cancelled in [-2, -3, -4, -9] {
            assert_eq!(outcome(Some(cancelled)), VerificationOutcome::Cancelled);
        }
        for unavailable in [-5, -6, -7, -11, -12] {
            assert!(
                matches!(
                    outcome(Some(unavailable)),
                    VerificationOutcome::Unavailable(_)
                ),
                "{unavailable}"
            );
        }
        // not verified, too many attempts, a keyboard taken away, not interactive, unknown
        for failed in [-1, -8, -10, -13, -1004, 0, 1] {
            assert!(
                matches!(outcome(Some(failed)), VerificationOutcome::Failed(_)),
                "{failed}"
            );
        }
        assert!(matches!(outcome(None), VerificationOutcome::Failed(_)));
    }

    #[test]
    fn each_error_has_its_availability() {
        assert_eq!(availability(Some(-5)), VerifierAvailability::NotConfigured);
        assert_eq!(availability(Some(-7)), VerifierAvailability::NotConfigured);
        for absent in [-6, -11, -12, -13] {
            assert_eq!(
                availability(Some(absent)),
                VerifierAvailability::DeviceNotPresent
            );
        }
        assert_eq!(availability(Some(-8)), VerifierAvailability::DeviceBusy);
        assert_eq!(availability(Some(-1004)), VerifierAvailability::Unknown);
    }

    #[test]
    fn an_error_of_another_domain_is_not_read_as_one_of_ours() {
        let domain = NSString::from_str("com.example.other");
        assert_eq!(code(&NSError::new(USER_CANCEL, &domain)), None);
        let domain = NSString::from_str(ERROR_DOMAIN);
        assert_eq!(code(&NSError::new(USER_CANCEL, &domain)), Some(USER_CANCEL));
    }

    /// Answers with what the test sends, or panics when there is nothing more to send.
    struct Fake(Mutex<Receiver<VerificationOutcome>>);

    impl Authority for Fake {
        fn check(&self) -> VerifierAvailability {
            VerifierAvailability::Available
        }

        fn ask(&self, _: &str, _: Sender<Word>, words: &Receiver<Word>) -> VerificationOutcome {
            let answers = self.0.lock().expect("one request at a time");
            loop {
                if let Ok(Word::Gone) = words.try_recv() {
                    return VerificationOutcome::Cancelled;
                }
                match answers.recv_timeout(Duration::from_millis(5)) {
                    Ok(outcome) => return outcome,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => panic!("no answer"),
                }
            }
        }
    }

    fn verifier() -> (
        MacUserVerifier,
        Sender<VerificationOutcome>,
        Receiver<Verification>,
    ) {
        let (user, answers) = mpsc::channel();
        let (sender, heard) = mpsc::channel();
        let verifier = MacUserVerifier::with_authority(
            Arc::new(Fake(Mutex::new(answers))),
            Box::new(move |answer| sender.send(answer).expect("the test listens")),
        );
        (verifier, user, heard)
    }

    const SOON: Duration = Duration::from_secs(5);

    #[test]
    fn the_answer_comes_back_with_the_token_of_its_request() {
        let (mut verifier, user, heard) = verifier();
        assert!(verifier.availability().is_available());
        for (token, outcome) in [
            (7, VerificationOutcome::Verified),
            (8, VerificationOutcome::Cancelled),
        ] {
            verifier.request(token, "open", None).expect("asked");
            assert!(heard.try_recv().is_err(), "nobody answered yet");
            user.send(outcome.clone()).expect("the prompt is there");
            let answer = heard.recv_timeout(SOON).expect("an answer");
            assert_eq!(answer, Verification { token, outcome });
        }
    }

    #[test]
    fn a_second_request_waits_for_the_end_of_the_first() {
        let (mut verifier, user, heard) = verifier();
        verifier.request(1, "open", None).expect("asked");
        assert!(verifier.request(2, "open", None).is_err());
        user.send(VerificationOutcome::Cancelled).expect("there");
        assert_eq!(heard.recv_timeout(SOON).expect("an answer").token, 1);
        verifier.request(3, "open", None).expect("free again");
    }

    #[test]
    fn a_prompt_without_a_message_is_never_asked() {
        let (mut verifier, _user, _heard) = verifier();
        assert!(verifier.request(1, "", None).is_err());
        verifier.request(2, "open", None).expect("still free");
    }

    #[test]
    fn a_panic_verifies_nobody_and_leaves_the_verifier_free() {
        let (mut verifier, user, heard) = verifier();
        drop(user);
        for token in [1, 2] {
            verifier.request(token, "open", None).expect("asked");
            let answer = heard.recv_timeout(SOON).expect("an answer");
            assert!(matches!(answer.outcome, VerificationOutcome::Failed(_)));
        }
    }

    #[test]
    fn the_prompt_goes_away_with_the_verifier() {
        let (mut verifier, _user, heard) = verifier();
        verifier.request(1, "open", None).expect("asked");
        drop(verifier);
        let answer = heard.recv_timeout(SOON).expect("an answer");
        assert_eq!(answer.outcome, VerificationOutcome::Cancelled);
    }
}
