//! Windows Hello: `Windows.Security.Credentials.UI.UserConsentVerifier` through the `windows`
//! crate (WinRT).
//!
//! - **Availability** ([`UserVerifier::availability`]) is `CheckAvailabilityAsync`, which shows
//!   nothing. The wait for its result happens on a short-lived thread of this module; the caller
//!   waits at most [`AVAILABILITY_TIMEOUT`] and gets [`VerifierAvailability::Unknown`] when it
//!   runs out (the thread then ends by itself when the system answers).
//! - **Verification** ([`UserVerifier::request`]) starts a thread of this module and returns at
//!   once. The thread asks the system for the prompt and waits (blocking, `IAsyncOperation::join`)
//!   until the user answers; then it calls the [`VerificationHandler`] with the token of the
//!   request. The caller's thread never waits for the prompt.
//! - **The window.** The documentation of `UserConsentVerifier` (read on learn.microsoft.com on
//!   2026-11-14) says that a desktop app must not call `RequestVerificationAsync` (it "is for
//!   Universal Windows Platform (UWP) apps") but `IUserConsentVerifierInterop::
//!   RequestVerificationForWindowAsync` with the handle of its window ("Handle to the window of
//!   the active application"; Windows build 22000 or later). So the interop call is always used:
//!   with the window the app gives, and **without one, with the foreground window** of the moment
//!   (the window of the active application, the one the user is looking at). With no foreground
//!   window at all the request fails (no prompt is shown). `RequestVerificationAsync` is never
//!   called.
//! - **One request at a time.** A request while another is pending is refused with an error and
//!   nothing is shown; the pending flag is cleared by the request's thread just before it calls
//!   the handler (so the app can ask again from the handler's answer), also when the system call
//!   panics.
//! - **Only `Verified` verifies.** The system's result code is mapped by [`outcome_from_code`]:
//!   the one code `Verified` (0) is [`VerificationOutcome::Verified`]; every other code, every
//!   error of the calls and every code this module does not know is not.
//! - **Apartments.** No thread of this module calls `RoInitialize`: the `windows` crate (0.62,
//!   `windows-core`'s `load_factory`) handles an uninitialised thread by calling
//!   `CoIncrementMTAUsage`, which keeps the multithreaded apartment of the process alive, and
//!   retrying; our threads then run in the implicit MTA. The caller's thread is never touched.
//! - Nothing here holds a secret: the message is a translated sentence, the result a code.
//!
//! The WinRT calls sit behind the private [`ConsentApi`] trait so that the thread logic is tested
//! with a fake; the tests never show a prompt.

use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows::core::{HSTRING, Interface};

use crate::{
    PlatformError, UserVerifier, Verification, VerificationHandler, VerificationOutcome,
    VerifierAvailability, VerifyToken,
};

/// The longest wait of [`UserVerifier::availability`] for the system's answer.
pub(crate) const AVAILABILITY_TIMEOUT: Duration = Duration::from_secs(3);

/// The two system calls this module needs, as raw result codes. Errors are technical details
/// (an HRESULT), never data.
pub(crate) trait ConsentApi: Send + Sync + 'static {
    /// `CheckAvailabilityAsync`, waited for: the `UserConsentVerifierAvailability` code.
    fn check_availability(&self) -> Result<i32, String>;
    /// The verification prompt, waited for until the user answers: the
    /// `UserConsentVerificationResult` code.
    fn request_verification(&self, message: &str, window: Option<isize>) -> Result<i32, String>;
}

/// Our outcome of a `UserConsentVerificationResult` code. Exhaustively tested: only `Verified`
/// (0) is [`VerificationOutcome::Verified`].
pub(crate) fn outcome_from_code(code: i32) -> VerificationOutcome {
    match UserConsentVerificationResult(code) {
        UserConsentVerificationResult::Verified => VerificationOutcome::Verified,
        UserConsentVerificationResult::Canceled => VerificationOutcome::Cancelled,
        UserConsentVerificationResult::DeviceNotPresent => {
            VerificationOutcome::Unavailable("no verification device (DeviceNotPresent)".into())
        }
        UserConsentVerificationResult::NotConfiguredForUser => VerificationOutcome::Unavailable(
            "Windows Hello is not set up (NotConfiguredForUser)".into(),
        ),
        UserConsentVerificationResult::DisabledByPolicy => {
            VerificationOutcome::Unavailable("disabled by policy (DisabledByPolicy)".into())
        }
        UserConsentVerificationResult::DeviceBusy => {
            VerificationOutcome::Failed("the device is busy (DeviceBusy)".into())
        }
        UserConsentVerificationResult::RetriesExhausted => {
            VerificationOutcome::Failed("too many attempts (RetriesExhausted)".into())
        }
        UserConsentVerificationResult(other) => {
            VerificationOutcome::Failed(format!("unknown verification result {other}"))
        }
    }
}

/// Our availability of a `UserConsentVerifierAvailability` code; an unknown code is
/// [`VerifierAvailability::Unknown`].
pub(crate) fn availability_from_code(code: i32) -> VerifierAvailability {
    match UserConsentVerifierAvailability(code) {
        UserConsentVerifierAvailability::Available => VerifierAvailability::Available,
        UserConsentVerifierAvailability::DeviceNotPresent => VerifierAvailability::DeviceNotPresent,
        UserConsentVerifierAvailability::NotConfiguredForUser => {
            VerifierAvailability::NotConfigured
        }
        UserConsentVerifierAvailability::DisabledByPolicy => VerifierAvailability::DisabledByPolicy,
        UserConsentVerifierAvailability::DeviceBusy => VerifierAvailability::DeviceBusy,
        _ => VerifierAvailability::Unknown,
    }
}

// ---- the real system calls -------------------------------------------------------------------

/// [`ConsentApi`] on WinRT.
struct WinRtConsent;

fn hresult(what: &str, error: &windows::core::Error) -> String {
    format!("{what} failed: {:#010x}", error.code().0)
}

/// The type `T` a function returns in a `Result`, as a marker: lets the interop call (generic in
/// the interface it returns) produce exactly the `IAsyncOperation` type that
/// `RequestVerificationAsync` is declared with, without naming the `windows-future` crate (not a
/// dependency of ours, D66). `RequestVerificationAsync` itself is never called.
fn result_type<T>(_: fn(&HSTRING) -> windows::core::Result<T>) -> PhantomData<T> {
    PhantomData
}

/// `RequestVerificationForWindowAsync::<T>`.
///
/// # Safety
///
/// `window` must be a window handle (it may be stale: the system then fails the call).
unsafe fn request_for_window<T: Interface>(
    _: PhantomData<T>,
    interop: &IUserConsentVerifierInterop,
    window: HWND,
    message: &HSTRING,
) -> windows::core::Result<T> {
    // SAFETY: forwarded from the caller; `message` lives for the whole call.
    unsafe { interop.RequestVerificationForWindowAsync::<T>(window, message) }
}

impl ConsentApi for WinRtConsent {
    fn check_availability(&self) -> Result<i32, String> {
        let operation = UserConsentVerifier::CheckAvailabilityAsync()
            .map_err(|e| hresult("CheckAvailabilityAsync", &e))?;
        let availability = operation
            .join()
            .map_err(|e| hresult("CheckAvailabilityAsync (result)", &e))?;
        Ok(availability.0)
    }

    fn request_verification(&self, message: &str, window: Option<isize>) -> Result<i32, String> {
        let window = match window {
            Some(handle) => HWND(handle as *mut std::ffi::c_void),
            // SAFETY: no arguments; the result may be null.
            None => unsafe { GetForegroundWindow() },
        };
        if window.0.is_null() {
            return Err("no window to attach the verification prompt to".into());
        }
        let interop = windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
            .map_err(|e| hresult("IUserConsentVerifierInterop", &e))?;
        let message = HSTRING::from(message);
        let kind = result_type(UserConsentVerifier::RequestVerificationAsync);
        // SAFETY: `window` is a window handle given by the app or just read from the system; a
        // stale one makes the call fail, which is an error here.
        let operation = unsafe { request_for_window(kind, &interop, window, &message) }
            .map_err(|e| hresult("RequestVerificationForWindowAsync", &e))?;
        let result = operation
            .join()
            .map_err(|e| hresult("RequestVerificationForWindowAsync (result)", &e))?;
        Ok(result.0)
    }
}

// ---- the verifier ----------------------------------------------------------------------------

/// Clears the pending flag when dropped (also when the thread unwinds).
struct Pending(Arc<AtomicBool>);

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Windows Hello for [`UserVerifier`]. See the [module documentation](self).
///
/// Dropping the value does not wait for a prompt on screen: its thread ends when the user answers,
/// and calls the handler then (the app may be gone by that time; the handler must cope, as it
/// does when the mailbox is closed).
pub struct WindowsUserVerifier {
    api: Arc<dyn ConsentApi>,
    handler: Arc<Mutex<VerificationHandler>>,
    pending: Arc<AtomicBool>,
}

impl WindowsUserVerifier {
    /// A verifier whose answers go to `handler`. Starts nothing until asked.
    pub fn new(handler: VerificationHandler) -> Self {
        Self::with_api(Arc::new(WinRtConsent), handler)
    }

    pub(crate) fn with_api(api: Arc<dyn ConsentApi>, handler: VerificationHandler) -> Self {
        Self {
            api,
            handler: Arc::new(Mutex::new(handler)),
            pending: Arc::new(AtomicBool::new(false)),
        }
    }

    /// True while a request has not been answered yet.
    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }
}

impl UserVerifier for WindowsUserVerifier {
    fn availability(&mut self) -> VerifierAvailability {
        let (tx, rx) = mpsc::channel();
        let api = Arc::clone(&self.api);
        let started = thread::Builder::new()
            .name("aegis-hello-check".to_owned())
            .spawn(move || {
                let answer = catch_unwind(AssertUnwindSafe(|| api.check_availability()))
                    .unwrap_or_else(|_| Err("the availability check panicked".to_owned()));
                // the caller may have stopped waiting
                let _ = tx.send(answer);
            });
        if started.is_err() {
            return VerifierAvailability::Unknown;
        }
        match rx.recv_timeout(AVAILABILITY_TIMEOUT) {
            Ok(Ok(code)) => availability_from_code(code),
            Ok(Err(_)) | Err(_) => VerifierAvailability::Unknown,
        }
    }

    fn request(
        &mut self,
        token: VerifyToken,
        message: &str,
        window: Option<isize>,
    ) -> Result<(), PlatformError> {
        if self
            .pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(PlatformError::failed(
                "a verification is already being asked",
            ));
        }
        let pending = Pending(Arc::clone(&self.pending));
        let api = Arc::clone(&self.api);
        let handler = Arc::clone(&self.handler);
        let message = message.to_owned();
        let started = thread::Builder::new()
            .name("aegis-hello".to_owned())
            .spawn(move || {
                let answer = catch_unwind(AssertUnwindSafe(|| {
                    api.request_verification(&message, window)
                }))
                .unwrap_or_else(|_| Err("the verification panicked".to_owned()));
                let outcome = match answer {
                    Ok(code) => outcome_from_code(code),
                    Err(detail) => VerificationOutcome::Failed(detail),
                };
                // free for the next request before the app hears the answer
                drop(pending);
                let handler = handler.lock().unwrap_or_else(PoisonError::into_inner);
                handler(Verification { token, outcome });
            });
        // a thread that did not start dropped its closure, and the guard in it cleared the flag
        started.map(|_| ()).map_err(|e| {
            PlatformError::failed(format!("the verification thread could not start: {e}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codes the system documents, 0 to 6, plus some it does not.
    const CODES: std::ops::RangeInclusive<i32> = -3..=12;

    #[test]
    fn only_the_verified_code_verifies() {
        for code in CODES.chain([i32::MIN, i32::MAX]) {
            let outcome = outcome_from_code(code);
            assert_eq!(outcome.is_verified(), code == 0, "{code}: {outcome:?}");
        }
    }

    #[test]
    fn each_documented_code_has_its_outcome() {
        assert_eq!(outcome_from_code(0), VerificationOutcome::Verified);
        assert!(matches!(
            outcome_from_code(1),
            VerificationOutcome::Unavailable(_)
        ));
        assert!(matches!(
            outcome_from_code(2),
            VerificationOutcome::Unavailable(_)
        ));
        assert!(matches!(
            outcome_from_code(3),
            VerificationOutcome::Unavailable(_)
        ));
        assert!(matches!(
            outcome_from_code(4),
            VerificationOutcome::Failed(_)
        ));
        assert!(matches!(
            outcome_from_code(5),
            VerificationOutcome::Failed(_)
        ));
        assert_eq!(outcome_from_code(6), VerificationOutcome::Cancelled);
        for code in [-1, 7, 99, i32::MIN, i32::MAX] {
            assert!(
                matches!(outcome_from_code(code), VerificationOutcome::Failed(_)),
                "{code}"
            );
        }
        // the constants of the crate are the values relied on above
        assert_eq!(UserConsentVerificationResult::Verified.0, 0);
        assert_eq!(UserConsentVerificationResult::DeviceNotPresent.0, 1);
        assert_eq!(UserConsentVerificationResult::NotConfiguredForUser.0, 2);
        assert_eq!(UserConsentVerificationResult::DisabledByPolicy.0, 3);
        assert_eq!(UserConsentVerificationResult::DeviceBusy.0, 4);
        assert_eq!(UserConsentVerificationResult::RetriesExhausted.0, 5);
        assert_eq!(UserConsentVerificationResult::Canceled.0, 6);
    }

    #[test]
    fn each_availability_code_has_its_value() {
        let expected = [
            (0, VerifierAvailability::Available),
            (1, VerifierAvailability::DeviceNotPresent),
            (2, VerifierAvailability::NotConfigured),
            (3, VerifierAvailability::DisabledByPolicy),
            (4, VerifierAvailability::DeviceBusy),
        ];
        for code in CODES.chain([i32::MIN, i32::MAX]) {
            let want = expected
                .iter()
                .find(|(c, _)| *c == code)
                .map_or(VerifierAvailability::Unknown, |(_, a)| *a);
            assert_eq!(availability_from_code(code), want, "{code}");
            assert_eq!(availability_from_code(code).is_available(), code == 0);
        }
    }

    /// A fake system: availability and verification answer what the test says, and the
    /// verification waits until the test releases it.
    struct FakeApi {
        availability: Result<i32, String>,
        release: Mutex<mpsc::Receiver<Result<i32, String>>>,
        asked: Mutex<Vec<(String, Option<isize>)>>,
        panic_on_request: bool,
    }

    impl ConsentApi for FakeApi {
        fn check_availability(&self) -> Result<i32, String> {
            self.availability.clone()
        }

        fn request_verification(
            &self,
            message: &str,
            window: Option<isize>,
        ) -> Result<i32, String> {
            self.asked
                .lock()
                .unwrap()
                .push((message.to_owned(), window));
            assert!(!self.panic_on_request, "a fake failure");
            self.release
                .lock()
                .unwrap()
                .recv()
                .unwrap_or(Err("released".into()))
        }
    }

    struct Rig {
        verifier: WindowsUserVerifier,
        api: Arc<FakeApi>,
        release: mpsc::Sender<Result<i32, String>>,
        answers: mpsc::Receiver<Verification>,
    }

    fn rig(availability: Result<i32, String>, panic_on_request: bool) -> Rig {
        let (release, release_rx) = mpsc::channel();
        let api = Arc::new(FakeApi {
            availability,
            release: Mutex::new(release_rx),
            asked: Mutex::new(Vec::new()),
            panic_on_request,
        });
        let (tx, answers) = mpsc::channel();
        let verifier = WindowsUserVerifier::with_api(
            Arc::clone(&api) as Arc<dyn ConsentApi>,
            Box::new(move |answer| {
                let _ = tx.send(answer);
            }),
        );
        Rig {
            verifier,
            api,
            release,
            answers,
        }
    }

    const WAIT: Duration = Duration::from_secs(10);

    #[test]
    fn availability_maps_the_answer_and_an_error_is_unknown() {
        assert_eq!(
            rig(Ok(0), false).verifier.availability(),
            VerifierAvailability::Available
        );
        assert_eq!(
            rig(Ok(2), false).verifier.availability(),
            VerifierAvailability::NotConfigured
        );
        assert_eq!(
            rig(Err("0x80004005".into()), false).verifier.availability(),
            VerifierAvailability::Unknown
        );
    }

    #[test]
    fn a_request_returns_at_once_and_the_answer_comes_with_its_token() {
        let mut rig = rig(Ok(0), false);
        rig.verifier
            .request(7, "Unlock the test", Some(0x1234))
            .unwrap();
        assert!(rig.verifier.is_pending());
        // nothing answered while the prompt is "on screen"
        assert!(rig.answers.recv_timeout(Duration::from_millis(50)).is_err());
        rig.release.send(Ok(0)).unwrap();
        let answer = rig.answers.recv_timeout(WAIT).unwrap();
        assert_eq!(
            answer,
            Verification {
                token: 7,
                outcome: VerificationOutcome::Verified
            }
        );
        assert!(!rig.verifier.is_pending());
        assert_eq!(
            rig.api.asked.lock().unwrap().as_slice(),
            &[("Unlock the test".to_owned(), Some(0x1234))]
        );
    }

    #[test]
    fn a_second_request_while_one_is_pending_is_refused() {
        let mut rig = rig(Ok(0), false);
        rig.verifier.request(1, "first", None).unwrap();
        assert!(rig.verifier.request(2, "second", None).is_err());
        rig.release.send(Ok(6)).unwrap();
        let answer = rig.answers.recv_timeout(WAIT).unwrap();
        assert_eq!(answer.token, 1);
        assert_eq!(answer.outcome, VerificationOutcome::Cancelled);
        // only the first one reached the system, and no answer for the refused one
        assert_eq!(rig.api.asked.lock().unwrap().len(), 1);
        assert!(rig.answers.recv_timeout(Duration::from_millis(50)).is_err());
        // free again once answered
        rig.verifier.request(3, "third", None).unwrap();
        rig.release.send(Ok(0)).unwrap();
        assert_eq!(rig.answers.recv_timeout(WAIT).unwrap().token, 3);
    }

    #[test]
    fn an_error_or_an_unknown_code_is_never_verified() {
        let mut rig = rig(Ok(0), false);
        for (token, answer) in [
            (1, Err("0x80070005".to_owned())),
            (2, Ok(4)),
            (3, Ok(5)),
            (4, Ok(42)),
            (5, Ok(-1)),
            (6, Ok(1)),
        ] {
            rig.verifier.request(token, "m", None).unwrap();
            rig.release.send(answer).unwrap();
            let got = rig.answers.recv_timeout(WAIT).unwrap();
            assert_eq!(got.token, token);
            assert!(!got.outcome.is_verified(), "{got:?}");
        }
    }

    #[test]
    fn a_panic_of_the_system_call_is_a_failure_and_frees_the_verifier() {
        let mut rig = rig(Ok(0), true);
        rig.verifier.request(9, "m", None).unwrap();
        let got = rig.answers.recv_timeout(WAIT).unwrap();
        assert_eq!(got.token, 9);
        assert!(matches!(got.outcome, VerificationOutcome::Failed(_)));
        assert!(!rig.verifier.is_pending());
    }

    #[test]
    fn the_real_availability_query_does_not_panic() {
        // shows nothing (CheckAvailabilityAsync only); nothing is asserted about the value.
        // `request` of the real verifier is never called by any test.
        let mut verifier = WindowsUserVerifier::new(Box::new(|_| {}));
        let _ = verifier.availability();
        assert!(!verifier.is_pending());
    }
}
