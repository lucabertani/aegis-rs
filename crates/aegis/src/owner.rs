//! Windows Hello's prompt and the file dialogs belong to the main window.
//!
//! The app has a hook for it (`App::set_verification_window`) but the runner owns the app, so
//! the executable cannot call it. These wrappers do the same from the outside: at every request
//! they ask the GUI for the handle of the main window, as it is at that moment (there is none
//! in the tray), and pass it on. With no window the platform's own default stays.

use std::sync::Arc;

use aegis_platform::{
    FilePicker, PickRequest, PickTexts, PickToken, PlatformError, UserVerifier,
    VerifierAvailability, VerifyToken,
};

/// Gives the handle of the main window (an `HWND` as an integer), when there is one.
pub type OwnerWindow = Arc<dyn Fn() -> Option<isize> + Send + Sync>;

/// A file picker that can be told which window its dialogs are modal to.
pub trait OwnedDialogs: FilePicker {
    /// Sets the owner of the next dialogs.
    fn set_owner(&mut self, window: Option<isize>);
}

/// A [`FilePicker`] that sets the owner of its dialogs from the main window at every request.
pub struct OwnedPicker<P> {
    inner: P,
    owner: OwnerWindow,
}

impl<P: OwnedDialogs> OwnedPicker<P> {
    /// Wraps `inner`.
    pub fn new(inner: P, owner: OwnerWindow) -> Self {
        Self { inner, owner }
    }
}

impl<P: OwnedDialogs> FilePicker for OwnedPicker<P> {
    fn request(&mut self, token: PickToken, request: PickRequest, texts: PickTexts) {
        self.inner.set_owner((self.owner)());
        self.inner.request(token, request, texts);
    }
}

/// A [`UserVerifier`] that attaches the prompt to the main window when the app names none.
pub struct OwnedVerifier<V> {
    inner: V,
    owner: OwnerWindow,
}

impl<V: UserVerifier> OwnedVerifier<V> {
    /// Wraps `inner`.
    pub fn new(inner: V, owner: OwnerWindow) -> Self {
        Self { inner, owner }
    }
}

impl<V: UserVerifier> UserVerifier for OwnedVerifier<V> {
    fn availability(&mut self) -> VerifierAvailability {
        self.inner.availability()
    }

    fn request(
        &mut self,
        token: VerifyToken,
        message: &str,
        window: Option<isize>,
    ) -> Result<(), PlatformError> {
        let window = window.or_else(|| (self.owner)());
        self.inner.request(token, message, window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_picker_gets_the_window_as_it_is_at_each_request() {
        // the fake must be `Send`, so its log is global to the test
        use std::sync::Mutex;
        static LOG: Mutex<Vec<(Option<isize>, PickToken, String)>> = Mutex::new(Vec::new());
        struct Fake(Option<isize>);
        impl FilePicker for Fake {
            fn request(&mut self, token: PickToken, _request: PickRequest, texts: PickTexts) {
                LOG.lock().expect("log").push((self.0, token, texts.title));
            }
        }
        impl OwnedDialogs for Fake {
            fn set_owner(&mut self, window: Option<isize>) {
                self.0 = window;
            }
        }
        let current = Arc::new(Mutex::new(Some(10isize)));
        let seen = Arc::clone(&current);
        let mut picker =
            OwnedPicker::new(Fake(None), Arc::new(move || *seen.lock().expect("window")));
        let titled = |title: &str| PickTexts {
            title: title.to_owned(),
            ..PickTexts::default()
        };
        picker.request(1, PickRequest::OpenDatabase, titled("first"));
        *current.lock().expect("window") = None;
        picker.request(2, PickRequest::OpenKeyFile, titled("second"));
        // the texts of each request reach the real picker untouched
        assert_eq!(
            *LOG.lock().expect("log"),
            [
                (Some(10), 1, "first".to_owned()),
                (None, 2, "second".to_owned())
            ]
        );
    }

    struct FakeVerifier {
        windows: Arc<std::sync::Mutex<Vec<Option<isize>>>>,
    }

    impl UserVerifier for FakeVerifier {
        fn availability(&mut self) -> VerifierAvailability {
            VerifierAvailability::Available
        }

        fn request(
            &mut self,
            _token: VerifyToken,
            _message: &str,
            window: Option<isize>,
        ) -> Result<(), PlatformError> {
            self.windows.lock().expect("windows").push(window);
            Ok(())
        }
    }

    #[test]
    fn the_verifier_uses_the_main_window_unless_the_app_names_one() {
        let windows = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut verifier = OwnedVerifier::new(
            FakeVerifier {
                windows: Arc::clone(&windows),
            },
            Arc::new(|| Some(42)),
        );
        assert!(verifier.availability().is_available());
        verifier.request(1, "m", None).expect("request");
        verifier.request(2, "m", Some(7)).expect("request");
        assert_eq!(*windows.lock().expect("windows"), [Some(42), Some(7)]);
    }

    #[test]
    fn with_no_main_window_the_platform_default_stays() {
        let windows = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut verifier = OwnedVerifier::new(
            FakeVerifier {
                windows: Arc::clone(&windows),
            },
            Arc::new(|| None),
        );
        verifier.request(1, "m", None).expect("request");
        assert_eq!(*windows.lock().expect("windows"), [None]);
    }
}
