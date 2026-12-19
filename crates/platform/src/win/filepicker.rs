//! Native file dialogs: `IFileOpenDialog` and `IFileSaveDialog`, each on a thread of its own.
//!
//! - [`FilePicker::request`] never blocks: it starts a thread, which initialises COM (single
//!   threaded apartment, as the dialogs require), shows the dialog, waits for the user, and calls
//!   the [`PickHandler`] with the token and the chosen path (`None` on cancel **and on any
//!   failure**: a handler is always called exactly once per accepted request).
//! - One dialog at a time. A request while a dialog is open is answered at once with `None`
//!   (as if cancelled) and nothing is shown.
//! - The owner window (optional, [`WindowsFilePicker::set_owner_window`]) makes the dialog modal
//!   to it. It is read when the request is made.
//! - **No visible string lives here.** Every request carries the [`PickTexts`] the app wrote in
//!   its current language (D79/258): the dialog's title and the name of each file type. An empty
//!   title keeps the system's default one; an empty file-type name shows the pattern itself
//!   (`*.kdbx`). What each request shows is the pure [`spec_for`], shared with macOS.
//! - The dialog options always include `FOS_FORCEFILESYSTEM` (a real path, never a library or
//!   virtual item). Open dialogs require the file to exist; save dialogs ask before overwriting
//!   and add the default extension when the user types none.
//! - A path picked is not secret but is never logged here.
//!
//! The dialog call sits behind the private [`DialogRunner`] trait so that the thread logic is
//! tested with a fake; the tests never show a dialog.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, FileOpenDialog,
    FileSaveDialog, IFileDialog, SIGDN_FILESYSPATH,
};
use windows::core::PCWSTR;

use super::wide;
use crate::filedialog::{DialogKind, DialogSpec, spec_for};
use crate::{FilePicker, PickHandler, PickRequest, PickTexts, PickToken, Picked};

/// Shows a dialog and waits for the answer: `Ok(None)` when the user cancelled, `Err` (a technical
/// detail, never shown) when the dialog could not be shown.
pub(crate) trait DialogRunner: Send + Sync + 'static {
    fn run(&self, spec: &DialogSpec, owner: Option<isize>) -> Result<Option<PathBuf>, String>;
}

/// File dialogs for [`FilePicker`]. See the [module documentation](self).
pub struct WindowsFilePicker {
    runner: Arc<dyn DialogRunner>,
    handler: Arc<Mutex<PickHandler>>,
    owner: Arc<AtomicIsize>,
    pending: Arc<AtomicBool>,
}

impl WindowsFilePicker {
    /// A picker whose outcomes go to `handler`. Starts nothing until asked.
    pub fn new(handler: PickHandler) -> Self {
        Self::with_runner(Arc::new(ComDialogs), handler)
    }

    pub(crate) fn with_runner(runner: Arc<dyn DialogRunner>, handler: PickHandler) -> Self {
        Self {
            runner,
            handler: Arc::new(Mutex::new(handler)),
            owner: Arc::new(AtomicIsize::new(0)),
            pending: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The window the next dialogs are modal to (a window handle as an integer, `HWND`), or
    /// `None` for no owner.
    pub fn set_owner_window(&self, window: Option<isize>) {
        self.owner.store(window.unwrap_or(0), Ordering::Release);
    }

    /// True while a dialog is open.
    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }
}

/// Clears the pending flag when dropped (also when the thread unwinds).
struct Pending(Arc<AtomicBool>);

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn answer(handler: &Mutex<PickHandler>, token: PickToken, path: Option<PathBuf>) {
    let handler = handler.lock().unwrap_or_else(PoisonError::into_inner);
    handler(Picked { token, path });
}

impl FilePicker for WindowsFilePicker {
    fn request(&mut self, token: PickToken, request: PickRequest, texts: PickTexts) {
        if self
            .pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // one dialog at a time: the later request is treated as cancelled
            answer(&self.handler, token, None);
            return;
        }
        let pending = Pending(Arc::clone(&self.pending));
        let runner = Arc::clone(&self.runner);
        let handler = Arc::clone(&self.handler);
        let owner = match self.owner.load(Ordering::Acquire) {
            0 => None,
            handle => Some(handle),
        };
        let spec = spec_for(&request, &texts);
        let started = thread::Builder::new()
            .name("aegis-file-dialog".to_owned())
            .spawn(move || {
                let path = catch_unwind(AssertUnwindSafe(|| runner.run(&spec, owner)))
                    .ok()
                    .and_then(Result::ok)
                    .flatten();
                // cleared before the handler is called, so the app can ask again from the answer
                drop(pending);
                answer(&handler, token, path);
            });
        if started.is_err() {
            // the closure (and `pending` with it) was dropped, which cleared the flag
            answer(&self.handler, token, None);
        }
    }
}

// ---- the real dialogs ------------------------------------------------------------------------

/// [`DialogRunner`] on the COM file dialogs.
struct ComDialogs;

impl DialogRunner for ComDialogs {
    fn run(&self, spec: &DialogSpec, owner: Option<isize>) -> Result<Option<PathBuf>, String> {
        // SAFETY: initialises COM for this thread only; balanced below when it succeeded.
        let initialised = unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).is_ok()
        };
        let result = show(spec, owner);
        if initialised {
            // SAFETY: balances the successful `CoInitializeEx` of this thread.
            unsafe { CoUninitialize() };
        }
        result
    }
}

fn describe(what: &str, error: &windows::core::Error) -> String {
    format!("{what} failed: {:#010x}", error.code().0)
}

fn show(spec: &DialogSpec, owner: Option<isize>) -> Result<Option<PathBuf>, String> {
    // SAFETY: plain COM activation of a system class, asking for the interface both dialog
    // classes implement.
    let dialog: IFileDialog = unsafe {
        match spec.kind {
            DialogKind::Open => CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER),
            DialogKind::Save => CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER),
        }
    }
    .map_err(|e| describe("CoCreateInstance", &e))?;

    // the wide strings must outlive `SetFileTypes`
    let names: Vec<Vec<u16>> = spec.filters.iter().map(|f| wide(&f.name)).collect();
    let patterns: Vec<Vec<u16>> = spec.filters.iter().map(|f| wide(f.pattern)).collect();
    let types: Vec<COMDLG_FILTERSPEC> = names
        .iter()
        .zip(&patterns)
        .map(|(name, pattern)| COMDLG_FILTERSPEC {
            pszName: PCWSTR(name.as_ptr()),
            pszSpec: PCWSTR(pattern.as_ptr()),
        })
        .collect();

    // SAFETY: `dialog` is a valid dialog; every pointer passed (the filter list, the strings it
    // points to, the extension and the name) is NUL-terminated and alive until the call returns
    // (the dialog copies them).
    unsafe {
        let mut options = dialog
            .GetOptions()
            .map_err(|e| describe("GetOptions", &e))?;
        options |= FOS_FORCEFILESYSTEM;
        options |= match spec.kind {
            DialogKind::Open => FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST,
            DialogKind::Save => FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST,
        };
        dialog
            .SetOptions(options)
            .map_err(|e| describe("SetOptions", &e))?;
        dialog
            .SetFileTypes(&types)
            .map_err(|e| describe("SetFileTypes", &e))?;
        dialog
            .SetFileTypeIndex(1)
            .map_err(|e| describe("SetFileTypeIndex", &e))?;
        if let Some(title) = &spec.title {
            let title = wide(title);
            dialog
                .SetTitle(PCWSTR(title.as_ptr()))
                .map_err(|e| describe("SetTitle", &e))?;
        }
        if let Some(extension) = spec.default_extension {
            let extension = wide(extension);
            dialog
                .SetDefaultExtension(PCWSTR(extension.as_ptr()))
                .map_err(|e| describe("SetDefaultExtension", &e))?;
        }
        if let Some(name) = &spec.file_name {
            let name = wide(name);
            dialog
                .SetFileName(PCWSTR(name.as_ptr()))
                .map_err(|e| describe("SetFileName", &e))?;
        }
    }

    let owner = owner.map(|handle| HWND(handle as *mut std::ffi::c_void));
    // SAFETY: the owner is a window handle the app gave (a stale one only makes the dialog
    // ownerless or fail); the call blocks this thread until the user answers.
    if let Err(error) = unsafe { dialog.Show(owner) } {
        return if error.code() == ERROR_CANCELLED.to_hresult() {
            Ok(None)
        } else {
            Err(describe("Show", &error))
        };
    }
    // SAFETY: the dialog was shown and accepted, so it has a result; the string the system
    // allocates is read once and freed with `CoTaskMemFree` as documented.
    unsafe {
        let item = dialog.GetResult().map_err(|e| describe("GetResult", &e))?;
        let name = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .map_err(|e| describe("GetDisplayName", &e))?;
        let units = name.as_wide();
        let path = if units.is_empty() {
            None
        } else {
            Some(PathBuf::from(OsString::from_wide(units)))
        };
        CoTaskMemFree(Some(name.0 as *const std::ffi::c_void));
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Texts that tell which of them ended up where.
    fn texts() -> PickTexts {
        PickTexts {
            title: "T".into(),
            database_filter: "DB".into(),
            key_file_filter: "KEY".into(),
            png_filter: "PNG".into(),
            all_files_filter: "ALL".into(),
        }
    }

    type Script = Box<dyn FnMut() -> Result<Option<PathBuf>, String> + Send>;

    /// Answers from a script; remembers what it was asked.
    struct Fake {
        answer: Mutex<Script>,
        seen: Mutex<Vec<(DialogSpec, Option<isize>)>>,
    }

    impl Fake {
        fn new(
            answer: impl FnMut() -> Result<Option<PathBuf>, String> + Send + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                answer: Mutex::new(Box::new(answer)),
                seen: Mutex::new(Vec::new()),
            })
        }
    }

    impl DialogRunner for Fake {
        fn run(&self, spec: &DialogSpec, owner: Option<isize>) -> Result<Option<PathBuf>, String> {
            self.seen.lock().expect("lock").push((spec.clone(), owner));
            (self.answer.lock().expect("lock"))()
        }
    }

    fn picker_with(fake: &Arc<Fake>) -> (WindowsFilePicker, mpsc::Receiver<Picked>) {
        let (tx, rx) = mpsc::channel();
        let runner: Arc<dyn DialogRunner> = Arc::clone(fake) as Arc<dyn DialogRunner>;
        let picker = WindowsFilePicker::with_runner(
            runner,
            Box::new(move |picked| {
                let _ = tx.send(picked);
            }),
        );
        (picker, rx)
    }

    const WAIT: Duration = Duration::from_secs(10);

    #[test]
    fn a_chosen_path_comes_back_with_the_token() {
        let fake = Fake::new(|| Ok(Some(PathBuf::from(r"C:\x\a.kdbx"))));
        let (mut picker, rx) = picker_with(&fake);
        picker.request(7, PickRequest::OpenDatabase, texts());
        let picked = rx.recv_timeout(WAIT).expect("answer");
        assert_eq!(picked.token, 7);
        assert_eq!(picked.path, Some(PathBuf::from(r"C:\x\a.kdbx")));
        let seen = fake.seen.lock().expect("lock");
        assert_eq!(seen[0].0, spec_for(&PickRequest::OpenDatabase, &texts()));
    }

    #[test]
    fn cancel_and_failure_and_panic_all_give_none() {
        for script in 0_u32..3 {
            let fake = Fake::new(move || match script {
                0 => Ok(None),
                1 => Err("boom".to_owned()),
                _ => panic!("dialog crashed"),
            });
            let (mut picker, rx) = picker_with(&fake);
            picker.request(u64::from(script), PickRequest::OpenIcon, texts());
            let picked = rx.recv_timeout(WAIT).expect("answer");
            assert_eq!(picked.token, u64::from(script));
            assert_eq!(picked.path, None, "script {script}");
            // the flag is cleared before the answer: a new request is accepted
            assert!(!picker.is_pending());
        }
    }

    #[test]
    fn request_does_not_block_and_a_second_one_is_cancelled() {
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let fake = Fake::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().expect("lock").recv();
            Ok(Some(PathBuf::from(r"C:\x\first")))
        });
        let (mut picker, rx) = picker_with(&fake);
        picker.request(1, PickRequest::OpenAttachment, texts());
        // we are here while the "dialog" is still open: the call did not block
        entered_rx.recv_timeout(WAIT).expect("dialog entered");
        assert!(picker.is_pending());
        picker.request(2, PickRequest::OpenIcon, texts());
        let second = rx.recv_timeout(WAIT).expect("second answered at once");
        assert_eq!((second.token, second.path), (2, None));
        assert_eq!(fake.seen.lock().expect("lock").len(), 1, "no second dialog");
        release_tx.send(()).expect("release");
        let first = rx.recv_timeout(WAIT).expect("first answered");
        assert_eq!(first.token, 1);
        assert_eq!(first.path, Some(PathBuf::from(r"C:\x\first")));
    }

    #[test]
    fn the_owner_window_is_given_to_the_dialog() {
        let fake = Fake::new(|| Ok(None));
        let (mut picker, rx) = picker_with(&fake);
        picker.request(1, PickRequest::OpenDatabase, texts());
        rx.recv_timeout(WAIT).expect("answer");
        picker.set_owner_window(Some(0x1234));
        picker.request(2, PickRequest::OpenDatabase, texts());
        rx.recv_timeout(WAIT).expect("answer");
        picker.set_owner_window(None);
        picker.request(3, PickRequest::OpenDatabase, texts());
        rx.recv_timeout(WAIT).expect("answer");
        let owners: Vec<_> = fake
            .seen
            .lock()
            .expect("lock")
            .iter()
            .map(|(_, owner)| *owner)
            .collect();
        assert_eq!(owners, [None, Some(0x1234), None]);
    }
}
