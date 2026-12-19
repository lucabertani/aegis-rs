//! The file dialogs (M2.7 of `PLAN-MACOS.md`): `NSOpenPanel` and `NSSavePanel`, as a sheet of the
//! main window.
//!
//! - [`request`](FilePicker::request) never blocks: the dialog is made on the main thread, which
//!   goes on serving the windows while it is open, and the answer comes from there. The
//!   [`PickHandler`] is called exactly once per request: `None` on cancel and on any failure.
//! - One dialog at a time. A request while a dialog is open is answered at once with `None`.
//! - The owner is the number of a window, looked up when the dialog opens. Without it (or when it
//!   is gone) the dialog is a window of its own.
//! - macOS has no list of file types in these dialogs: when a request has more than one, the list
//!   is put under the files, as programs do there. What is not of the chosen type is dimmed.
//!   This goes by the extension of the name, as on Windows, and not by the type macOS gives to
//!   the file: `.key` belongs to Keynote there.
//! - A bundle (an application, some documents) looks like a file but is a folder: it cannot be
//!   chosen, as nothing here can read it.
//! - A path picked is not secret but is never logged here.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use block2::RcBlock;
use objc2::rc::{Retained, Weak};
use objc2::runtime::{AnyClass, AnyObject, ProtocolObject};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplication, NSModalResponse, NSModalResponseOK, NSOpenPanel, NSOpenSavePanelDelegate,
    NSPopUpButton, NSSavePanel, NSView, NSWorkspace,
};
use objc2_foundation::{
    NSArray, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString, NSURL,
};

use super::mainthread::on_main_thread;
use crate::filedialog::{DialogKind, DialogSpec, Filter, spec_for};
use crate::{FilePicker, PickHandler, PickRequest, PickTexts, PickToken, Picked};

// `UTType`, used by name below.
#[link(name = "UniformTypeIdentifiers", kind = "framework")]
unsafe extern "C" {}

/// File dialogs for [`FilePicker`]. See the [module documentation](self).
pub struct MacFilePicker {
    handler: Arc<Mutex<PickHandler>>,
    /// The number of the owner window; 0 is no window.
    owner: AtomicIsize,
    pending: Arc<AtomicBool>,
}

impl MacFilePicker {
    /// A picker whose outcomes go to `handler`. Starts nothing until asked.
    pub fn new(handler: PickHandler) -> Self {
        Self {
            handler: Arc::new(Mutex::new(handler)),
            owner: AtomicIsize::new(0),
            pending: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The window the next dialogs belong to (its number, `NSWindow.windowNumber`), or `None`.
    pub fn set_owner_window(&self, window: Option<isize>) {
        self.owner.store(window.unwrap_or(0), Ordering::Release);
    }

    /// The right to answer `token`, or `None`, with the answer already given, while a dialog is
    /// open.
    fn start(&self, token: PickToken) -> Option<Reply> {
        let free = self
            .pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        let reply = Reply {
            token,
            path: None,
            handler: Arc::clone(&self.handler),
            pending: free.then(|| Arc::clone(&self.pending)),
        };
        free.then_some(reply)
    }
}

impl FilePicker for MacFilePicker {
    fn request(&mut self, token: PickToken, request: PickRequest, texts: PickTexts) {
        let Some(reply) = self.start(token) else {
            return;
        };
        let spec = spec_for(&request, &texts);
        let owner = self.owner.load(Ordering::Acquire);
        on_main_thread(move |main_thread| show(&spec, owner, reply, main_thread));
    }
}

/// The answer to one request, given when this is dropped: whatever happens there is one.
struct Reply {
    token: PickToken,
    path: Option<PathBuf>,
    handler: Arc<Mutex<PickHandler>>,
    /// The mark of the open dialog, for the request that has it.
    pending: Option<Arc<AtomicBool>>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        // cleared before the handler is called, so the app can ask again from the answer
        if let Some(pending) = &self.pending {
            pending.store(false, Ordering::Release);
        }
        let handler = self.handler.lock().unwrap_or_else(PoisonError::into_inner);
        handler(Picked {
            token: self.token,
            path: self.path.take(),
        });
    }
}

// ---- which files can be chosen ----------------------------------------------------------------

/// The extensions of a pattern of [`Filter`] (`*.keyx;*.key`), without the dot. None: every file.
fn extensions_of(pattern: &str) -> Vec<&str> {
    let extensions = pattern.split(';').filter_map(|one| one.strip_prefix("*."));
    if extensions.clone().any(|extension| extension == "*") {
        return Vec::new();
    }
    extensions.collect()
}

/// Whether the name of `path` is one `pattern` asks for, in capital letters or not.
fn matches(path: &Path, pattern: &str) -> bool {
    let extensions = extensions_of(pattern);
    extensions.is_empty()
        || path
            .extension()
            .is_some_and(|had| extensions.iter().any(|one| had.eq_ignore_ascii_case(one)))
}

/// What the dialog asks while it is open.
struct Ivars {
    patterns: Vec<&'static str>,
    chosen: Cell<usize>,
    /// The dialog keeps this object weakly too: it lives as long as the block of the answer.
    panel: Weak<NSSavePanel>,
}

define_class!(
    // SAFETY: `NSObject` has no rule for subclasses, and the class has no `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "AegisFileTypes"]
    #[ivars = Ivars]
    struct FileTypes;

    // SAFETY: `NSObjectProtocol` asks nothing.
    unsafe impl NSObjectProtocol for FileTypes {}

    // SAFETY: the method has the signature of the protocol.
    unsafe impl NSOpenSavePanelDelegate for FileTypes {
        #[unsafe(method(panel:shouldEnableURL:))]
        fn panel_should_enable_url(&self, _panel: &AnyObject, url: &NSURL) -> bool {
            self.can_be_chosen(url)
        }
    }

    impl FileTypes {
        // SAFETY: an action of a control: one object argument, nothing returned.
        #[unsafe(method(typeChosen:))]
        fn type_chosen(&self, list: &NSPopUpButton) {
            let chosen = usize::try_from(list.indexOfSelectedItem()).unwrap_or(0);
            self.ivars().chosen.set(chosen);
            if let Some(panel) = self.ivars().panel.load() {
                panel.validateVisibleColumns();
            }
        }
    }
);

impl FileTypes {
    fn new(
        filters: &[Filter],
        panel: &Retained<NSSavePanel>,
        main_thread: MainThreadMarker,
    ) -> Retained<Self> {
        let this = Self::alloc(main_thread).set_ivars(Ivars {
            patterns: filters.iter().map(|filter| filter.pattern).collect(),
            chosen: Cell::new(0),
            panel: Weak::from_retained(panel),
        });
        // SAFETY: `init` of `NSObject`, on an object just allocated.
        unsafe { msg_send![super(this), init] }
    }

    /// Folders always, to go into them; the files of the chosen type.
    fn can_be_chosen(&self, url: &NSURL) -> bool {
        let Some(path) = url.to_file_path() else {
            return false;
        };
        if path.is_dir() {
            return url
                .path()
                .is_some_and(|path| !NSWorkspace::sharedWorkspace().isFilePackageAtPath(&path));
        }
        let ivars = self.ivars();
        ivars
            .patterns
            .get(ivars.chosen.get())
            .is_none_or(|pattern| matches(&path, pattern))
    }
}

// ---- the dialog -------------------------------------------------------------------------------

/// Opens the dialog `spec` asks for; `reply` gets the answer when the user has chosen.
fn show(spec: &DialogSpec, owner: isize, reply: Reply, main_thread: MainThreadMarker) {
    let app = NSApplication::sharedApplication(main_thread);
    let panel = match spec.kind {
        DialogKind::Open => {
            let panel = NSOpenPanel::openPanel(main_thread);
            panel.setCanChooseFiles(true);
            panel.setCanChooseDirectories(false);
            panel.setAllowsMultipleSelection(false);
            panel.into_super()
        }
        DialogKind::Save => {
            let panel = NSSavePanel::savePanel(main_thread);
            panel.setCanCreateDirectories(true);
            panel.setExtensionHidden(false);
            // the tags would have to be written by Aegis after the file
            panel.setShowsTagField(false);
            panel
        }
    };
    if let Some(title) = &spec.title {
        // a sheet has no title bar: the line above the files says what the dialog is for
        let title = NSString::from_str(title);
        panel.setTitle(Some(&title));
        panel.setMessage(Some(&title));
    }
    if let Some(name) = &spec.file_name {
        panel.setNameFieldStringValue(&NSString::from_str(name));
    }
    if let Some(extension) = spec.default_extension {
        require_extension(&panel, extension);
    }
    let types = (spec.kind == DialogKind::Open).then(|| {
        let types = FileTypes::new(&spec.filters, &panel, main_thread);
        // SAFETY: the object is a delegate of these dialogs and outlives the dialog's use of it
        // (the block below holds it); the dialog does not retain it.
        unsafe { panel.setDelegate(Some(ProtocolObject::from_ref(&*types))) };
        if spec.filters.len() > 1 {
            panel.setAccessoryView(Some(&type_list(&spec.filters, &types, main_thread)));
            if let Some(panel) = panel.downcast_ref::<NSOpenPanel>() {
                panel.setAccessoryViewDisclosed(true);
            }
        }
        types
    });

    // taken out by the answer: the block holds the dialog, and the dialog the block, until then
    let open = RefCell::new(Some((panel.clone(), types, reply)));
    let answer = RcBlock::new(move |response: NSModalResponse| {
        let Some((panel, types, mut reply)) = open.borrow_mut().take() else {
            return;
        };
        if response == NSModalResponseOK {
            reply.path = panel.URL().and_then(|url| url.to_file_path());
        }
        // SAFETY: no delegate: nothing to be asked any more.
        unsafe { panel.setDelegate(None) };
        panel.orderOut(None);
        drop(types);
        drop(reply);
    });
    match app.windowWithWindowNumber(owner) {
        Some(window) if owner != 0 && window.isVisible() => {
            panel.beginSheetModalForWindow_completionHandler(&window, &answer);
        }
        _ => {
            app.activate();
            panel.beginWithCompletionHandler(&answer);
        }
    }
}

/// The name typed ends with `extension`: macOS adds it, and asks before replacing the file that
/// has the whole name.
fn require_extension(panel: &NSSavePanel, extension: &str) {
    let Some(class) = AnyClass::get(c"UTType") else {
        return;
    };
    // SAFETY: `+[UTType typeWithFilenameExtension:]` takes a string and gives a type or nil.
    let kind: Option<Retained<AnyObject>> =
        unsafe { msg_send![class, typeWithFilenameExtension: &*NSString::from_str(extension)] };
    if let Some(kind) = kind {
        let kinds = NSArray::from_retained_slice(&[kind]);
        // SAFETY: `-[NSSavePanel setAllowedContentTypes:]` takes an array of `UTType`.
        let () = unsafe { msg_send![panel, setAllowedContentTypes: &*kinds] };
    }
}

/// The list of the file types, for the place under the files.
fn type_list(
    filters: &[Filter],
    types: &FileTypes,
    main_thread: MainThreadMarker,
) -> Retained<NSView> {
    const SIDE: f64 = 20.0;
    const ABOVE: f64 = 8.0;
    let nothing = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(0.0, 0.0));
    let list =
        NSPopUpButton::initWithFrame_pullsDown(NSPopUpButton::alloc(main_thread), nothing, false);
    for filter in filters {
        list.addItemWithTitle(&NSString::from_str(&filter.name));
    }
    // SAFETY: the action is one of `FileTypes`, which lives as long as the dialog.
    unsafe {
        list.setTarget(Some(types));
        list.setAction(Some(sel!(typeChosen:)));
    }
    list.sizeToFit();
    let size = list.frame().size;
    list.setFrameOrigin(NSPoint::new(SIDE, ABOVE));
    let view = NSView::initWithFrame(
        NSView::alloc(main_thread),
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(size.width + 2.0 * SIDE, size.height + 2.0 * ABOVE),
        ),
    );
    view.addSubview(&list);
    view
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Receiver};

    use super::*;

    fn picker() -> (MacFilePicker, Receiver<Picked>) {
        let (sender, answers) = mpsc::channel();
        let picker = MacFilePicker::new(Box::new(move |picked| {
            sender.send(picked).expect("the test waits");
        }));
        (picker, answers)
    }

    #[test]
    fn a_pattern_gives_its_extensions() {
        assert_eq!(extensions_of("*.kdbx"), ["kdbx"]);
        assert_eq!(extensions_of("*.keyx;*.key"), ["keyx", "key"]);
        assert!(extensions_of("*.*").is_empty());
    }

    #[test]
    fn a_file_is_of_a_type_by_its_extension() {
        let file = |name: &str| Path::new("/x").join(name);
        assert!(matches(&file("a.kdbx"), "*.kdbx"));
        assert!(matches(&file("a.KDBX"), "*.kdbx"));
        assert!(matches(&file("a.b.key"), "*.keyx;*.key"));
        for name in ["a.txt", "kdbx", ".kdbx", "a.kdbx.bak", "a.kdbxx"] {
            assert!(!matches(&file(name), "*.kdbx"), "{name}");
        }
        for name in ["a.txt", "a", ".hidden"] {
            assert!(matches(&file(name), "*.*"), "{name}");
        }
    }

    #[test]
    fn every_request_is_answered_once_and_a_second_one_is_cancelled() {
        let (picker, answers) = picker();
        let mut first = picker.start(1).expect("no dialog is open");
        assert!(picker.start(2).is_none());
        let second = answers.try_recv().expect("answered at once");
        assert_eq!((second.token, second.path), (2, None));
        assert!(picker.start(3).is_none(), "the first is still open");
        assert_eq!(answers.try_recv().expect("the third").token, 3);

        first.path = Some(PathBuf::from("/x/a.kdbx"));
        drop(first);
        let answer = answers.try_recv().expect("the first");
        assert_eq!(answer.token, 1);
        assert_eq!(answer.path, Some(PathBuf::from("/x/a.kdbx")));
        assert!(answers.try_recv().is_err(), "once");
        drop(picker.start(4).expect("free again"));
        assert_eq!(answers.try_recv().expect("a failure").path, None);
    }

    #[test]
    fn the_app_can_ask_again_from_the_answer() {
        let pending = Arc::new(AtomicBool::new(true));
        let seen = Arc::clone(&pending);
        let (sender, free) = mpsc::channel();
        drop(Reply {
            token: 1,
            path: None,
            handler: Arc::new(Mutex::new(Box::new(move |_| {
                sender
                    .send(!seen.load(Ordering::Acquire))
                    .expect("the test waits");
            }))),
            pending: Some(pending),
        });
        assert!(free.try_recv().expect("answered"));
    }
}
