//! The clipboard (M2.5 of `PLAN-MACOS.md`): text, with the secrets marked and kept on this Mac,
//! cleared only if still ours.
//!
//! - [`copy`](Clipboard::copy) replaces the content with the text.
//! - Only when `sensitive` is true the content is for **this Mac only**
//!   (`NSPasteboardContentsCurrentHostOnly`: Universal Clipboard does not offer it to the other
//!   devices of the user) and carries the two marks of <https://nspasteboard.org> that clipboard
//!   managers look for: `ConcealedType` (a secret: not to be shown nor recorded) and
//!   `TransientType` (gone in a moment: not to be recorded). The marks are written **before** the
//!   text, so that the text never exists on the clipboard without them. They are a convention:
//!   a program may ignore them.
//! - After a successful copy the **change count** macOS gave to it is remembered. `clear` empties
//!   the clipboard only if the count is still that one; the content is never read and no copy of
//!   the text is kept. macOS has no lock on the clipboard: something copied in the instant between
//!   the check and the clearing would be lost.
//! - The text is a secret: it is never logged nor put in an error. What cannot be wiped: the
//!   memory of the system once the text is handed over, and what other programs read.
//!
//! The service is used on the app's thread, which has no autorelease pool of its own: each call
//! makes one, so that nothing with the text in it waits for the end of the thread to be freed.

use objc2::rc::{Retained, autoreleasepool};
use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions, NSPasteboardTypeString};
use objc2_foundation::{NSData, NSString};

use crate::{Clipboard, PlatformError};

/// The marks of a secret, in the order they are written.
const MARKS: [&str; 2] = [
    "org.nspasteboard.ConcealedType",
    "org.nspasteboard.TransientType",
];

/// The clipboard of macOS. See the [module documentation](self).
#[derive(Debug, Default)]
pub struct MacClipboard {
    /// The name of the clipboard; `None` is the one of the user. The tests have their own.
    name: Option<String>,
    /// The change count of our last copy, if it may still be on the clipboard.
    ours: Option<isize>,
}

impl MacClipboard {
    /// The clipboard of the user. Nothing is touched until a call is made.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asked for at every call: the object is not `Send`, and the system keeps one for each name.
    fn board(&self) -> Retained<NSPasteboard> {
        match &self.name {
            None => NSPasteboard::generalPasteboard(),
            Some(name) => NSPasteboard::pasteboardWithName(&NSString::from_str(name)),
        }
    }
}

impl Clipboard for MacClipboard {
    fn copy(&mut self, text: &str, sensitive: bool) -> Result<(), PlatformError> {
        autoreleasepool(|_| {
            let board = self.board();
            // what was ours is gone now, whatever happens next
            self.ours = None;
            let count = if sensitive {
                board.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly)
            } else {
                board.clearContents()
            };
            if !write(&board, text, sensitive) {
                // do not leave half of it (marks without the text); if somebody else has the
                // clipboard by now, which is also why a write fails, it is theirs
                if board.changeCount() == count {
                    board.clearContents();
                }
                return Err(PlatformError::failed("macOS refused the content"));
            }
            self.ours = Some(count);
            Ok(())
        })
    }

    fn clear(&mut self) {
        let Some(ours) = self.ours.take() else {
            return;
        };
        autoreleasepool(|_| {
            let board = self.board();
            if board.changeCount() == ours {
                board.clearContents();
            }
        });
    }
}

/// Writes the marks, for a secret, and then the text. False when macOS refuses one of them.
fn write(board: &NSPasteboard, text: &str, sensitive: bool) -> bool {
    let marks: &[&str] = if sensitive { &MARKS } else { &[] };
    // SAFETY: a constant of AppKit.
    let text_type = unsafe { NSPasteboardTypeString };
    marks.iter().all(|mark| {
        // only the presence of a mark counts
        board.setData_forType(Some(&NSData::with_bytes(&[])), &NSString::from_str(mark))
    }) && board.setData_forType(Some(&NSData::with_bytes(text.as_bytes())), text_type)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// A clipboard of the test: the one of the user is never touched.
    struct Private(MacClipboard);

    impl Private {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "io.github.lucabertani.aegis.test.{}.{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            Self(MacClipboard {
                name: Some(name),
                ours: None,
            })
        }

        fn text(&self) -> Option<String> {
            // SAFETY: a constant of AppKit.
            let text_type = unsafe { NSPasteboardTypeString };
            self.0
                .board()
                .stringForType(text_type)
                .map(|text| text.to_string())
        }

        /// The types on the clipboard, in order.
        fn types(&self) -> Vec<String> {
            let types = self.0.board().types();
            types.map_or_else(Vec::new, |types| {
                (0..types.count())
                    .map(|at| types.objectAtIndex(at).to_string())
                    .collect()
            })
        }

        /// Another program copies `text`.
        fn somebody_copies(&self, text: &str) {
            let board = self.0.board();
            board.clearContents();
            assert!(write(&board, text, false));
        }
    }

    impl Drop for Private {
        fn drop(&mut self) {
            self.0.board().clearContents();
        }
    }

    #[test]
    fn an_ordinary_text_is_an_ordinary_copy() {
        let mut clipboard = Private::new();
        clipboard.0.copy("perché 🔑", false).expect("copied");
        assert_eq!(clipboard.text().as_deref(), Some("perché 🔑"));
        let types = clipboard.types();
        assert!(MARKS.iter().all(|mark| !types.iter().any(|t| t == mark)));
    }

    #[test]
    fn a_secret_is_marked_before_its_text() {
        let mut clipboard = Private::new();
        clipboard.0.copy("s3cret-é", true).expect("copied");
        assert_eq!(clipboard.text().as_deref(), Some("s3cret-é"));
        let types = clipboard.types();
        let at = |wanted: &str| types.iter().position(|t| t == wanted);
        let text = at("public.utf8-plain-text").expect("the text");
        for mark in MARKS {
            assert!(at(mark).expect("the mark") < text, "{types:?}");
        }
    }

    #[test]
    fn an_empty_text_is_a_text() {
        let mut clipboard = Private::new();
        clipboard.0.copy("", true).expect("copied");
        assert_eq!(clipboard.text().as_deref(), Some(""));
    }

    #[test]
    fn what_is_still_ours_is_cleared_once() {
        let mut clipboard = Private::new();
        clipboard.0.copy("first", true).expect("copied");
        clipboard.0.copy("second", true).expect("copied over it");
        clipboard.0.clear();
        assert_eq!(clipboard.text(), None);
        assert!(clipboard.types().is_empty(), "nor the marks");
        clipboard.somebody_copies("theirs");
        clipboard.0.clear();
        assert_eq!(clipboard.text().as_deref(), Some("theirs"));
    }

    #[test]
    fn what_somebody_copied_later_stays() {
        let mut clipboard = Private::new();
        clipboard.0.copy("ours", true).expect("copied");
        clipboard.somebody_copies("theirs");
        clipboard.0.clear();
        assert_eq!(clipboard.text().as_deref(), Some("theirs"));
        // the same text as ours is still theirs
        clipboard.0.copy("same", true).expect("copied");
        clipboard.somebody_copies("same");
        clipboard.0.clear();
        assert_eq!(clipboard.text().as_deref(), Some("same"));
    }

    #[test]
    fn clearing_without_a_copy_touches_nothing() {
        let mut clipboard = Private::new();
        clipboard.somebody_copies("theirs");
        clipboard.0.clear();
        assert_eq!(clipboard.text().as_deref(), Some("theirs"));
    }
}
