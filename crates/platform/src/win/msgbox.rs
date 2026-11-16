//! A message box for the one error that cannot be shown by the program's own window: the one
//! that stops it from starting (D80/267). The program has no console, so without this the
//! failure would vanish. The caller gives the texts, already translated.

use windows::Win32::UI::WindowsAndMessaging::{
    MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MESSAGEBOX_STYLE, MessageBoxW,
};
use windows::core::PCWSTR;

use super::wide;

/// An OK button, the error icon, in front of the other windows.
pub(crate) const ERROR_BOX_STYLE: MESSAGEBOX_STYLE =
    MESSAGEBOX_STYLE(MB_OK.0 | MB_ICONERROR.0 | MB_SETFOREGROUND.0);

/// Shows a modal error box with `title` and `text` and waits for the user to close it. It has no
/// owner window: the program may have none yet.
pub fn show_error_box(title: &str, text: &str) {
    let title = wide(title);
    let text = wide(text);
    // SAFETY: both strings are NUL-terminated UTF-16 that outlive the call; no owner window.
    // The answer is always "OK": there is nothing to read from it.
    let _ = unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            ERROR_BOX_STYLE,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_box_has_one_ok_button_the_error_icon_and_comes_to_the_front() {
        let style = ERROR_BOX_STYLE.0;
        // MB_OK is 0: nothing to find, and none of the other button sets is asked for
        assert_eq!(style & 0xF, 0, "buttons");
        assert_eq!(style & 0xF0, MB_ICONERROR.0, "icon");
        assert_ne!(style & MB_SETFOREGROUND.0, 0, "foreground");
        // modal to the calling thread only: no system-modal, no task-modal flags
        assert_eq!(style & 0x3000, 0);
    }
}
