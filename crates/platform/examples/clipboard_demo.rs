//! Manual test of the clipboard. It OVERWRITES your clipboard: do not run it while you hold
//! something you need.
//!
//! Run it by hand: `cargo run --release -p aegis-platform --example clipboard_demo`. Every step
//! waits for Enter.

#[cfg(windows)]
fn main() {
    use std::io::{BufRead, Write};
    use std::time::Duration;

    use aegis_platform::{Clipboard, WindowsClipboard};

    fn wait(prompt: &str) {
        print!("{prompt} [Enter] ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
    }

    fn copy(clipboard: &mut WindowsClipboard, text: &str, sensitive: bool) -> bool {
        match clipboard.copy(text, sensitive) {
            Ok(()) => true,
            Err(error) => {
                println!("Copy failed: {error}");
                false
            }
        }
    }

    println!("Aegis clipboard demo.");
    println!("WARNING: this program will overwrite whatever is on your clipboard.");
    wait("Press Enter to continue, or close this window to stop.");

    let mut clipboard = WindowsClipboard::new();

    println!("\nStep 1: an ordinary copy.");
    if copy(&mut clipboard, "ordinary text from the Aegis demo", false) {
        wait(
            "Paste somewhere (Notepad) and open the history with Win+V: the text should be in \
             both.",
        );
    }

    println!("\nStep 2: a sensitive copy.");
    if copy(&mut clipboard, "not-a-real-password-123", true) {
        wait("Paste somewhere: it should paste. Open Win+V: it should NOT be listed. Check, then");
    }

    println!("\nStep 3: clear after a few seconds.");
    println!("Waiting 5 seconds...");
    std::thread::sleep(Duration::from_secs(5));
    clipboard.clear();
    wait("Cleared. Paste somewhere: nothing should come out. Check, then");

    println!("\nStep 4: clear must not remove what you copied yourself.");
    if copy(&mut clipboard, "not-a-real-password-123", true) {
        println!("Now copy something else yourself (select some text and press Ctrl+C).");
        wait("When you have done it");
        clipboard.clear();
        wait("Cleared. Paste somewhere: YOUR text should still be there. Check, then");
    }

    println!("\nDone.");
}

#[cfg(not(windows))]
fn main() {
    println!("This demo only works on Windows.");
}
