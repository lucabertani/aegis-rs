//! Manual test of auto-type. It types a fixed, harmless string into the window you click on.
//!
//! Run it by hand: `cargo run --release -p aegis-platform --example autotype_demo`, then within
//! five seconds click into a text field (Notepad, for instance) and let go of every key.

#[cfg(windows)]
fn main() {
    use std::time::Duration;

    use aegis_platform::{AutoType, ForegroundMemory, WindowsAutoType};

    const TEXT: &str = "Aegis \u{e0}\u{e8}\u{ec}\u{f2}\u{f9} \u{20ac}@#{}[] \u{1F600} ok";

    println!("Aegis auto-type demo.");
    println!("In 5 seconds the text below will be typed into the window that has the focus:");
    println!("  {TEXT}");
    println!("Click into a text field now (for instance Notepad) and release every key.");
    for left in (1..=5).rev() {
        println!("  {left}...");
        std::thread::sleep(Duration::from_secs(1));
    }
    let memory = ForegroundMemory::default();
    match memory.capture_current() {
        Some(title) => println!("Target window: {title:?}"),
        None => println!("Target window: (no title, or none)"),
    }
    let mut typer = WindowsAutoType::new(memory);
    match typer.type_text(TEXT) {
        Ok(()) => println!("Done: the text was sent."),
        Err(error) => println!("Not typed: {error}"),
    }
}

#[cfg(not(windows))]
fn main() {
    println!("This demo only works on Windows.");
}
