//! Manual test of Windows Hello and of the in-memory protection (step 3.6). It shows the REAL
//! Windows Hello prompt (face, fingerprint or PIN); it opens no database and stores nothing.
//!
//! Run it by hand: `cargo run --release -p aegis-platform --example hello_demo`. Every step waits
//! for Enter. With no window of its own, the prompt is attached to the window in the foreground
//! (this console), as the real program does when it has no window to give.

#[cfg(windows)]
fn main() {
    use std::io::{BufRead, Write};
    use std::sync::mpsc;
    use std::time::Duration;

    use aegis_platform::{
        MemoryProtector, UserVerifier, VerificationOutcome, WindowsMemoryProtector,
        WindowsUserVerifier,
    };

    fn wait(prompt: &str) {
        print!("{prompt} [Enter] ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
    }

    println!("Aegis Windows Hello demo.");

    println!("\nStep 1: in-memory protection of 32 test bytes.");
    let original: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let mut buffer = original.clone();
    let mut memory = WindowsMemoryProtector::new();
    let round_trip = memory
        .protect(&mut buffer)
        .map(|()| buffer != original)
        .and_then(|changed| memory.unprotect(&mut buffer).map(|()| changed));
    match round_trip {
        Ok(true) if buffer == original => println!("In-memory protection: ok"),
        Ok(_) => println!("In-memory protection: FAILED (the bytes did not round-trip)"),
        Err(error) => println!("In-memory protection: FAILED ({error})"),
    }

    println!("\nStep 2: is Windows Hello available? (nothing is shown)");
    let (tx, rx) = mpsc::channel();
    let mut verifier = WindowsUserVerifier::new(Box::new(move |answer| {
        let _ = tx.send(answer);
    }));
    println!("Availability: {:?}", verifier.availability());

    println!("\nStep 3: the real Windows Hello prompt.");
    wait("Press Enter to show the prompt; answer it (or cancel it) as you like.");
    if let Err(error) = verifier.request(1, "Aegis test: confirm it is you", None) {
        println!("The request could not start: {error}");
        return;
    }
    println!("Waiting for your answer...");
    match rx.recv_timeout(Duration::from_secs(300)) {
        Ok(answer) => {
            println!("Outcome: {:?}", answer.outcome);
            println!(
                "Would unlock: {}",
                if answer.outcome == VerificationOutcome::Verified {
                    "yes"
                } else {
                    "no"
                }
            );
        }
        Err(_) => println!("No answer within 5 minutes."),
    }
    println!("\nDone.");
}

#[cfg(not(windows))]
fn main() {
    println!("This demo only works on Windows.");
}
