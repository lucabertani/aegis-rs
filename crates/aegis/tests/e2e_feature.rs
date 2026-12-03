//! The code that answers the passkey window from a file (`e2e-answer`, only for the end-to-end
//! check, D126) is not in the normal build: the executable of this build holds the name of its
//! variable only when the feature is on.

/// The variable the code reads, split so that this file's own executable does not matter (the
/// executable looked at is the program's).
const MARKER: &str = concat!("AEGIS_E2E_", "ANSWER_FILE");

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn the_executable_has_the_answering_code_only_with_the_feature() {
    let program = std::fs::read(env!("CARGO_BIN_EXE_aegis")).expect("the program was built");
    assert_eq!(
        contains(&program, MARKER.as_bytes()),
        cfg!(feature = "e2e-answer"),
        "feature e2e-answer on: {}",
        cfg!(feature = "e2e-answer")
    );
}

#[test]
fn the_feature_is_off_by_default() {
    let manifest = include_str!("../Cargo.toml");
    let default_line = manifest
        .lines()
        .find(|line| line.trim_start().starts_with("default"))
        .expect("a default list");
    assert!(!default_line.contains("e2e-answer"), "{default_line}");
}
