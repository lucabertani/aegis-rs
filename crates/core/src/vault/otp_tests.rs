//! Tests of step 1.7 (the TOTP of an entry): reading in every form KeePassXC reads, setting,
//! replacing, removing, history, errors, and the round trip through a saved file. The comparisons
//! with `keepassxc-cli` are in `otp_interop_tests.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use keepass::db::Value;

use super::edit_tests::{age_entry, assert_round_trip, new_vault, now_seconds, root};
use super::*;
use crate::totp::{self, Algorithm, Encoder, TotpConfig};

/// RFC 6238's SHA-1 key, "12345678901234567890", in base32.
const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn one_entry() -> (Vault, EntryId) {
    let mut vault = new_vault();
    let id = vault
        .create_entry(
            root(&vault),
            &EntryFields::new()
                .title("My Title")
                .username("me@example.org")
                .password("p0"),
        )
        .unwrap();
    age_entry(&mut vault, id, 1_000);
    (vault, id)
}

/// Writes a raw field, as another program would have.
fn raw(vault: &mut Vault, id: EntryId, name: &str, text: &str, protected: bool) {
    let mut entry = vault.db.entry_mut(id.to_kp()).unwrap();
    let value = if protected {
        Value::protected(text.to_owned())
    } else {
        Value::unprotected(text.to_owned())
    };
    entry.set(name, value);
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_seconds(seconds)
}

fn field_names(vault: &Vault, id: EntryId) -> Vec<String> {
    vault
        .entry(id)
        .unwrap()
        .custom_fields()
        .map(|f| f.name.to_owned())
        .collect()
}

fn otp_text(vault: &Vault, id: EntryId) -> String {
    vault
        .entry(id)
        .unwrap()
        .field_secret("otp")
        .unwrap()
        .as_str()
        .to_owned()
}

fn code(vault: &Vault, id: EntryId, seconds: i64) -> Result<String, TotpError> {
    vault
        .entry(id)
        .unwrap()
        .totp_code_at(at(seconds))
        .map(|c| c.code)
}

fn history_len(vault: &Vault, id: EntryId) -> usize {
    vault.entry(id).unwrap().history_count()
}

fn saved(vault: &mut Vault) {
    let mut sink = Vec::new();
    vault.save_to(&mut sink).unwrap();
    vault.mark_saved();
}

// ---- reading ---------------------------------------------------------------------------------

#[test]
fn an_entry_without_totp_says_so() {
    let (vault, id) = one_entry();
    let view = vault.entry(id).unwrap();
    assert!(!view.has_totp());
    assert_eq!(view.totp().unwrap_err(), TotpError::NotSet);
    assert_eq!(view.totp_code_at(at(59)).unwrap_err(), TotpError::NotSet);
}

#[test]
fn otp_field_gives_config_code_next_code_and_seconds() {
    let (mut vault, id) = one_entry();
    raw(
        &mut vault,
        id,
        "otp",
        &format!("otpauth://totp/x?secret={RFC_SECRET}&digits=8"),
        true,
    );
    let view = vault.entry(id).unwrap();
    assert!(view.has_totp());
    let config = view.totp().unwrap();
    assert_eq!((config.digits(), config.period()), (8, 30));
    // RFC 6238, appendix B: 94287082 at 59 s, 07081804 at 1111111109 s
    let first = view.totp_code_at(at(59)).unwrap();
    assert_eq!(first.code, "94287082");
    assert_eq!(first.seconds_remaining, 1);
    assert_eq!(first.period, 30);
    assert_eq!(first.next_code, view.totp_code_at(at(60)).unwrap().code);
    assert_ne!(first.next_code, first.code);
    assert_eq!(code(&vault, id, 1_111_111_109).unwrap(), "07081804");
    assert_eq!(
        view.totp_code_at(at(-1)).unwrap_err(),
        TotpError::Invalid(totp::Error::Clock)
    );
}

#[test]
fn legacy_settings_and_seed_are_read_like_keepassxc() {
    let (mut vault, id) = one_entry();
    raw(&mut vault, id, "TOTP Seed", RFC_SECRET, true);
    // a seed alone is not read (Entry::updateTotp looks at `TOTP Settings` first)
    assert!(!vault.entry(id).unwrap().has_totp());
    raw(&mut vault, id, "TOTP Settings", "30;8", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!((config.digits(), config.period()), (8, 30));
    assert_eq!(code(&vault, id, 59).unwrap(), "94287082");
    raw(&mut vault, id, "TOTP Settings", "60;7", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!((config.digits(), config.period()), (7, 60));
    // fewer than two parts: the defaults
    raw(&mut vault, id, "TOTP Settings", "", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!((config.digits(), config.period()), (6, 30));
    raw(&mut vault, id, "TOTP Settings", "45", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!((config.digits(), config.period()), (6, 30));
    // Steam: the step is ignored, 5 characters
    raw(&mut vault, id, "TOTP Settings", "60;S", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!(config.encoder(), Encoder::Steam);
    assert_eq!((config.digits(), config.period()), (5, 30));
    // out of range values are clamped
    raw(&mut vault, id, "TOTP Settings", "0;99", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!((config.digits(), config.period()), (10, 1));
}

#[test]
fn keeotp_text_is_read() {
    let (mut vault, id) = one_entry();
    raw(
        &mut vault,
        id,
        "TOTP Settings",
        &format!("key={RFC_SECRET}&size=8&step=30&otpHashMode=Sha1"),
        false,
    );
    assert_eq!(code(&vault, id, 59).unwrap(), "94287082");
    let sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";
    raw(
        &mut vault,
        id,
        "TOTP Settings",
        &format!("key={sha256}&size=8&step=30&otpHashMode=SHA256"),
        false,
    );
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!(config.algorithm(), Algorithm::Sha256);
    // `otp` can hold it as well
    raw(&mut vault, id, "TOTP Settings", "", false);
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .fields
        .shift_remove("TOTP Settings");
    raw(
        &mut vault,
        id,
        "otp",
        &format!("key={RFC_SECRET}&size=8&step=30"),
        true,
    );
    assert_eq!(code(&vault, id, 59).unwrap(), "94287082");
}

#[test]
fn keepass2_plugin_fields_are_read() {
    let (mut vault, id) = one_entry();
    raw(&mut vault, id, "TimeOtp-Secret-Base32", RFC_SECRET, false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!((config.digits(), config.period()), (6, 30));
    raw(&mut vault, id, "TimeOtp-Algorithm", "HMAC-SHA-256", false);
    raw(&mut vault, id, "TimeOtp-Length", "8", false);
    raw(&mut vault, id, "TimeOtp-Period", "60", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!(config.algorithm(), Algorithm::Sha256);
    assert_eq!((config.digits(), config.period()), (8, 60));
    // empty values leave the defaults
    raw(&mut vault, id, "TimeOtp-Algorithm", "", false);
    raw(&mut vault, id, "TimeOtp-Length", "", false);
    raw(&mut vault, id, "TimeOtp-Period", "", false);
    assert_eq!(code(&vault, id, 59).unwrap().len(), 6);
    // a length or period of 0 is "invalid" in KeePassXC, and so here
    raw(&mut vault, id, "TimeOtp-Length", "0", false);
    assert_eq!(
        vault.entry(id).unwrap().totp().unwrap_err(),
        TotpError::Invalid(totp::Error::DigitsOutOfRange(0))
    );
    raw(&mut vault, id, "TimeOtp-Length", "", false);
    raw(&mut vault, id, "TimeOtp-Period", "0", false);
    assert_eq!(
        vault.entry(id).unwrap().totp().unwrap_err(),
        TotpError::Invalid(totp::Error::ZeroPeriod)
    );
    // an empty secret: no TOTP
    raw(&mut vault, id, "TimeOtp-Secret-Base32", "", false);
    assert_eq!(
        vault.entry(id).unwrap().totp().unwrap_err(),
        TotpError::NotSet
    );
}

#[test]
fn the_first_field_that_exists_decides() {
    let (mut vault, id) = one_entry();
    let other = "JBSWY3DPEHPK3PXP";
    raw(&mut vault, id, "TimeOtp-Secret-Base32", other, false);
    let kp2 = code(&vault, id, 59).unwrap();
    // otp wins over the plug-in's fields
    raw(
        &mut vault,
        id,
        "otp",
        &format!("otpauth://totp/x?secret={RFC_SECRET}&digits=8"),
        true,
    );
    assert_eq!(code(&vault, id, 59).unwrap(), "94287082");
    // `TOTP Settings` wins over otp, even when its secret is the one that makes no sense
    raw(&mut vault, id, "TOTP Seed", other, true);
    raw(&mut vault, id, "TOTP Settings", "30;6", false);
    assert_eq!(code(&vault, id, 59).unwrap(), kp2);
    // an empty `TOTP Settings` with a seed is a default TOTP made of the seed
    raw(&mut vault, id, "TOTP Settings", "", false);
    assert_eq!(code(&vault, id, 59).unwrap(), kp2);
    // and without the seed, the field that exists still decides: no TOTP, `otp` is not looked at
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .fields
        .shift_remove("TOTP Seed");
    assert_eq!(code(&vault, id, 59).unwrap_err(), TotpError::NotSet);
}

#[test]
fn field_names_are_compared_exactly() {
    let (mut vault, id) = one_entry();
    raw(
        &mut vault,
        id,
        "OTP",
        &format!("otpauth://totp/x?secret={RFC_SECRET}"),
        true,
    );
    raw(&mut vault, id, "totp seed", RFC_SECRET, true);
    raw(&mut vault, id, "totp settings", "30;6", false);
    assert!(!vault.entry(id).unwrap().has_totp());
    // ... though the interface hides them all as TOTP fields
    let hidden = vault
        .entry(id)
        .unwrap()
        .custom_fields()
        .filter(|f| f.is_totp())
        .count();
    assert_eq!(hidden, 3);
}

#[test]
fn invalid_fields_are_typed_errors_not_missing_totp() {
    let (mut vault, id) = one_entry();
    let invalid = |vault: &Vault| vault.entry(id).unwrap().totp().unwrap_err();
    raw(
        &mut vault,
        id,
        "otp",
        "otpauth://hotp/x?secret=JBSWY3DP&counter=1",
        true,
    );
    assert_eq!(
        invalid(&vault),
        TotpError::Invalid(totp::Error::UnsupportedHotp)
    );
    assert!(vault.entry(id).unwrap().has_totp());
    raw(&mut vault, id, "otp", "otpauth://totp/x?secret=", true);
    assert_eq!(
        invalid(&vault),
        TotpError::Invalid(totp::Error::MissingSecret)
    );
    raw(&mut vault, id, "otp", "otpauth://totp/x?secret=J", true);
    assert_eq!(
        invalid(&vault),
        TotpError::Invalid(totp::Error::InvalidSecret)
    );
    raw(&mut vault, id, "otp", "https://example.org", true);
    assert_eq!(invalid(&vault), TotpError::Invalid(totp::Error::NotOtpauth));
    // KeePassXC ignores a bare secret in `otp`; here it says the field is not usable
    raw(&mut vault, id, "otp", "JBSWY3DPEHPK3PXP", true);
    assert_eq!(invalid(&vault), TotpError::Invalid(totp::Error::NotOtpauth));
    assert!(vault.entry(id).unwrap().has_totp());
    // KeePassXC does not read a URI that starts with white space; one that ends with it is read
    raw(
        &mut vault,
        id,
        "otp",
        " otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
        true,
    );
    assert_eq!(invalid(&vault), TotpError::Invalid(totp::Error::NotOtpauth));
    raw(
        &mut vault,
        id,
        "otp",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP ",
        true,
    );
    assert!(vault.entry(id).unwrap().totp().is_ok());
    // an empty field is no TOTP
    raw(&mut vault, id, "otp", "", true);
    assert_eq!(invalid(&vault), TotpError::NotSet);
    assert!(!vault.entry(id).unwrap().has_totp());
    // `TOTP Settings` that need a seed that is not there
    raw(&mut vault, id, "TOTP Settings", "30;6", false);
    assert_eq!(invalid(&vault), TotpError::Invalid(totp::Error::NotOtpauth));
    raw(&mut vault, id, "TOTP Seed", "!!!", true);
    assert_eq!(
        invalid(&vault),
        TotpError::Invalid(totp::Error::MissingSecret)
    );
}

#[test]
fn history_versions_read_their_own_totp() {
    let (mut vault, id) = one_entry();
    vault
        .set_totp_from_text(
            id,
            &format!("otpauth://totp/x?secret={RFC_SECRET}&digits=8"),
        )
        .unwrap();
    vault
        .update_entry(id, &EntryFields::new().notes("changed"))
        .unwrap();
    vault
        .set_totp_from_text(id, "otpauth://totp/y?secret=JBSWY3DPEHPK3PXP")
        .unwrap();
    vault.remove_totp(id).unwrap();
    let view = vault.entry(id).unwrap();
    assert!(!view.has_totp());
    let versions: Vec<_> = view.history().collect();
    assert_eq!(versions.len(), 4);
    assert!(!versions[0].has_totp());
    assert_eq!(versions[0].totp().unwrap_err(), TotpError::NotSet);
    assert_eq!(versions[1].totp_code_at(at(59)).unwrap().code, "94287082");
    assert_eq!(versions[2].totp_code_at(at(59)).unwrap().code, "94287082");
    assert!(versions[3].has_totp());
    assert_eq!(versions[3].totp().unwrap().digits(), 6);
}

// ---- writing ---------------------------------------------------------------------------------

#[test]
fn a_secret_with_settings_is_written_as_keepassxc_writes_it() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    let mut config = TotpConfig::from_base32(RFC_SECRET).unwrap();
    assert!(vault.set_totp(id, &config).unwrap());
    // title and user name make the label and the issuer; SHA-1 is not written
    assert_eq!(
        otp_text(&vault, id),
        format!(
            "otpauth://totp/My%20Title:me%40example.org?secret={RFC_SECRET}&period=30&digits=6&issuer=My%20Title"
        )
    );
    let view = vault.entry(id).unwrap();
    assert!(view.custom_fields().any(|f| f.name == "otp" && f.protected));
    assert!(vault.has_unsaved_changes());
    assert_eq!(history_len(&vault, id), 1);
    assert!(
        vault
            .entry(id)
            .unwrap()
            .times()
            .modified
            .unwrap()
            .unix_seconds()
            >= now_seconds() - 5
    );
    assert_eq!(code(&vault, id, 59).unwrap(), "287082");

    config.set_algorithm(Algorithm::Sha512);
    config.set_digits(8).unwrap();
    config.set_period(60).unwrap();
    assert!(vault.set_totp(id, &config).unwrap());
    assert_eq!(
        otp_text(&vault, id),
        format!(
            "otpauth://totp/My%20Title:me%40example.org?secret={RFC_SECRET}&period=60&digits=8&issuer=My%20Title&algorithm=SHA512"
        )
    );
    let read = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!(read.algorithm(), Algorithm::Sha512);
    assert_eq!((read.digits(), read.period()), (8, 60));
    assert_eq!(history_len(&vault, id), 2);
}

#[test]
fn steam_and_padding_follow_keepassxc() {
    let (mut vault, id) = one_entry();
    // 16 bytes: 26 base32 characters, six `=` of padding written as %3D
    let key = [7u8; 16];
    let mut config = TotpConfig::from_key(&key).unwrap();
    config.set_encoder(Encoder::Steam);
    vault.set_totp(id, &config).unwrap();
    let text = otp_text(&vault, id);
    let secret = config.secret_base32();
    assert_eq!(secret.len(), 26);
    assert_eq!(
        text,
        format!(
            "otpauth://totp/My%20Title:me%40example.org?secret={}%3D%3D%3D%3D%3D%3D&period=30&digits=5&issuer=My%20Title&encoder=steam",
            secret.as_str()
        )
    );
    let read = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!(read.encoder(), Encoder::Steam);
    assert_eq!(read.code_at(59), config.code_at(59));
    assert_eq!(code(&vault, id, 59).unwrap().len(), 5);
}

#[test]
fn an_empty_title_and_user_name_become_keepassxc_and_none() {
    let mut vault = new_vault();
    let id = vault
        .create_entry(root(&vault), &EntryFields::new())
        .unwrap();
    vault
        .set_totp(id, &TotpConfig::from_base32(RFC_SECRET).unwrap())
        .unwrap();
    assert_eq!(
        otp_text(&vault, id),
        format!(
            "otpauth://totp/KeePassXC:none?secret={RFC_SECRET}&period=30&digits=6&issuer=KeePassXC"
        )
    );
}

#[test]
fn a_uri_that_is_set_unchanged_is_kept_byte_for_byte() {
    let (mut vault, id) = one_entry();
    let uri = format!(
        "otpauth://totp/Acme%20Co:bob%40x.org?issuer=Acme%20Co&algorithm=SHA256&Secret={RFC_SECRET}&secret=jbswy3dp&digits=7&foo=%zz&period=45"
    );
    assert!(vault.set_totp_from_text(id, &uri).unwrap());
    assert_eq!(otp_text(&vault, id), uri);
    // the same again: nothing changes
    let history = history_len(&vault, id);
    assert!(!vault.set_totp_from_text(id, &uri).unwrap());
    assert_eq!(history_len(&vault, id), history);
}

#[test]
fn white_space_around_a_uri_is_dropped_because_keepassxc_would_not_read_it() {
    let (mut vault, id) = one_entry();
    let uri = format!("otpauth://totp/x?secret={RFC_SECRET}");
    vault.set_totp_from_text(id, &format!("  {uri}\n")).unwrap();
    assert_eq!(otp_text(&vault, id), uri);
}

#[test]
fn a_modified_uri_keeps_its_label_and_extra_parameters() {
    let (mut vault, id) = one_entry();
    let mut config = TotpConfig::parse(&format!(
        "otpauth://totp/Acme:bob?secret={RFC_SECRET}&issuer=Acme&image=x"
    ))
    .unwrap();
    config.set_period(60).unwrap();
    vault.set_totp(id, &config).unwrap();
    assert_eq!(
        otp_text(&vault, id),
        format!(
            "otpauth://totp/Acme:bob?secret={RFC_SECRET}&period=60&digits=6&issuer=Acme&image=x"
        )
    );
}

#[test]
fn a_bare_secret_text_works_and_garbage_changes_nothing() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    assert!(
        vault
            .set_totp_from_text(id, "gezd gnbv gy3t qojq gezd gnbv gy3t qojq")
            .unwrap()
    );
    assert_eq!(code(&vault, id, 59).unwrap(), "287082");
    saved(&mut vault);
    let before = vault.db.clone();
    for bad in [
        "",
        "otpauth://hotp/x?secret=JBSWY3DP",
        "otpauth://totp/x?secret=",
        "https://example.org",
        "not base32 !",
    ] {
        assert!(matches!(
            vault.set_totp_from_text(id, bad).unwrap_err(),
            TotpError::Invalid(_)
        ));
        assert!(vault.db == before, "{bad:?} changed the vault");
        assert!(!vault.has_unsaved_changes());
    }
}

#[test]
fn setting_is_refused_for_unknown_entries_and_unwritable_text() {
    let (mut vault, id) = one_entry();
    let unknown = EntryId::from_bytes([9; 16]);
    let config = TotpConfig::from_base32(RFC_SECRET).unwrap();
    assert_eq!(
        vault.set_totp(unknown, &config).unwrap_err(),
        TotpError::Edit(EditError::EntryNotFound(unknown))
    );
    assert_eq!(
        vault.set_totp_from_text(unknown, "JBSWY3DP").unwrap_err(),
        TotpError::Edit(EditError::EntryNotFound(unknown))
    );
    assert_eq!(
        vault.remove_totp(unknown).unwrap_err(),
        EditError::EntryNotFound(unknown)
    );
    // a control character XML cannot carry, in an imported URI
    saved(&mut vault);
    let before = vault.db.clone();
    let bad = format!("otpauth://totp/x?secret={RFC_SECRET}&foo=\u{1}");
    assert_eq!(
        vault.set_totp_from_text(id, &bad).unwrap_err(),
        TotpError::Edit(EditError::InvalidText { field: "TOTP" })
    );
    assert!(vault.db == before);
    assert!(!vault.has_unsaved_changes());
}

#[test]
fn replacing_removes_every_other_totp_field() {
    let (mut vault, id) = one_entry();
    raw(&mut vault, id, "TOTP Seed", "JBSWY3DPEHPK3PXP", true);
    raw(&mut vault, id, "TOTP Settings", "30;6", false);
    raw(
        &mut vault,
        id,
        "TimeOtp-Secret-Base32",
        "JBSWY3DPEHPK3PXP",
        false,
    );
    raw(&mut vault, id, "TimeOtp-Algorithm", "HMAC-SHA-1", false);
    raw(&mut vault, id, "TimeOtp-Length", "6", false);
    raw(&mut vault, id, "TimeOtp-Period", "30", false);
    raw(&mut vault, id, "Mine", "keep me", false);
    saved(&mut vault);
    vault
        .set_totp_from_text(
            id,
            &format!("otpauth://totp/x?secret={RFC_SECRET}&digits=8"),
        )
        .unwrap();
    assert_eq!(field_names(&vault, id), ["Mine", "otp"]);
    assert_eq!(code(&vault, id, 59).unwrap(), "94287082");
    assert_eq!(history_len(&vault, id), 1);
    // the previous state is in the history, with the old fields
    let old = vault.entry(id).unwrap().history_version(0).unwrap();
    assert_eq!(old.custom_fields().count(), 7);
    // and the old TOTP can be read from it: JBSWY3DPEHPK3PXP, 30;6
    assert_eq!(old.totp().unwrap().digits(), 6);
}

#[test]
fn replacing_an_otp_field_keeps_its_place() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "A", "1", false).unwrap();
    raw(
        &mut vault,
        id,
        "otp",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
        false,
    );
    vault.add_custom_field(id, "B", "2", false).unwrap();
    vault
        .set_totp_from_text(id, &format!("otpauth://totp/x?secret={RFC_SECRET}"))
        .unwrap();
    assert_eq!(field_names(&vault, id), ["A", "otp", "B"]);
    // and the field is protected now, as KeePassXC writes it
    assert!(
        vault
            .entry(id)
            .unwrap()
            .custom_fields()
            .any(|f| f.name == "otp" && f.protected)
    );
}

#[test]
fn setting_the_same_totp_again_changes_nothing() {
    let (mut vault, id) = one_entry();
    let config = TotpConfig::from_base32(RFC_SECRET).unwrap();
    vault.set_totp(id, &config).unwrap();
    saved(&mut vault);
    let before = vault.db.clone();
    assert!(!vault.set_totp(id, &config).unwrap());
    assert!(vault.db == before);
    assert!(!vault.has_unsaved_changes());
    // the same TOTP kept in the legacy form is not "the same": it is rewritten as `otp`
    raw(&mut vault, id, "TOTP Seed", RFC_SECRET, true);
    assert!(vault.set_totp(id, &config).unwrap());
    assert_eq!(field_names(&vault, id), ["otp"]);
}

#[test]
fn removing_takes_every_field_and_records_history() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    assert!(!vault.remove_totp(id).unwrap());
    assert_eq!(history_len(&vault, id), 0);
    assert!(!vault.has_unsaved_changes());

    vault
        .set_totp_from_text(id, &format!("otpauth://totp/x?secret={RFC_SECRET}"))
        .unwrap();
    raw(&mut vault, id, "TOTP Seed", RFC_SECRET, true);
    raw(&mut vault, id, "TOTP Settings", "30;6", false);
    raw(&mut vault, id, "TimeOtp-Secret-Base32", RFC_SECRET, false);
    raw(&mut vault, id, "Mine", "keep me", false);
    saved(&mut vault);
    age_entry(&mut vault, id, 1_000);
    let history = history_len(&vault, id);
    assert!(vault.remove_totp(id).unwrap());
    assert_eq!(field_names(&vault, id), ["Mine"]);
    assert!(!vault.entry(id).unwrap().has_totp());
    assert_eq!(history_len(&vault, id), history + 1);
    assert!(vault.has_unsaved_changes());
    assert!(
        vault
            .entry(id)
            .unwrap()
            .times()
            .modified
            .unwrap()
            .unix_seconds()
            >= now_seconds() - 5
    );
    // nothing left to remove
    assert!(!vault.remove_totp(id).unwrap());
    assert_eq!(history_len(&vault, id), history + 1);
}

#[test]
fn the_search_index_never_holds_a_totp_field() {
    use crate::search::{SearchIndex, SearchOptions};

    let (mut vault, id) = one_entry();
    raw(
        &mut vault,
        id,
        "otp",
        "otpauth://totp/x?secret=QQQWWWEEERRRTTTT",
        false,
    );
    raw(&mut vault, id, "TOTP Seed", "AAABBBCCCDDDEEEF", false);
    raw(&mut vault, id, "TOTP Settings", "xsettingsx", false);
    raw(
        &mut vault,
        id,
        "TimeOtp-Secret-Base32",
        "ZZZYYYXXXWWWVVVU",
        false,
    );
    raw(&mut vault, id, "TimeOtp-Algorithm", "xalgox", false);
    raw(&mut vault, id, "Visible", "xvisiblex", false);
    let index = SearchIndex::build(&vault);
    let found = |query: &str| index.search(query, &SearchOptions::default()).len();
    assert_eq!(found("xvisiblex"), 1);
    for hidden in [
        "QQQWWWEEERRRTTTT",
        "otpauth",
        "AAABBBCCCDDDEEEF",
        "xsettingsx",
        "ZZZYYYXXXWWWVVVU",
        "xalgox",
    ] {
        assert_eq!(found(hidden), 0, "{hidden} is searchable");
    }
}

// ---- files -----------------------------------------------------------------------------------

#[test]
fn the_totp_survives_saving_and_reopening() {
    let (mut vault, id) = one_entry();
    let mut config = TotpConfig::from_base32(RFC_SECRET).unwrap();
    config.set_algorithm(Algorithm::Sha256);
    config.set_digits(7).unwrap();
    config.set_period(45).unwrap();
    vault.set_totp(id, &config).unwrap();
    let back = assert_round_trip(&mut vault);
    let view = back.entry(id).unwrap();
    assert!(view.custom_fields().any(|f| f.name == "otp" && f.protected));
    let read = view.totp().unwrap();
    assert_eq!(read.algorithm(), Algorithm::Sha256);
    assert_eq!((read.digits(), read.period()), (7, 45));
    for t in [0, 59, 1_111_111_109, 20_000_000_000] {
        assert_eq!(read.code_at(t), config.code_at(t));
    }
    // the history version before the change holds no TOTP, the entry after removal neither
    let mut back = back;
    back.remove_totp(id).unwrap();
    let again = assert_round_trip(&mut back);
    assert!(!again.entry(id).unwrap().has_totp());
    let versions: Vec<_> = again.entry(id).unwrap().history().collect();
    assert_eq!(versions.len(), 2);
    assert!(!versions[0].has_totp());
    assert!(versions[1].has_totp());
}

#[test]
fn a_database_written_by_keepassxc_gives_the_codes_of_its_totp_entry() {
    use super::file::tests::{credentials_for, testdata};
    let vault = Vault::open_path(
        &testdata("xc-ref-v40.kdbx"),
        credentials_for("xc-ref-v40.kdbx"),
    )
    .unwrap();
    let entry = vault.entries().find(|e| e.title() == "TOTP entry").unwrap();
    assert!(entry.has_totp());
    let config = entry.totp().unwrap();
    // whatever it is, the code at an instant is stable and has the configured length
    let shown = entry.totp_code_at(at(1_700_000_000)).unwrap();
    assert_eq!(shown.code.len(), usize::from(config.digits()));
    assert_eq!(shown.code, config.code_at(1_700_000_000));
    assert!((1..=config.period()).contains(&shown.seconds_remaining));
    // the entries without one say so
    assert!(vault.entries().any(|e| !e.has_totp()));
}
