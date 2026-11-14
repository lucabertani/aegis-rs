//! Conversions between the identifiers and small value types of `aegis-core` and `aegis-ui-api`
//! (both sides are plain data, so the conversion is mechanical), and calendar arithmetic for
//! the dates a user sees.

use aegis_core::vault::{self as core, Timestamp};
use aegis_ui_api as ui;

/// Core entry identifier to the GUI's.
pub(crate) fn entry_id(id: core::EntryId) -> ui::EntryId {
    ui::EntryId::from_bytes(*id.as_bytes())
}

/// GUI entry identifier to the core's.
pub(crate) fn core_entry_id(id: ui::EntryId) -> core::EntryId {
    core::EntryId::from_bytes(*id.as_bytes())
}

/// Core group identifier to the GUI's.
pub(crate) fn group_id(id: core::GroupId) -> ui::GroupId {
    ui::GroupId::from_bytes(*id.as_bytes())
}

/// GUI group identifier to the core's.
pub(crate) fn core_group_id(id: ui::GroupId) -> core::GroupId {
    core::GroupId::from_bytes(*id.as_bytes())
}

/// Core custom icon identifier to the GUI's.
pub(crate) fn icon_id(id: core::CustomIconId) -> ui::CustomIconId {
    ui::CustomIconId::from_bytes(*id.as_bytes())
}

/// GUI custom icon identifier to the core's.
pub(crate) fn core_icon_id(id: ui::CustomIconId) -> core::CustomIconId {
    core::CustomIconId::from_bytes(*id.as_bytes())
}

/// Core icon to the GUI's. A standard icon number above 255 (never in a valid file) is shown as
/// the default icon.
pub(crate) fn icon_ref(icon: Option<core::IconRef>) -> Option<ui::IconRef> {
    match icon? {
        core::IconRef::Standard(n) => u8::try_from(n).ok().map(ui::IconRef::Standard),
        core::IconRef::Custom(id) => Some(ui::IconRef::Custom(icon_id(id))),
    }
}

/// GUI icon to the core's.
pub(crate) fn core_icon_ref(icon: ui::IconRef) -> core::IconRef {
    match icon {
        ui::IconRef::Standard(n) => core::IconRef::Standard(usize::from(n)),
        ui::IconRef::Custom(id) => core::IconRef::Custom(core_icon_id(id)),
    }
}

const SECONDS_PER_DAY: i64 = 86_400;

/// Days since 1970-01-01 of a civil date (proleptic Gregorian; H. Hinnant's algorithm).
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date of a count of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    // the ranges are guaranteed by the algorithm; the fallbacks are never taken
    (
        i32::try_from(year).unwrap_or(i32::MAX),
        u8::try_from(month).unwrap_or(1),
        u8::try_from(day).unwrap_or(1),
    )
}

/// The local date and time of `time`, for a clock that is `utc_offset_seconds` ahead of UTC.
pub(crate) fn civil_from_timestamp(time: Timestamp, utc_offset_seconds: i32) -> ui::CivilDateTime {
    let local = time
        .unix_seconds()
        .saturating_add(i64::from(utc_offset_seconds));
    let days = local.div_euclid(SECONDS_PER_DAY);
    let rest = local.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    ui::CivilDateTime {
        year,
        month,
        day,
        hour: u8::try_from(rest / 3600).unwrap_or(0),
        minute: u8::try_from(rest % 3600 / 60).unwrap_or(0),
    }
}

/// The instant of a local date and time, for a clock `utc_offset_seconds` ahead of UTC; `None`
/// when the fields are not a real date.
pub(crate) fn timestamp_from_civil(
    civil: ui::CivilDateTime,
    utc_offset_seconds: i32,
) -> Option<Timestamp> {
    if !civil.is_valid() {
        return None;
    }
    let days = days_from_civil(civil.year, civil.month, civil.day);
    let local =
        days * SECONDS_PER_DAY + i64::from(civil.hour) * 3600 + i64::from(civil.minute) * 60;
    Some(Timestamp::from_unix_seconds(
        local - i64::from(utc_offset_seconds),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        for (secs, offset) in [
            (0_i64, 0_i32),
            (1_700_000_000, 3600),
            (951_782_400, -18_000),
            (-86_400, 0),
            (253_402_300_799, 0),
        ] {
            let time = Timestamp::from_unix_seconds(secs);
            let civil = civil_from_timestamp(time, offset);
            assert!(civil.is_valid(), "{civil:?}");
            let back = timestamp_from_civil(civil, offset).expect("valid");
            // minutes only: the seconds are not part of a CivilDateTime
            assert_eq!(back.unix_seconds(), secs - secs.rem_euclid(60), "{secs}");
        }
    }

    #[test]
    fn known_dates() {
        let civil = civil_from_timestamp(Timestamp::from_unix_seconds(1_700_000_000), 0);
        assert_eq!(
            (civil.year, civil.month, civil.day, civil.hour, civil.minute),
            (2023, 11, 14, 22, 13)
        );
        let leap = civil_from_timestamp(Timestamp::from_unix_seconds(951_782_400), 0);
        assert_eq!((leap.year, leap.month, leap.day), (2000, 2, 29));
        assert!(
            timestamp_from_civil(
                ui::CivilDateTime {
                    year: 2023,
                    month: 2,
                    day: 29,
                    hour: 0,
                    minute: 0
                },
                0
            )
            .is_none()
        );
    }
}
