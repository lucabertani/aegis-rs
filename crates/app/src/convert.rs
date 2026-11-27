//! Conversions between the identifiers and small value types of `aegis-core` and `aegis-ui-api`
//! (both sides are plain data, so the conversion is mechanical), and calendar arithmetic for
//! the dates a user sees.

use aegis_core::vault::{self as core, Timestamp};
use aegis_ui_api as ui;

/// Core entry identifier to the GUI's.
pub(crate) fn entry_id(id: core::EntryId) -> ui::EntryId {
    ui::EntryId::from_bytes(*id.as_bytes())
}

/// The identifier of the passkey of an entry. An entry holds at most one passkey (KeePassXC's
/// format), so the GUI's passkey identifier is the entry's: it carries no credential ID.
pub(crate) fn passkey_id(id: core::EntryId) -> ui::PasskeyId {
    ui::PasskeyId::from_bytes(*id.as_bytes())
}

/// The entry that holds the passkey the GUI named.
pub(crate) fn core_passkey_entry(id: ui::PasskeyId) -> core::EntryId {
    core::EntryId::from_bytes(*id.as_bytes())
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

/// The instant of a local date and time; `None` when the fields are not a real date.
///
/// `offset_at(unix_seconds)` is the offset from UTC that held at that instant (D80/271), so the
/// answer is the instant whose own offset gives back the local time. Around a change of daylight
/// saving time that can have no answer or two:
/// - a local time that does not exist (the hour skipped in spring) becomes the instant that the
///   offset in force **before** the change gives, which shows as the time one hour later;
/// - a local time that exists twice (the hour repeated in autumn) becomes the first of the two.
pub(crate) fn timestamp_from_civil(
    civil: ui::CivilDateTime,
    offset_at: impl Fn(i64) -> i32,
) -> Option<Timestamp> {
    if !civil.is_valid() {
        return None;
    }
    let days = days_from_civil(civil.year, civil.month, civil.day);
    let local =
        days * SECONDS_PER_DAY + i64::from(civil.hour) * 3600 + i64::from(civil.minute) * 60;
    // the offsets in force a day before and a day after the local time: a change of daylight
    // saving time is in between, or none
    let before = i64::from(offset_at(local - SECONDS_PER_DAY));
    let after = i64::from(offset_at(local + SECONDS_PER_DAY));
    let consistent = |offset: i64| offset_at(local - offset) == i32::try_from(offset).unwrap_or(0);
    let unix = [before, after]
        .into_iter()
        .map(|offset| (local - offset, offset))
        .filter(|&(_, offset)| consistent(offset))
        .map(|(unix, _)| unix)
        .min()
        .unwrap_or(local - before);
    Some(Timestamp::from_unix_seconds(unix))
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
            let back = timestamp_from_civil(civil, |_| offset).expect("valid");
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
                |_| 0
            )
            .is_none()
        );
    }

    /// W. Europe as a function of the instant: UTC+1, UTC+2 from 2024-03-31 01:00 UTC to
    /// 2024-10-27 01:00 UTC.
    fn europe(unix: i64) -> i32 {
        const SPRING: i64 = 1_711_846_800;
        const AUTUMN: i64 = 1_729_990_800;
        if (SPRING..AUTUMN).contains(&unix) {
            7200
        } else {
            3600
        }
    }

    fn civil(month: u8, day: u8, hour: u8, minute: u8) -> ui::CivilDateTime {
        ui::CivilDateTime {
            year: 2024,
            month,
            day,
            hour,
            minute,
        }
    }

    #[test]
    fn a_date_is_shown_with_the_offset_of_its_own_day() {
        // 2024-01-15 12:00 UTC is 13:00 in Rome; 2024-07-15 12:00 UTC is 14:00
        let winter = Timestamp::from_unix_seconds(1_705_320_000);
        let summer = Timestamp::from_unix_seconds(1_721_044_800);
        let shown = |time: Timestamp| {
            let c = civil_from_timestamp(time, europe(time.unix_seconds()));
            (c.month, c.day, c.hour)
        };
        assert_eq!(shown(winter), (1, 15, 13));
        assert_eq!(shown(summer), (7, 15, 14));
    }

    #[test]
    fn a_local_time_is_read_with_the_offset_of_its_own_day_and_comes_back() {
        for (month, day, hour) in [(1, 15, 13), (7, 15, 14), (3, 30, 23), (10, 28, 12)] {
            let local = civil(month, day, hour, 30);
            let time = timestamp_from_civil(local, europe).expect("valid");
            let back = civil_from_timestamp(time, europe(time.unix_seconds()));
            assert_eq!(back, local);
        }
        // the very values: 13:00 on 15 January is 12:00 UTC, 14:00 on 15 July is 12:00 UTC
        let time = |m, d, h| timestamp_from_civil(civil(m, d, h, 0), europe).unwrap();
        assert_eq!(time(1, 15, 13).unix_seconds(), 1_705_320_000);
        assert_eq!(time(7, 15, 14).unix_seconds(), 1_721_044_800);
    }

    #[test]
    fn around_a_change_of_daylight_saving_time_the_answer_is_defined() {
        // 2024-03-31 02:30 does not exist (02:00 became 03:00): the offset before the change
        // gives 01:30 UTC, which shows as 03:30
        let skipped = timestamp_from_civil(civil(3, 31, 2, 30), europe).expect("valid");
        assert_eq!(skipped.unix_seconds(), 1_711_848_600);
        let shown = civil_from_timestamp(skipped, europe(skipped.unix_seconds()));
        assert_eq!((shown.hour, shown.minute), (3, 30));
        // 2024-10-27 02:30 exists twice (00:30 UTC and 01:30 UTC): the first one
        let repeated = timestamp_from_civil(civil(10, 27, 2, 30), europe).expect("valid");
        assert_eq!(repeated.unix_seconds(), 1_729_989_000);
    }

    #[test]
    fn a_zone_with_no_changes_is_the_old_plain_offset() {
        let time = timestamp_from_civil(civil(5, 1, 12, 0), |_| -18_000).expect("valid");
        assert_eq!(civil_from_timestamp(time, -18_000), civil(5, 1, 12, 0));
    }
}
