//! The offset of the local time from UTC **on a given date**: the zone's rules for the year of
//! that date, not the offset that holds today (D80/271).
//!
//! How: `GetDynamicTimeZoneInformation` names the zone, `GetTimeZoneInformationForYear` gives its
//! rules (bias and daylight saving transitions) as they were in the year of the date, and
//! `SystemTimeToTzSpecificLocalTime` applies them to the instant. The offset is the difference
//! between the local and the UTC reading, in seconds. So a date in July is shown with the summer
//! offset and a date in January with the winter one, whatever the season now. Nothing is cached:
//! a change of zone while the program runs is followed.
//!
//! When Windows cannot answer (a call fails) the offset that holds now is used, read with
//! `GetTimeZoneInformation` ([`offset_seconds`] is the arithmetic, a pure function tested with
//! every case); if that does not answer either, 0.

use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation, GetTimeZoneInformation,
    GetTimeZoneInformationForYear, SystemTimeToTzSpecificLocalTime, TIME_ZONE_INFORMATION,
};

use crate::LocalTimeZone;

/// `TIME_ZONE_ID_UNKNOWN`: the zone has no daylight saving time, or it is not known.
const ID_UNKNOWN: u32 = 0;
/// `TIME_ZONE_ID_STANDARD`: standard time is in force.
const ID_STANDARD: u32 = 1;
/// `TIME_ZONE_ID_DAYLIGHT`: daylight saving time is in force.
const ID_DAYLIGHT: u32 = 2;

/// The first and last instants `SYSTEMTIME` can hold that this module uses (1601-01-02 and
/// 9999-12-31 in UTC); an instant outside is asked as the nearest one inside.
const MIN_UNIX: i64 = -11_644_473_600 + SECONDS_PER_DAY;
const MAX_UNIX: i64 = 253_402_300_799;
const SECONDS_PER_DAY: i64 = 86_400;

/// The local time zone, asked to Windows at every call. See the [module documentation](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsLocalTimeZone;

impl LocalTimeZone for WindowsLocalTimeZone {
    fn utc_offset_seconds_at(&self, unix_seconds: i64) -> i32 {
        offset_for_date(unix_seconds).unwrap_or_else(current_offset)
    }
}

/// The offset of the system's zone at `unix_seconds`, with the rules of that year; `None` when
/// Windows does not answer.
fn offset_for_date(unix_seconds: i64) -> Option<i32> {
    let unix_seconds = unix_seconds.clamp(MIN_UNIX, MAX_UNIX);
    let mut dynamic = DYNAMIC_TIME_ZONE_INFORMATION::default();
    // SAFETY: `dynamic` is a valid, writable structure for the call to fill.
    let id = unsafe { GetDynamicTimeZoneInformation(&mut dynamic) };
    if !matches!(id, ID_UNKNOWN | ID_STANDARD | ID_DAYLIGHT) {
        return None;
    }
    let year = u16::try_from(civil_from_unix(unix_seconds).0).ok()?;
    let mut rules = TIME_ZONE_INFORMATION::default();
    // SAFETY: `dynamic` was filled in just above and `rules` is a valid, writable structure.
    unsafe { GetTimeZoneInformationForYear(year, Some(&dynamic), &mut rules) }.ok()?;
    offset_with_rules(&rules, unix_seconds)
}

/// The offset of the zone described by `rules` at `unix_seconds`.
pub(crate) fn offset_with_rules(rules: &TIME_ZONE_INFORMATION, unix_seconds: i64) -> Option<i32> {
    let universal = system_time_from_unix(unix_seconds);
    let mut local = SYSTEMTIME::default();
    // SAFETY: `rules` and `universal` are valid structures; `local` is writable.
    unsafe { SystemTimeToTzSpecificLocalTime(Some(rules), &universal, &mut local) }.ok()?;
    let difference = unix_from_system_time(&local) - unix_from_system_time(&universal);
    i32::try_from(difference).ok()
}

/// The offset that holds now (`GetTimeZoneInformation`); 0 when the system does not say.
fn current_offset() -> i32 {
    let mut info = TIME_ZONE_INFORMATION::default();
    // SAFETY: `info` is a valid, writable `TIME_ZONE_INFORMATION` for the call to fill.
    let id = unsafe { GetTimeZoneInformation(&mut info) };
    offset_seconds(id, info.Bias, info.StandardBias, info.DaylightBias)
}

/// Year, month (1-12), day (1-31) of the UTC day of `unix_seconds` (days from civil, Hinnant).
fn civil_from_unix(unix_seconds: i64) -> (i64, i64, i64) {
    let days = unix_seconds.div_euclid(SECONDS_PER_DAY) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Seconds since 1970 of a civil date and time (UTC).
fn unix_from_civil(year: i64, month: i64, day: i64, seconds_of_day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * 146_097 + day_of_era - 719_468) * SECONDS_PER_DAY + seconds_of_day
}

fn system_time_from_unix(unix_seconds: i64) -> SYSTEMTIME {
    let (year, month, day) = civil_from_unix(unix_seconds);
    let rest = unix_seconds.rem_euclid(SECONDS_PER_DAY);
    // the ranges are guaranteed by the arithmetic and by the clamp of the caller
    let field = |value: i64| u16::try_from(value).unwrap_or(0);
    SYSTEMTIME {
        wYear: field(year),
        wMonth: field(month),
        wDayOfWeek: field((unix_seconds.div_euclid(SECONDS_PER_DAY) + 4).rem_euclid(7)),
        wDay: field(day),
        wHour: field(rest / 3600),
        wMinute: field(rest % 3600 / 60),
        wSecond: field(rest % 60),
        wMilliseconds: 0,
    }
}

fn unix_from_system_time(time: &SYSTEMTIME) -> i64 {
    unix_from_civil(
        i64::from(time.wYear),
        i64::from(time.wMonth),
        i64::from(time.wDay),
        i64::from(time.wHour) * 3600 + i64::from(time.wMinute) * 60 + i64::from(time.wSecond),
    )
}

/// The seconds local time is ahead of UTC. Windows gives the **bias** in minutes, the other way
/// round (UTC = local + bias), with an extra bias for standard and for daylight time. Any answer
/// other than the three known ones (`TIME_ZONE_ID_INVALID` included) is "the system does not
/// say": 0.
pub(crate) fn offset_seconds(id: u32, bias: i32, standard_bias: i32, daylight_bias: i32) -> i32 {
    let extra = match id {
        ID_UNKNOWN | ID_STANDARD => standard_bias,
        ID_DAYLIGHT => daylight_bias,
        _ => return 0,
    };
    bias.saturating_add(extra).saturating_mul(-60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn italy_in_winter_and_in_summer() {
        // W. Europe: bias -60, daylight bias -60
        assert_eq!(offset_seconds(ID_STANDARD, -60, 0, -60), 3600);
        assert_eq!(offset_seconds(ID_DAYLIGHT, -60, 0, -60), 7200);
    }

    #[test]
    fn west_of_greenwich_is_negative() {
        // US Eastern: bias 300, daylight bias -60
        assert_eq!(offset_seconds(ID_STANDARD, 300, 0, -60), -18000);
        assert_eq!(offset_seconds(ID_DAYLIGHT, 300, 0, -60), -14400);
    }

    #[test]
    fn a_zone_without_daylight_saving_time_uses_the_standard_bias() {
        // India: +5:30
        assert_eq!(offset_seconds(ID_UNKNOWN, -330, 0, 0), 19800);
        assert_eq!(offset_seconds(ID_UNKNOWN, 0, 0, 0), 0);
    }

    #[test]
    fn an_answer_that_means_failure_gives_zero() {
        assert_eq!(offset_seconds(u32::MAX, -60, 0, -60), 0);
        assert_eq!(offset_seconds(3, -60, 0, -60), 0);
    }

    /// W. Europe: UTC+1, daylight saving time from the last Sunday of March (02:00 local) to the
    /// last Sunday of October (03:00 local).
    fn western_europe() -> TIME_ZONE_INFORMATION {
        let rule = |month, hour| SYSTEMTIME {
            wMonth: month,
            wDayOfWeek: 0,
            wDay: 5,
            wHour: hour,
            ..SYSTEMTIME::default()
        };
        TIME_ZONE_INFORMATION {
            Bias: -60,
            StandardDate: rule(10, 3),
            StandardBias: 0,
            DaylightDate: rule(3, 2),
            DaylightBias: -60,
            ..TIME_ZONE_INFORMATION::default()
        }
    }

    fn at(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> i64 {
        unix_from_civil(year, month, day, hour * 3600 + minute * 60 + second)
    }

    #[test]
    fn a_date_gets_the_offset_of_its_own_day_not_of_today() {
        let zone = western_europe();
        // winter and summer of the same year, whatever the season now
        assert_eq!(
            offset_with_rules(&zone, at(2024, 1, 15, 12, 0, 0)),
            Some(3600)
        );
        assert_eq!(
            offset_with_rules(&zone, at(2024, 7, 15, 12, 0, 0)),
            Some(7200)
        );
        assert_eq!(
            offset_with_rules(&zone, at(2023, 12, 31, 23, 0, 0)),
            Some(3600)
        );
    }

    #[test]
    fn the_offset_changes_exactly_at_the_transitions() {
        let zone = western_europe();
        // 2024-03-31: 02:00 local (01:00 UTC) becomes 03:00
        assert_eq!(
            offset_with_rules(&zone, at(2024, 3, 31, 0, 59, 59)),
            Some(3600)
        );
        assert_eq!(
            offset_with_rules(&zone, at(2024, 3, 31, 1, 0, 0)),
            Some(7200)
        );
        // 2024-10-27: 03:00 local (01:00 UTC) becomes 02:00
        assert_eq!(
            offset_with_rules(&zone, at(2024, 10, 27, 0, 59, 59)),
            Some(7200)
        );
        assert_eq!(
            offset_with_rules(&zone, at(2024, 10, 27, 1, 0, 0)),
            Some(3600)
        );
    }

    #[test]
    fn a_zone_without_daylight_saving_time_has_one_offset_all_year() {
        // India: +5:30, no transitions
        let zone = TIME_ZONE_INFORMATION {
            Bias: -330,
            ..TIME_ZONE_INFORMATION::default()
        };
        for time in [at(2024, 1, 1, 0, 0, 0), at(2024, 7, 1, 0, 0, 0)] {
            assert_eq!(offset_with_rules(&zone, time), Some(19_800));
        }
    }

    #[test]
    fn the_calendar_arithmetic_round_trips_and_knows_the_weekday() {
        for time in [
            0_i64,
            951_782_400,
            1_700_000_000,
            -86_400,
            MIN_UNIX,
            MAX_UNIX,
        ] {
            let (year, month, day) = civil_from_unix(time);
            let rest = time.rem_euclid(SECONDS_PER_DAY);
            assert_eq!(unix_from_civil(year, month, day, rest), time, "{time}");
        }
        assert_eq!(civil_from_unix(951_782_400), (2000, 2, 29));
        // 1970-01-01 was a Thursday, 2024-03-31 a Sunday
        assert_eq!(system_time_from_unix(0).wDayOfWeek, 4);
        assert_eq!(
            system_time_from_unix(at(2024, 3, 31, 0, 0, 0)).wDayOfWeek,
            0
        );
    }

    #[test]
    fn the_real_system_answers_for_any_date_with_a_sensible_offset() {
        for time in [
            at(1999, 7, 1, 12, 0, 0),
            at(2024, 1, 15, 12, 0, 0),
            at(2024, 7, 15, 12, 0, 0),
            at(2050, 1, 1, 0, 0, 0),
            i64::MIN,
            i64::MAX,
        ] {
            let offset = WindowsLocalTimeZone.utc_offset_seconds_at(time);
            assert!(
                (-12 * 3600..=14 * 3600).contains(&offset),
                "{time}: {offset}"
            );
            assert_eq!(offset % 900, 0, "whole quarters of an hour: {offset}");
        }
    }

    #[test]
    fn for_the_present_the_date_offset_is_the_offset_that_holds_now() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
        // a transition in these two readings would be a coincidence of a few microseconds
        assert_eq!(
            WindowsLocalTimeZone.utc_offset_seconds_at(now),
            current_offset()
        );
    }
}
