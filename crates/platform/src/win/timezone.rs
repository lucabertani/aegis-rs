//! The offset of the local time from UTC: `GetTimeZoneInformation`.
//!
//! Why this call and not a comparison of `GetSystemTime` with `GetLocalTime`: it hands back the
//! zone's bias and whether daylight saving time is in force **now**, in one call that cannot be
//! torn by the clock ticking between two readings, and the arithmetic is a pure function that is
//! tested with every case. It is asked at every use (never cached), so the offset follows a
//! change of daylight saving time, or of the zone, while the program runs.
//!
//! Limit (accepted, the caller's): the offset is the **current** one. The app applies it to all
//! dates, so a date in the other half of the year is shown an hour off from what Windows' own
//! history would show.

use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

use crate::LocalTimeZone;

/// `TIME_ZONE_ID_UNKNOWN`: the zone has no daylight saving time, or it is not known.
const ID_UNKNOWN: u32 = 0;
/// `TIME_ZONE_ID_STANDARD`: standard time is in force.
const ID_STANDARD: u32 = 1;
/// `TIME_ZONE_ID_DAYLIGHT`: daylight saving time is in force.
const ID_DAYLIGHT: u32 = 2;

/// The local time zone, asked to Windows at every call. See the [module documentation](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsLocalTimeZone;

impl LocalTimeZone for WindowsLocalTimeZone {
    fn utc_offset_seconds(&self) -> i32 {
        let mut info = TIME_ZONE_INFORMATION::default();
        // SAFETY: `info` is a valid, writable `TIME_ZONE_INFORMATION` for the call to fill.
        let id = unsafe { GetTimeZoneInformation(&mut info) };
        offset_seconds(id, info.Bias, info.StandardBias, info.DaylightBias)
    }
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

    #[test]
    fn the_real_offset_is_within_what_the_world_has() {
        // asks the real system: whatever the zone, it is between UTC-12 and UTC+14
        let offset = WindowsLocalTimeZone.utc_offset_seconds();
        assert!((-12 * 3600..=14 * 3600).contains(&offset), "{offset}");
        assert_eq!(
            offset % 900,
            0,
            "zones are whole quarters of an hour: {offset}"
        );
    }
}
