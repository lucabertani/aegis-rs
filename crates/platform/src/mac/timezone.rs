//! The offset of the local time from UTC **on a given date** (D80/271): `localtime_r`, which
//! applies the rules the zone had on that date and says the offset it used (`tm_gmtoff`). So a date
//! in July is shown with the summer offset and a date in January with the winter one, whatever the
//! season now. Nothing is cached here, and the system's library follows a change of zone while the
//! program runs.
//!
//! When the date cannot be expressed (a year that does not fit) the offset that holds now is used;
//! if that is not known either, 0.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::LocalTimeZone;

/// The local time zone, asked to macOS at every call. See the [module documentation](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct MacLocalTimeZone;

impl LocalTimeZone for MacLocalTimeZone {
    fn utc_offset_seconds_at(&self, unix_seconds: i64) -> i32 {
        offset_at(unix_seconds)
            .or_else(|| offset_at(now()))
            .unwrap_or(0)
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// The offset of the system's zone at `unix_seconds`; `None` when the system does not answer.
fn offset_at(unix_seconds: i64) -> Option<i32> {
    let mut local = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: both pointers are valid for the whole call: the instant is read, the structure is
    // written. `localtime_r` is the variant that keeps no result of its own.
    let answer = unsafe { libc::localtime_r(&raw const unix_seconds, local.as_mut_ptr()) };
    if answer.is_null() {
        return None;
    }
    // SAFETY: zeroed is a valid `tm` (numbers and a pointer that may be null), and the call has
    // filled it in.
    let local = unsafe { local.assume_init() };
    i32::try_from(local.tm_gmtoff).ok()
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    /// What `date` says of the same instant, in seconds: an answer that does not come from here.
    fn offset_of_date(unix_seconds: i64) -> i32 {
        let output = Command::new("/bin/date")
            .args(["-r", &unix_seconds.to_string(), "+%z"])
            .output()
            .expect("date runs");
        let text = String::from_utf8(output.stdout).expect("ASCII");
        let text = text.trim();
        let (sign, digits) = text.split_at(1);
        let value: i32 = digits.parse().expect("hhmm");
        let seconds = value / 100 * 3600 + value % 100 * 60;
        if sign == "-" { -seconds } else { seconds }
    }

    #[test]
    fn the_offset_is_the_one_of_the_date_as_the_system_says_it() {
        // winter and summer of several years, and now
        for date in [
            1_705_320_000,
            1_721_044_800,
            1_105_790_400,
            1_121_428_800,
            now(),
        ] {
            assert_eq!(
                MacLocalTimeZone.utc_offset_seconds_at(date),
                offset_of_date(date),
                "{date}"
            );
        }
    }

    #[test]
    fn a_date_that_cannot_be_expressed_gets_the_offset_of_now() {
        let today = MacLocalTimeZone.utc_offset_seconds_at(now());
        assert_eq!(MacLocalTimeZone.utc_offset_seconds_at(i64::MAX), today);
        assert_eq!(MacLocalTimeZone.utc_offset_seconds_at(i64::MIN), today);
    }
}
