//! The program's clock: the app's [`SystemClock`] for the times, and the operating system's
//! time zone for the offset.
//!
//! `SystemClock` always answers "UTC" to the offset because the app never calls the system
//! itself. This wrapper is the smallest bridge: it forwards the two readings to the
//! `SystemClock` and asks the [`LocalTimeZone`] for the offset of the date it is asked about,
//! **at every call**, so a date is shown with the offset that held on its own day (daylight
//! saving time of that day, D80/271) and a change of zone while the program runs is followed.

use aegis_app::{Clock, SystemClock};
use aegis_platform::LocalTimeZone;

/// [`SystemClock`] with the local offset of `Z`.
pub struct LocalClock<Z> {
    system: SystemClock,
    zone: Z,
}

impl<Z: LocalTimeZone> LocalClock<Z> {
    /// A clock whose monotonic time starts now.
    pub fn new(zone: Z) -> Self {
        Self {
            system: SystemClock::new(),
            zone,
        }
    }
}

impl<Z: LocalTimeZone> Clock for LocalClock<Z> {
    fn unix_seconds(&self) -> i64 {
        self.system.unix_seconds()
    }

    fn monotonic_ms(&self) -> u64 {
        self.system.monotonic_ms()
    }

    fn utc_offset_seconds_at(&self, unix_seconds: i64) -> i32 {
        self.zone.utc_offset_seconds_at(unix_seconds)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};

    use super::*;

    /// A zone with daylight saving time: one hour more from `SWITCH` on, and an offset that
    /// the test changes while the clock lives (a change of zone).
    struct Zone(Arc<AtomicI32>);

    const SWITCH: i64 = 1_000_000;

    impl LocalTimeZone for Zone {
        fn utc_offset_seconds_at(&self, unix_seconds: i64) -> i32 {
            let base = self.0.load(Ordering::SeqCst);
            if unix_seconds >= SWITCH {
                base + 3600
            } else {
                base
            }
        }
    }

    #[test]
    fn the_offset_is_the_one_of_the_date_asked() {
        let clock = LocalClock::new(Zone(Arc::new(AtomicI32::new(3600))));
        assert_eq!(clock.utc_offset_seconds_at(SWITCH - 1), 3600);
        assert_eq!(clock.utc_offset_seconds_at(SWITCH), 7200);
        assert_eq!(clock.utc_offset_seconds_at(0), 3600);
    }

    #[test]
    fn the_zone_is_asked_every_time_so_a_change_of_zone_is_followed() {
        let offset = Arc::new(AtomicI32::new(3600));
        let clock = LocalClock::new(Zone(Arc::clone(&offset)));
        assert_eq!(clock.utc_offset_seconds_at(0), 3600);
        offset.store(-18000, Ordering::SeqCst);
        assert_eq!(clock.utc_offset_seconds_at(0), -18000);
        assert_eq!(clock.utc_offset_seconds_at(SWITCH), -14400);
    }

    #[test]
    fn the_times_are_the_system_clocks() {
        let clock = LocalClock::new(Zone(Arc::new(AtomicI32::new(0))));
        let before = SystemClock::new().unix_seconds();
        let now = clock.unix_seconds();
        assert!((now - before).abs() <= 2, "{now} vs {before}");
        let first = clock.monotonic_ms();
        let second = clock.monotonic_ms();
        assert!(second >= first);
    }

    #[test]
    fn the_real_windows_zone_gives_a_plausible_offset_for_every_date() {
        let clock = LocalClock::new(aegis_platform::WindowsLocalTimeZone);
        for date in [0, 1_705_320_000, 1_721_044_800, clock.unix_seconds()] {
            let offset = clock.utc_offset_seconds_at(date);
            assert!((-12 * 3600..=14 * 3600).contains(&offset), "{offset}");
        }
    }
}
