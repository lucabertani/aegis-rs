//! The program's clock: the app's [`SystemClock`] for the times, and the operating system's
//! time zone for the offset.
//!
//! `SystemClock` always answers "UTC" to the offset because the app never calls the system
//! itself. This wrapper is the smallest bridge: it
//! forwards the two readings to the `SystemClock` and asks the [`LocalTimeZone`] for the offset
//! **at every call**, so a change of daylight saving time while the program runs is followed.
//!
//! Known limit: one offset, the current one, applies to every date, including the dates that
//! fall in the other half of the year (a date in July is shown an hour off while winter time is
//! in force, and the other way round).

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

    fn utc_offset_seconds(&self) -> i32 {
        self.zone.utc_offset_seconds()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};

    use super::*;

    /// A zone whose offset the test changes while the clock lives.
    struct Zone(Arc<AtomicI32>);

    impl LocalTimeZone for Zone {
        fn utc_offset_seconds(&self) -> i32 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn the_offset_is_asked_every_time_so_a_daylight_saving_change_is_followed() {
        let offset = Arc::new(AtomicI32::new(3600));
        let clock = LocalClock::new(Zone(Arc::clone(&offset)));
        assert_eq!(clock.utc_offset_seconds(), 3600);
        offset.store(7200, Ordering::SeqCst);
        assert_eq!(clock.utc_offset_seconds(), 7200);
        offset.store(-18000, Ordering::SeqCst);
        assert_eq!(clock.utc_offset_seconds(), -18000);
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
    fn the_real_windows_zone_gives_a_plausible_offset() {
        let clock = LocalClock::new(aegis_platform::WindowsLocalTimeZone);
        let offset = clock.utc_offset_seconds();
        assert!((-12 * 3600..=14 * 3600).contains(&offset), "{offset}");
    }
}
