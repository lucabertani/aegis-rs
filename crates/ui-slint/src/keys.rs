//! The one place that translates the modifier flags of Slint into physical keys.
//!
//! The contract speaks of physical keys ([`Modifiers`]): `ctrl` is the Control key and `logo` the
//! Windows key or Command, on every system. The GUI reads keys from two sources, and they do not
//! agree on macOS:
//!
//! - **Slint's key events** swap two flags there: `control` means Command and `meta` means Control,
//!   so that the same `control` is the main modifier of every system. [`physical_modifiers`] undoes
//!   it, for the recording of the global shortcut (`settings.rs`). The shortcuts of the windows
//!   (`nav.rs`) want the main modifier and take Slint's flags as they are.
//! - **winit's events**, which the popup reads (`shell/popup.rs`), are physical already.

use aegis_ui_api::{Modifiers, System};

/// The physical modifier keys behind the flags of a Slint key event on `system`.
pub(crate) fn physical_modifiers(
    system: System,
    control: bool,
    shift: bool,
    alt: bool,
    meta: bool,
) -> Modifiers {
    let (ctrl, logo) = match system {
        System::Windows => (control, meta),
        System::MacOs => (meta, control),
    };
    Modifiers {
        ctrl,
        alt,
        shift,
        logo,
    }
}

/// Whether the key minimizes the window: `⌘M` on macOS, where the menu made by Slint does not have
/// it. `bare` is the character written on the key, `held` the physical keys. On Windows it is the
/// system that minimizes.
pub(crate) fn minimizes(system: System, bare: Option<char>, held: Modifiers) -> bool {
    let command = Modifiers {
        logo: true,
        ..Modifiers::default()
    };
    system == System::MacOs && held == command && bare.is_some_and(|key| matches!(key, 'm' | 'M'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_command_m_minimizes_and_only_on_macos() {
        let command = Modifiers {
            logo: true,
            ..Modifiers::default()
        };
        assert!(minimizes(System::MacOs, Some('m'), command));
        assert!(!minimizes(System::Windows, Some('m'), command));
        assert!(!minimizes(System::MacOs, Some('n'), command));
        assert!(!minimizes(System::MacOs, None, command));
        assert!(!minimizes(System::MacOs, Some('m'), Modifiers::default()));
        let with_option = Modifiers {
            alt: true,
            ..command
        };
        assert!(!minimizes(System::MacOs, Some('m'), with_option));
    }

    #[test]
    fn each_flag_of_slint_is_one_physical_key() {
        // the flag of Slint (control, shift, alt, meta) and the key it is: ctrl, alt, shift, logo
        let windows = [
            ([true, false, false, false], [true, false, false, false]),
            ([false, true, false, false], [false, false, true, false]),
            ([false, false, true, false], [false, true, false, false]),
            ([false, false, false, true], [false, false, false, true]),
        ];
        let macos = [
            // Slint's control is Command
            ([true, false, false, false], [false, false, false, true]),
            ([false, true, false, false], [false, false, true, false]),
            ([false, false, true, false], [false, true, false, false]),
            // and its meta is Control
            ([false, false, false, true], [true, false, false, false]),
        ];
        for (system, table) in [(System::Windows, windows), (System::MacOs, macos)] {
            for ([control, shift, alt, meta], [ctrl, option, shift_key, logo]) in table {
                assert_eq!(
                    physical_modifiers(system, control, shift, alt, meta),
                    Modifiers {
                        ctrl,
                        alt: option,
                        shift: shift_key,
                        logo,
                    },
                    "{system:?} control={control} shift={shift} alt={alt} meta={meta}"
                );
            }
        }
    }

    #[test]
    fn flags_held_together_stay_together_and_none_gives_none() {
        for system in System::ALL {
            assert_eq!(
                physical_modifiers(system, false, false, false, false),
                Modifiers::default()
            );
            assert_eq!(
                physical_modifiers(system, true, true, true, true),
                Modifiers {
                    ctrl: true,
                    alt: true,
                    shift: true,
                    logo: true,
                }
            );
            // the main modifier of the system is the one Slint calls control
            assert_eq!(
                physical_modifiers(system, true, false, false, false),
                Modifiers::main(system)
            );
        }
    }
}
