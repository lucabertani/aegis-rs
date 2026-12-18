//! The language the user reads: the first of `NSLocale.preferredLanguages`, the list of System
//! Settings, General, Language & Region (and the choice made there for this app alone, when there
//! is one). `NSLocale.currentLocale` was not chosen: it follows the *region* (dates, numbers),
//! which many users set differently from the language, as on Windows.

use objc2::rc::autoreleasepool;
use objc2_foundation::NSLocale;

use crate::SystemLocale;

/// The preferred language of the user, as a locale tag. See the [module documentation](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct MacSystemLocale;

impl SystemLocale for MacSystemLocale {
    fn language_tag(&self) -> Option<String> {
        // the threads of the program have no pool of their own
        autoreleasepool(|_| {
            NSLocale::preferredLanguages()
                .firstObject()
                .map(|tag| tag.to_string())
                .filter(|tag| !tag.is_empty())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_real_language_looks_like_a_language_tag() {
        // asks the real system; whatever the language, a tag is letters, digits and dashes
        let tag = MacSystemLocale
            .language_tag()
            .expect("macOS has a preferred language");
        assert!(tag.len() >= 2, "{tag}");
        assert!(
            tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "{tag}"
        );
        assert!(tag.chars().next().is_some_and(|c| c.is_ascii_alphabetic()));
    }

    #[test]
    fn the_language_can_be_asked_from_any_thread() {
        let here = MacSystemLocale.language_tag();
        let there = std::thread::spawn(|| MacSystemLocale.language_tag())
            .join()
            .expect("no panic");
        assert_eq!(here, there);
    }
}
