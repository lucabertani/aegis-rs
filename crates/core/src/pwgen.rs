//! Random password generation.
//!
//! Characters are chosen with rejection sampling over operating-system randomness, so every
//! character of a pool is equally likely and there is no modulo bias. Generated text and
//! intermediate buffers that hold password characters or random bytes are wiped on drop.

use std::fmt;

use zeroize::Zeroizing;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
/// Printable ASCII punctuation.
const SYMBOLS: &[u8] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
/// Characters removed from every pool when `exclude_ambiguous` is set.
const AMBIGUOUS: &[u8] = b"0Oo1lI|";

/// Settings that control [`generate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Number of characters in the generated password. Must be at least 1.
    pub length: usize,
    /// Include lowercase letters `a-z`.
    pub lowercase: bool,
    /// Include uppercase letters `A-Z`.
    pub uppercase: bool,
    /// Include digits `0-9`.
    pub digits: bool,
    /// Include printable ASCII punctuation.
    pub symbols: bool,
    /// Remove visually ambiguous characters (`0 O o 1 l I |`) from every pool.
    pub exclude_ambiguous: bool,
    /// Guarantee at least one character from every enabled class.
    pub require_each_class: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            require_each_class: true,
        }
    }
}

impl Options {
    /// The enabled character classes, with ambiguous characters removed when requested.
    /// Every returned pool is non-empty and the pools are pairwise disjoint.
    fn classes(&self) -> Vec<Vec<u8>> {
        let flags = [
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ];
        flags
            .into_iter()
            .filter(|(enabled, _)| *enabled)
            .map(|(_, pool)| {
                pool.iter()
                    .copied()
                    .filter(|c| !(self.exclude_ambiguous && AMBIGUOUS.contains(c)))
                    .collect()
            })
            .collect()
    }
}

/// A generated password. The text is wiped from memory when the value is dropped.
pub struct Password(Zeroizing<String>);

impl Password {
    /// The password text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

/// Reasons a password cannot be generated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No character class is enabled.
    NoCharacterClass,
    /// The requested length is zero.
    ZeroLength,
    /// `require_each_class` is set and the length is smaller than the number of enabled classes.
    LengthBelowClassCount {
        /// The requested length.
        length: usize,
        /// The number of enabled classes.
        classes: usize,
    },
    /// The operating system failed to provide random bytes.
    Random(getrandom::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCharacterClass => f.write_str("no character class is enabled"),
            Self::ZeroLength => f.write_str("password length must be at least 1"),
            Self::LengthBelowClassCount { length, classes } => write!(
                f,
                "password length {length} is smaller than the {classes} enabled character classes"
            ),
            Self::Random(_) => f.write_str("the operating system random source failed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Random(inner) => Some(inner),
            _ => None,
        }
    }
}

impl From<getrandom::Error> for Error {
    fn from(err: getrandom::Error) -> Self {
        Self::Random(err)
    }
}

/// Generates a password according to `options`.
///
/// With `require_each_class`, one character is drawn from each enabled class first, the
/// remaining positions are drawn from the union of all enabled pools, and the whole sequence
/// is shuffled with an unbiased Fisher-Yates shuffle.
///
/// # Errors
///
/// Returns an [`Error`] if no class is enabled, the length is zero, the length is below the
/// number of enabled classes while `require_each_class` is set, or the OS random source fails.
pub fn generate(options: &Options) -> Result<Password, Error> {
    let classes = options.classes();
    if classes.is_empty() {
        return Err(Error::NoCharacterClass);
    }
    if options.length == 0 {
        return Err(Error::ZeroLength);
    }
    if options.require_each_class && options.length < classes.len() {
        return Err(Error::LengthBelowClassCount {
            length: options.length,
            classes: classes.len(),
        });
    }

    let union: Vec<u8> = classes.concat();
    let mut chars: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(options.length));
    if options.require_each_class {
        for class in &classes {
            chars.push(pick_char(class)?);
        }
    }
    while chars.len() < options.length {
        chars.push(pick_char(&union)?);
    }
    if options.require_each_class {
        shuffle(&mut chars)?;
    }

    // All pool characters are ASCII, so each byte maps to exactly one `char`.
    let mut text: Zeroizing<String> = Zeroizing::new(String::with_capacity(options.length));
    for &byte in chars.iter() {
        text.push(char::from(byte));
    }
    Ok(Password(text))
}

/// Estimated entropy of a password generated with `options`, in bits:
/// `length * log2(pool size)`.
///
/// This ignores the small reduction in entropy caused by `require_each_class`, which forces
/// at least one character from each class. Returns `0.0` when no class is enabled.
pub fn entropy_bits(options: &Options) -> f64 {
    let pool_size: usize = options.classes().iter().map(Vec::len).sum();
    if pool_size == 0 {
        return 0.0;
    }
    options.length as f64 * (pool_size as f64).log2()
}

/// Returns a uniformly distributed integer in `0..bound` using rejection sampling over
/// 64-bit random values. `bound` must be at least 1.
fn uniform_index(bound: usize) -> Result<usize, Error> {
    debug_assert!(bound > 0, "uniform_index requires a non-zero bound");
    let bound = bound as u64;
    // Accept only values below the largest multiple of `bound` that fits in u64. Since
    // 2^64 mod bound == (u64::MAX % bound + 1) % bound, this keeps `zone + 1` a multiple of
    // `bound`, so `value % bound` is unbiased.
    let zone = u64::MAX - (u64::MAX % bound + 1) % bound;
    let mut buf = Zeroizing::new([0u8; 8]);
    loop {
        getrandom::fill(&mut buf[..])?;
        let value = u64::from_le_bytes(*buf);
        if value <= zone {
            return Ok((value % bound) as usize);
        }
    }
}

/// Picks one byte from a non-empty pool, uniformly.
fn pick_char(pool: &[u8]) -> Result<u8, Error> {
    Ok(pool[uniform_index(pool.len())?])
}

/// Unbiased in-place Fisher-Yates shuffle.
fn shuffle(bytes: &mut [u8]) -> Result<(), Error> {
    for i in (1..bytes.len()).rev() {
        let j = uniform_index(i + 1)?;
        bytes.swap(i, j);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(lowercase: bool, uppercase: bool, digits: bool, symbols: bool) -> Options {
        Options {
            lowercase,
            uppercase,
            digits,
            symbols,
            ..Options::default()
        }
    }

    fn allowed(options: &Options) -> Vec<u8> {
        options.classes().concat()
    }

    #[test]
    fn default_options_match_spec() {
        let d = Options::default();
        assert_eq!(d.length, 20);
        assert!(d.lowercase && d.uppercase && d.digits && d.symbols);
        assert!(!d.exclude_ambiguous);
        assert!(d.require_each_class);
    }

    #[test]
    fn length_is_respected() {
        for length in [1, 2, 8, 20, 64, 257] {
            let opts = Options {
                length,
                require_each_class: false,
                ..Options::default()
            };
            let pw = generate(&opts).expect("generation succeeds");
            assert_eq!(pw.as_str().len(), length);
        }
    }

    #[test]
    fn length_is_respected_with_required_classes() {
        for length in [4, 5, 20, 100] {
            let opts = Options {
                length,
                ..Options::default()
            };
            let pw = generate(&opts).expect("generation succeeds");
            assert_eq!(pw.as_str().len(), length);
        }
    }

    #[test]
    fn only_allowed_characters_appear() {
        for bits in 1u8..16 {
            for exclude_ambiguous in [false, true] {
                let opts = Options {
                    length: 64,
                    lowercase: bits & 1 != 0,
                    uppercase: bits & 2 != 0,
                    digits: bits & 4 != 0,
                    symbols: bits & 8 != 0,
                    exclude_ambiguous,
                    require_each_class: bits % 2 == 0,
                };
                let pool = allowed(&opts);
                for _ in 0..10 {
                    let pw = generate(&opts).expect("generation succeeds");
                    for c in pw.as_str().bytes() {
                        assert!(
                            pool.contains(&c),
                            "unexpected char {:?} for {opts:?}",
                            c as char
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn symbols_only_come_from_punctuation_set() {
        let opts = only(false, false, false, true);
        let pw = generate(&Options {
            length: 200,
            require_each_class: false,
            ..opts
        })
        .expect("generation succeeds");
        assert!(pw.as_str().bytes().all(|c| c.is_ascii_punctuation()));
    }

    #[test]
    fn ambiguous_characters_are_excluded_when_requested() {
        let opts = Options {
            length: 100,
            exclude_ambiguous: true,
            ..Options::default()
        };
        for _ in 0..50 {
            let pw = generate(&opts).expect("generation succeeds");
            assert!(!pw.as_str().bytes().any(|c| AMBIGUOUS.contains(&c)));
        }
    }

    #[test]
    fn ambiguous_characters_can_appear_when_not_excluded() {
        let opts = Options {
            length: 2000,
            require_each_class: false,
            ..Options::default()
        };
        let pw = generate(&opts).expect("generation succeeds");
        assert!(pw.as_str().bytes().any(|c| AMBIGUOUS.contains(&c)));
    }

    #[test]
    fn every_enabled_class_appears_at_minimum_length() {
        let opts = Options {
            length: 4,
            ..Options::default()
        };
        for _ in 0..500 {
            let pw = generate(&opts).expect("generation succeeds");
            let s = pw.as_str();
            assert!(
                s.bytes().any(|c| c.is_ascii_lowercase()),
                "no lowercase in {s:?}"
            );
            assert!(
                s.bytes().any(|c| c.is_ascii_uppercase()),
                "no uppercase in {s:?}"
            );
            assert!(s.bytes().any(|c| c.is_ascii_digit()), "no digit in {s:?}");
            assert!(
                s.bytes().any(|c| c.is_ascii_punctuation()),
                "no symbol in {s:?}"
            );
        }
    }

    #[test]
    fn required_classes_at_minimum_length_for_partial_sets() {
        let opts = Options {
            length: 2,
            ..only(false, false, true, true)
        };
        for _ in 0..500 {
            let pw = generate(&opts).expect("generation succeeds");
            let s = pw.as_str();
            assert!(s.bytes().any(|c| c.is_ascii_digit()), "no digit in {s:?}");
            assert!(
                s.bytes().any(|c| c.is_ascii_punctuation()),
                "no symbol in {s:?}"
            );
        }
    }

    #[test]
    fn no_class_enabled_is_an_error() {
        let opts = only(false, false, false, false);
        assert_eq!(generate(&opts).err(), Some(Error::NoCharacterClass));
    }

    #[test]
    fn zero_length_is_an_error() {
        let opts = Options {
            length: 0,
            ..Options::default()
        };
        assert_eq!(generate(&opts).err(), Some(Error::ZeroLength));
    }

    #[test]
    fn length_below_class_count_is_an_error_when_required() {
        let opts = Options {
            length: 3,
            ..Options::default()
        };
        assert_eq!(
            generate(&opts).err(),
            Some(Error::LengthBelowClassCount {
                length: 3,
                classes: 4
            })
        );
    }

    #[test]
    fn length_below_class_count_is_fine_when_not_required() {
        let opts = Options {
            length: 3,
            require_each_class: false,
            ..Options::default()
        };
        assert_eq!(
            generate(&opts).expect("generation succeeds").as_str().len(),
            3
        );
    }

    #[test]
    fn error_messages_are_meaningful() {
        assert!(
            Error::NoCharacterClass
                .to_string()
                .contains("no character class")
        );
        assert!(Error::ZeroLength.to_string().contains("at least 1"));
        let short = Error::LengthBelowClassCount {
            length: 3,
            classes: 4,
        };
        assert!(short.to_string().contains("3") && short.to_string().contains("4"));
        let random = Error::Random(getrandom::Error::UNSUPPORTED);
        assert!(std::error::Error::source(&random).is_some());
    }

    #[test]
    fn consecutive_passwords_differ() {
        let opts = Options::default();
        let a = generate(&opts).expect("generation succeeds");
        let b = generate(&opts).expect("generation succeeds");
        assert_ne!(a.as_str(), b.as_str());
    }

    #[test]
    fn debug_output_does_not_leak_the_password() {
        let pw = generate(&Options::default()).expect("generation succeeds");
        let shown = format!("{pw:?}");
        assert!(!shown.contains(pw.as_str()));
    }

    #[test]
    fn uniform_index_is_roughly_uniform() {
        const DRAWS: usize = 60_000;
        const BUCKETS: usize = 6;
        let mut counts = [0usize; BUCKETS];
        for _ in 0..DRAWS {
            counts[uniform_index(BUCKETS).expect("random source works")] += 1;
        }
        let expected = DRAWS as f64 / BUCKETS as f64;
        for (bucket, &count) in counts.iter().enumerate() {
            let deviation = (count as f64 - expected).abs() / expected;
            assert!(
                deviation <= 0.05,
                "bucket {bucket} has {count} draws, expected about {expected}"
            );
        }
    }

    #[test]
    fn uniform_index_bound_one_is_always_zero() {
        for _ in 0..100 {
            assert_eq!(uniform_index(1).expect("random source works"), 0);
        }
    }

    #[test]
    fn entropy_matches_hand_computed_values() {
        // Default: 26 + 26 + 10 + 32 = 94 symbols, 20 * log2(94) = 131.0917770335...
        let default_bits = entropy_bits(&Options::default());
        assert!(
            (default_bits - 131.091_777_033_552_76).abs() < 1e-9,
            "got {default_bits}"
        );

        // Lowercase only, ambiguous excluded: 26 - 2 (l, o) = 24, 10 * log2(24) = 45.8496...
        let opts = Options {
            length: 10,
            exclude_ambiguous: true,
            ..only(true, false, false, false)
        };
        let bits = entropy_bits(&opts);
        assert!((bits - 45.849_625_007_211_56).abs() < 1e-9, "got {bits}");
    }

    #[test]
    fn entropy_is_zero_without_classes() {
        assert_eq!(entropy_bits(&only(false, false, false, false)), 0.0);
    }
}
