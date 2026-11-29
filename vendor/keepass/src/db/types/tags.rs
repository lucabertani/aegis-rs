//! Aegis addition (not in upstream keepass 0.17.0, step 4.13): the tags of an entry, kept in one
//! allocation.
//!
//! Upstream stores `Vec<String>`: one heap block for the list and one per tag. Most entries
//! have a few short tags, so the blocks and their bookkeeping cost more than the text (about
//! 0.5 MB with two tags on each of 5,000 entries). Here the tags are joined by U+0000, which no
//! tag can hold (XML 1.0 has no way to write it), in one boxed string; no tags is no allocation.
//! A list with one empty tag (what `<Tags></Tags>` reads as, see `format::xml_db::tags`) stays
//! distinct from an empty list.

use std::{fmt, iter::FromIterator};

/// Joins the tags in the stored text.
const SEPARATOR: char = '\u{0}';

/// The tags of an entry, in order. Compares like the list of its tags.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Tags(Option<Box<str>>);

impl Tags {
    /// No tags.
    pub fn new() -> Self {
        Tags(None)
    }

    /// The tags in order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &str> + '_ {
        self.0.as_deref().into_iter().flat_map(|joined| joined.split(SEPARATOR))
    }

    /// Number of tags.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// True when there is no tag.
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// True when `tag` is one of the tags.
    pub fn contains(&self, tag: &str) -> bool {
        self.iter().any(|t| t == tag)
    }

    /// Adds `tag` as the last tag. A U+0000 in it is replaced by U+FFFD (it cannot be stored).
    pub fn push(&mut self, tag: impl AsRef<str>) {
        let tag = clean(tag.as_ref());
        let joined = match self.0.take() {
            None => tag.into_owned(),
            Some(old) => {
                let mut joined = String::with_capacity(old.len() + 1 + tag.len());
                joined.push_str(&old);
                joined.push(SEPARATOR);
                joined.push_str(&tag);
                joined
            }
        };
        self.0 = Some(joined.into_boxed_str());
    }

    /// The tags as a list of strings.
    pub fn to_vec(&self) -> Vec<String> {
        self.iter().map(str::to_owned).collect()
    }
}

fn clean(tag: &str) -> std::borrow::Cow<'_, str> {
    if tag.contains(SEPARATOR) {
        tag.replace(SEPARATOR, "\u{fffd}").into()
    } else {
        tag.into()
    }
}

impl<S: AsRef<str>> FromIterator<S> for Tags {
    fn from_iter<I: IntoIterator<Item = S>>(iter: I) -> Self {
        let mut joined: Option<String> = None;
        for tag in iter {
            let tag = clean(tag.as_ref());
            match joined.as_mut() {
                None => joined = Some(tag.into_owned()),
                Some(joined) => {
                    joined.push(SEPARATOR);
                    joined.push_str(&tag);
                }
            }
        }
        Tags(joined.map(String::into_boxed_str))
    }
}

impl From<Vec<String>> for Tags {
    fn from(tags: Vec<String>) -> Self {
        tags.iter().collect()
    }
}

impl From<&[&str]> for Tags {
    fn from(tags: &[&str]) -> Self {
        tags.iter().collect()
    }
}

impl<S: AsRef<str>> PartialEq<[S]> for Tags {
    fn eq(&self, other: &[S]) -> bool {
        self.iter().eq(other.iter().map(AsRef::as_ref))
    }
}

impl<S: AsRef<str>> PartialEq<Vec<S>> for Tags {
    fn eq(&self, other: &Vec<S>) -> bool {
        *self == other[..]
    }
}

impl<S: AsRef<str>, const N: usize> PartialEq<[S; N]> for Tags {
    fn eq(&self, other: &[S; N]) -> bool {
        *self == other[..]
    }
}

impl fmt::Debug for Tags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

#[cfg(feature = "serialization")]
impl serde::Serialize for Tags {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_and_empty_tags() {
        let none = Tags::new();
        assert!(none.is_empty());
        assert_eq!(none.len(), 0);
        let one_empty: Tags = vec![String::new()].into();
        assert!(!one_empty.is_empty());
        assert_eq!(one_empty.len(), 1);
        assert_ne!(none, one_empty);
        let tags: Tags = vec!["b".to_string(), String::new(), "a".to_string()].into();
        assert_eq!(tags.to_vec(), ["b", "", "a"]);
        assert_eq!(tags, ["b", "", "a"]);
        assert!(tags.contains("a") && tags.contains("") && !tags.contains("c"));
    }

    #[test]
    fn push_appends() {
        let mut tags = Tags::new();
        tags.push("x");
        tags.push(String::from("y"));
        assert_eq!(tags, vec!["x", "y"]);
        assert_eq!(format!("{:?}", tags), r#"["x", "y"]"#);
    }

    #[test]
    fn a_nul_cannot_split_a_tag() {
        let mut tags = Tags::new();
        tags.push("a\u{0}b");
        assert_eq!(tags, ["a\u{fffd}b"]);
    }
}
