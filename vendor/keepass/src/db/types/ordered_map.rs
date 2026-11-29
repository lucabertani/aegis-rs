//! Aegis addition (not in upstream keepass 0.17.0, step 4.13): a small map with text keys that
//! keeps insertion order, stored as one vector of (key, value) pairs.
//!
//! It replaces `IndexMap<String, _>` for the fields, custom data and attachment names of an
//! entry. Those maps hold a handful of items, where a linear search is as fast as a hash lookup,
//! and an `IndexMap` cost an extra hash table, a stored hash per item and twice the struct size
//! for each of them: with 5,000 entries the fields alone took about 2.5 MB more than the pairs.
//!
//! Keys are shared `Arc<str>` (16 bytes, against 24 for a `String`). The standard field names
//! (`Title`, `UserName`, `Password`, `URL`, `Notes`, `otp`) are one process-wide allocation each,
//! and the XML reader gives every other name read from a file one allocation per database
//! ([KeyInterner]): 5,000 entries with a field `Account ID` hold one copy of the name.
//!
//! The methods follow the `IndexMap` ones the crate and Aegis use, with the same meaning
//! (`insert` on an existing key replaces the value in place; `shift_remove` keeps the order of
//! the others). Equality ignores the order, as `IndexMap`'s does.

use std::{
    collections::HashSet,
    iter::FromIterator,
    sync::{Arc, OnceLock},
};

use crate::db::fields;

/// Standard field names, allocated once for the process.
const STANDARD_KEYS: [&str; 6] = [
    fields::TITLE,
    fields::USERNAME,
    fields::PASSWORD,
    fields::URL,
    fields::NOTES,
    fields::OTP,
];

fn standard_key(key: &str) -> Option<Arc<str>> {
    static SHARED: OnceLock<Vec<Arc<str>>> = OnceLock::new();
    let shared = SHARED.get_or_init(|| STANDARD_KEYS.iter().map(|k| Arc::from(*k)).collect());
    shared.iter().find(|k| &***k == key).cloned()
}

fn key_of(key: String) -> Arc<str> {
    standard_key(&key).unwrap_or_else(|| Arc::from(key))
}

/// Gives equal names read from one file one shared allocation (see the module documentation).
#[derive(Debug, Default)]
pub(crate) struct KeyInterner(HashSet<Arc<str>>);

impl KeyInterner {
    pub(crate) fn intern(&mut self, key: String) -> Arc<str> {
        if let Some(shared) = standard_key(&key) {
            return shared;
        }
        if let Some(shared) = self.0.get(key.as_str()) {
            return shared.clone();
        }
        let shared: Arc<str> = Arc::from(key);
        self.0.insert(shared.clone());
        shared
    }
}

/// An insertion-ordered map from text keys to `V` (see the module documentation).
#[derive(Debug, Clone)]
pub struct OrderedMap<V> {
    items: Vec<(Arc<str>, V)>,
}

impl<V> Default for OrderedMap<V> {
    fn default() -> Self {
        Self { items: Vec::new() }
    }
}

impl<V> OrderedMap<V> {
    /// An empty map; allocates nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty map with room for `capacity` items.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            items: Vec::with_capacity(capacity),
        }
    }

    /// Number of items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// True when the map holds no item.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Number of items the map can hold without growing.
    pub fn capacity(&self) -> usize {
        self.items.capacity()
    }

    /// Frees the room the map does not use.
    pub fn shrink_to_fit(&mut self) {
        self.items.shrink_to_fit();
    }

    /// Removes every item.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// The position of `key`, if present.
    pub fn get_index_of(&self, key: &str) -> Option<usize> {
        self.items.iter().position(|(k, _)| &**k == key)
    }

    /// The value of `key`, if present.
    pub fn get(&self, key: &str) -> Option<&V> {
        self.items.iter().find(|(k, _)| &**k == key).map(|(_, v)| v)
    }

    /// The value of `key` for changing, if present.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.items.iter_mut().find(|(k, _)| &**k == key).map(|(_, v)| v)
    }

    /// True when `key` is present.
    pub fn contains_key(&self, key: &str) -> bool {
        self.get_index_of(key).is_some()
    }

    /// Sets the value of `key`. An existing key keeps its position and its old value is returned;
    /// a new key goes last.
    pub fn insert(&mut self, key: String, value: V) -> Option<V> {
        match self.get_mut(&key) {
            Some(slot) => Some(std::mem::replace(slot, value)),
            None => {
                self.items.push((key_of(key), value));
                None
            }
        }
    }

    /// [OrderedMap::insert] with a key already shared (from a [KeyInterner]).
    pub(crate) fn insert_shared(&mut self, key: Arc<str>, value: V) -> Option<V> {
        match self.get_mut(&key) {
            Some(slot) => Some(std::mem::replace(slot, value)),
            None => {
                self.items.push((key, value));
                None
            }
        }
    }

    /// Inserts `key` at position `index` (at most [OrderedMap::len]), moving the following items
    /// one place on. An existing key is moved to `index` and its old value returned.
    pub fn shift_insert(&mut self, index: usize, key: String, value: V) -> Option<V> {
        let old = self.shift_remove(&key);
        let index = index.min(self.items.len());
        self.items.insert(index, (key_of(key), value));
        old
    }

    /// Removes `key`, keeping the order of the other items, and returns its value.
    pub fn shift_remove(&mut self, key: &str) -> Option<V> {
        self.shift_remove_full(key).map(|(_, _, v)| v)
    }

    /// Removes `key`, keeping the order of the other items, and returns its position, the key and
    /// the value.
    pub fn shift_remove_full(&mut self, key: &str) -> Option<(usize, String, V)> {
        let index = self.get_index_of(key)?;
        let (k, v) = self.items.remove(index);
        Some((index, k.to_string(), v))
    }

    /// Keeps only the items for which `keep` returns true, in order.
    pub fn retain(&mut self, mut keep: impl FnMut(&str, &mut V) -> bool) {
        self.items.retain_mut(|(k, v)| keep(k, v));
    }

    /// The (key, value) pairs in order.
    pub fn iter(&self) -> Iter<'_, V> {
        Iter(self.items.iter())
    }

    /// The (key, value) pairs in order, values changeable.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&str, &mut V)> + '_ {
        self.items.iter_mut().map(|(k, v)| (&**k, v))
    }

    /// The keys in order.
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &str> + ExactSizeIterator + '_ {
        self.items.iter().map(|(k, _)| &**k)
    }

    /// The values in order.
    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> + ExactSizeIterator + '_ {
        self.items.iter().map(|(_, v)| v)
    }

    /// The values in order, changeable.
    pub fn values_mut(&mut self) -> impl DoubleEndedIterator<Item = &mut V> + ExactSizeIterator + '_ {
        self.items.iter_mut().map(|(_, v)| v)
    }
}

/// Iterator over the (key, value) pairs of an [OrderedMap], in order.
#[derive(Debug, Clone)]
pub struct Iter<'a, V>(std::slice::Iter<'a, (Arc<str>, V)>);

impl<'a, V> Iterator for Iter<'a, V> {
    type Item = (&'a str, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, v)| (&**k, v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<V> DoubleEndedIterator for Iter<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.0.next_back().map(|(k, v)| (&**k, v))
    }
}

impl<V> ExactSizeIterator for Iter<'_, V> {}

impl<'a, V> IntoIterator for &'a OrderedMap<V> {
    type Item = (&'a str, &'a V);
    type IntoIter = Iter<'a, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<V> IntoIterator for OrderedMap<V> {
    type Item = (String, V);
    type IntoIter = std::iter::Map<std::vec::IntoIter<(Arc<str>, V)>, fn((Arc<str>, V)) -> (String, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter().map(|(k, v)| (k.to_string(), v))
    }
}

impl<K: Into<String>, V> FromIterator<(K, V)> for OrderedMap<V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut map = OrderedMap::new();
        map.extend(iter);
        map
    }
}

impl<K: Into<String>, V> Extend<(K, V)> for OrderedMap<V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        let iter = iter.into_iter();
        self.items.reserve(iter.size_hint().0);
        for (k, v) in iter {
            self.insert(k.into(), v);
        }
    }
}

impl<V: PartialEq> PartialEq for OrderedMap<V> {
    /// Same keys with equal values, in any order (as `IndexMap`).
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}

impl<V: Eq> Eq for OrderedMap<V> {}

impl<V> std::ops::Index<&str> for OrderedMap<V> {
    type Output = V;

    /// The value of `key`; panics when it is missing (as `IndexMap`).
    #[allow(clippy::expect_used)]
    fn index(&self, key: &str) -> &V {
        self.get(key).expect("OrderedMap: key not found")
    }
}

#[cfg(feature = "serialization")]
impl<V: serde::Serialize> serde::Serialize for OrderedMap<V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_and_replaces_in_place() {
        let mut map = OrderedMap::new();
        assert_eq!(map.insert("b".into(), 1), None);
        assert_eq!(map.insert("Title".into(), 2), None);
        assert_eq!(map.insert("a".into(), 3), None);
        assert_eq!(map.insert("b".into(), 4), Some(1));
        assert_eq!(map.keys().collect::<Vec<_>>(), ["b", "Title", "a"]);
        assert_eq!(map.get("b"), Some(&4));
        assert_eq!(map.get("c"), None);
    }

    #[test]
    fn shift_remove_and_insert_keep_the_others_in_order() {
        let mut map: OrderedMap<i32> = vec![("a", 1), ("b", 2), ("c", 3)].into_iter().collect();
        assert_eq!(map.shift_remove_full("b"), Some((1, "b".to_string(), 2)));
        assert_eq!(map.keys().collect::<Vec<_>>(), ["a", "c"]);
        assert_eq!(map.shift_insert(1, "x".into(), 9), None);
        assert_eq!(map.keys().collect::<Vec<_>>(), ["a", "x", "c"]);
        assert_eq!(map.shift_insert(0, "c".into(), 7), Some(3));
        assert_eq!(map.keys().collect::<Vec<_>>(), ["c", "a", "x"]);
        assert_eq!(map.shift_remove("nope"), None);
    }

    #[test]
    fn equality_ignores_order() {
        let a: OrderedMap<i32> = vec![("a", 1), ("b", 2)].into_iter().collect();
        let b: OrderedMap<i32> = vec![("b", 2), ("a", 1)].into_iter().collect();
        let c: OrderedMap<i32> = vec![("b", 2), ("a", 5)].into_iter().collect();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, OrderedMap::new());
    }

    #[test]
    fn names_are_shared() {
        let mut map = OrderedMap::new();
        map.insert(String::from(fields::PASSWORD), ());
        map.insert(String::from("Custom"), ());
        let mut other = OrderedMap::new();
        other.insert(String::from(fields::PASSWORD), ());
        let (a, b) = (&map.items.first().unwrap().0, &other.items.first().unwrap().0);
        assert!(Arc::ptr_eq(a, b), "standard names are one allocation");

        let mut keys = KeyInterner::default();
        let first = keys.intern("Account ID".to_string());
        let second = keys.intern("Account ID".to_string());
        assert!(Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(&keys.intern(fields::TITLE.to_string()), &standard_key(fields::TITLE).unwrap()));
        let mut interned = OrderedMap::new();
        assert_eq!(interned.insert_shared(first, 1), None);
        assert_eq!(interned.insert_shared(second, 2), Some(1));
        assert_eq!(interned.len(), 1);

        let owned: Vec<(String, ())> = map.into_iter().collect();
        assert_eq!(owned, [("Password".to_string(), ()), ("Custom".to_string(), ())]);
    }
}
