//! In-memory search index over an unlocked [`Vault`], with ranking.
//!
//! The index is built from the vault's public read-only views and holds **no secrets**: it never
//! reads the password, the value of a protected custom field, the TOTP field (`otp`, and the
//! legacy `TOTP Seed` / `TOTP Settings`), or attachments' content. What it holds, folded to
//! lowercase without accents (see [`fold`]'s table), is, for each entry: title, user name, URL,
//! notes, tags, names of the custom fields, values of the **unprotected** custom fields, and the
//! entry's group path.
//!
//! The index is a snapshot. After a change to the vault, build it again with
//! [`SearchIndex::rebuild`] (a full rebuild; see the numbers in the step 1.8 report: it takes a
//! few milliseconds for 500 entries).
//!
//! # Matching
//!
//! The query is folded like the data and split on white space into terms. Every term must be
//! found, as a substring, in at least one field of the entry (AND; different terms may be found
//! in different fields). An empty query (or one with only white space) matches every entry.
//!
//! # Ranking
//!
//! For one term and one field, the *match tier* is the best of:
//!
//! | tier | when                                          |
//! |------|-----------------------------------------------|
//! | 100  | the field is exactly the term                 |
//! | 80   | the field starts with the term                |
//! | 60   | the term starts a word (after a non-letter, non-digit) |
//! | 30   | the term is found inside a word               |
//!
//! Each field kind has a weight: title 10, user name 5, URL 5, tag 4, group path 4, custom field
//! 3, notes 2. The score of a term is the largest `tier * weight` over the entry's fields, and the
//! score of the entry is the sum over the terms. So a title that starts with the term (800)
//! beats a user name that starts with it (400), and a word start in the title (600) beats a
//! prefix of the user name; a substring inside a word of the title (300) loses to a prefix of the
//! user name (400). Entries with equal scores keep the order of the empty query: folded title,
//! then folded group path, then identifier. An empty query gives every entry score 0.
//!
//! # Scope
//!
//! Entries in the recycle bin are left out of results unless [`SearchOptions::include_recycle_bin`]
//! is set. Expired entries are included. [`SearchIndex::build`] leaves out the entries of the
//! groups that have searching switched off (`EnableSearching`, inherited from the parent when the
//! group does not say, as KeePassXC resolves it: [`GroupView::searching_enabled`]), which is the
//! case of the recycle bin that KeePassXC and Aegis create, so by default that bin is not
//! indexed at all; [`SearchIndex::build_with`] takes a predicate that decides, per group, whether
//! its entries are indexed (`|_| true` indexes everything, the bin included, which
//! [`SearchOptions::include_recycle_bin`] can then show).
//!
//! A standard field (title, user name, URL, notes) that the database marks as protected is not
//! indexed, like the value of a protected custom field: its text is not searchable and does not
//! take part in the order of results.

mod fold;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::mem::size_of;

use crate::vault::{EntryId, EntryView, GroupId, GroupView, Vault};

/// Separator between the fields of an entry in the index; it cannot be typed in a query term.
const SEPARATOR: char = '\u{1}';

/// Which field of an entry produced a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    /// The title.
    Title,
    /// The user name.
    Username,
    /// The URL.
    Url,
    /// The notes.
    Notes,
    /// A tag.
    Tag,
    /// The name or the (unprotected) value of a custom field.
    Custom,
    /// The path of the entry's group (root group excluded), names joined by `/`.
    Path,
}

impl Field {
    const ALL: [Field; 7] = [
        Field::Title,
        Field::Username,
        Field::Url,
        Field::Notes,
        Field::Tag,
        Field::Custom,
        Field::Path,
    ];

    const fn bit(self) -> u8 {
        1 << self as u8
    }

    /// Weight of the field in the score.
    const fn weight(self) -> u32 {
        match self {
            Field::Title => 10,
            Field::Username | Field::Url => 5,
            Field::Tag | Field::Path => 4,
            Field::Custom => 3,
            Field::Notes => 2,
        }
    }
}

/// The set of fields in which a result matched at least one term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MatchedFields(u8);

impl MatchedFields {
    /// True when the match includes `field`.
    pub const fn contains(self, field: Field) -> bool {
        self.0 & field.bit() != 0
    }

    /// True when no field matched (an empty query).
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The fields in the set, in the order of [`Field`].
    pub fn iter(self) -> impl Iterator<Item = Field> {
        Field::ALL.into_iter().filter(move |f| self.contains(*f))
    }
}

/// One search result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchHit {
    /// The matching entry.
    pub id: EntryId,
    /// Ranking score, higher is better; 0 for an empty query. See the module documentation.
    pub score: u32,
    /// The fields in which at least one term was found.
    pub fields: MatchedFields,
}

/// Options of one search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchOptions {
    /// Also return entries in the recycle bin. Off by default.
    pub include_recycle_bin: bool,
    /// Return at most this many results (the best ones, in order); `None` for all.
    pub limit: Option<usize>,
}

/// Text of one entry, as given to the index builder in unit tests. `custom` holds the field name
/// and, for an unprotected field, its value; `None` means the value is withheld.
#[cfg(test)]
struct EntryText<'a> {
    title: &'a str,
    username: &'a str,
    url: &'a str,
    notes: &'a str,
    tags: Vec<&'a str>,
    custom: Vec<(&'a str, Option<&'a str>)>,
}

struct GroupInfo {
    /// Folded path in the text arena.
    path_start: usize,
    path_len: u32,
    in_bin: bool,
}

/// One field of an entry: its kind and the end of its text, relative to the start of the entry's
/// text. The field starts one separator after the end of the previous one.
///
/// Packed in 4 bytes (step 4.13): the kind in the low 3 bits, the end above them (an entry's
/// text would need 512 MiB to overflow; the end saturates like the other offsets).
#[derive(Clone, Copy)]
struct Slot(u32);

impl Slot {
    const KIND_BITS: u32 = 3;

    fn new(kind: Field, end: u32) -> Self {
        Self((end.min(u32::MAX >> Self::KIND_BITS) << Self::KIND_BITS) | kind as u32)
    }

    fn kind(self) -> Field {
        Field::ALL[(self.0 & ((1 << Self::KIND_BITS) - 1)) as usize]
    }

    fn end(self) -> u32 {
        self.0 >> Self::KIND_BITS
    }
}

struct EntryInfo {
    id: EntryId,
    group: u32,
    /// The entry's fields, folded and joined by [`SEPARATOR`], in the text arena.
    start: usize,
    len: u32,
    slot_start: u32,
    slot_count: u32,
}

/// A searchable snapshot of a vault. See the [module documentation](self).
pub struct SearchIndex {
    /// All folded text: group paths and entries' fields.
    text: String,
    groups: Vec<GroupInfo>,
    /// Sorted by folded title, then folded group path, then identifier: the order of an empty
    /// query and the tie-break of the ranking.
    entries: Vec<EntryInfo>,
    slots: Vec<Slot>,
}

impl SearchIndex {
    /// Indexes the entries of `vault` except those of groups with searching switched off
    /// ([`GroupView::searching_enabled`]); the recycle bin's entries are indexed only when the
    /// bin has searching on (see [`SearchOptions::include_recycle_bin`]).
    pub fn build(vault: &Vault) -> Self {
        Self::build_with(vault, |group| group.searching_enabled())
    }

    /// Like [`build`](Self::build), but indexes only the entries of the groups for which
    /// `searchable` returns true (the predicate looks at the entry's own group only; children
    /// are asked separately).
    pub fn build_with(vault: &Vault, mut searchable: impl FnMut(&GroupView<'_>) -> bool) -> Self {
        let group_count = vault.group_count();
        let mut builder = Builder::with_capacity(group_count, vault.entry_count());
        // group identifier -> (index in the builder, unfolded path)
        let mut paths: HashMap<GroupId, (u32, String)> = HashMap::with_capacity(group_count);
        for group in vault.groups() {
            let path = match group.parent().and_then(|parent| paths.get(&parent)) {
                // children of the root: just the name
                Some((_, parent_path)) if parent_path.is_empty() => group.name().to_owned(),
                Some((_, parent_path)) => format!("{parent_path}/{}", group.name()),
                // the root group itself (its name is not part of paths)
                None => String::new(),
            };
            let index = builder.add_group(&path, group.in_recycle_bin());
            if searchable(&group) {
                for entry in group.entries() {
                    builder.add_entry_view(index, entry);
                }
            }
            paths.insert(group.id(), (index, path));
        }
        builder.finish()
    }

    /// Replaces the index with a new one built from `vault` with [`build`](Self::build).
    pub fn rebuild(&mut self, vault: &Vault) {
        *self = Self::build(vault);
    }

    /// Number of indexed entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no entry is indexed.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes of heap memory the index holds (allocated capacity of its buffers).
    pub fn memory_bytes(&self) -> usize {
        self.text.capacity()
            + self.groups.capacity() * size_of::<GroupInfo>()
            + self.entries.capacity() * size_of::<EntryInfo>()
            + self.slots.capacity() * size_of::<Slot>()
    }

    /// Searches the index. See the module documentation for matching and ranking. Results are
    /// ordered by descending score, then by the order of an empty query.
    pub fn search(&self, query: &str, options: &SearchOptions) -> Vec<SearchHit> {
        let folded = fold::fold(query);
        let terms: Vec<&str> = folded
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|term| !term.is_empty())
            .collect();
        let visible =
            |entry: &EntryInfo| options.include_recycle_bin || !self.group(entry.group).in_bin;
        let mut found: Vec<Found> = Vec::new();
        if terms.is_empty() {
            let limit = options.limit.unwrap_or(usize::MAX);
            found.extend(
                (0..self.entries.len())
                    .filter(|&i| visible(&self.entries[i]))
                    .take(limit)
                    .map(|i| Found {
                        score: 0,
                        index: i,
                        fields: MatchedFields::default(),
                    }),
            );
            return self.hits(&found);
        }
        // Precompute `tier(path, term)` once per `(term, group)` into a flat buffer so scoring
        // never recomputes path tiers per entry (and `path_tier > 0` serves as the presence check).
        let group_count = self.groups.len();
        let mut path_tiers = Vec::with_capacity(terms.len().saturating_mul(group_count));
        for term in &terms {
            for g in &self.groups {
                path_tiers.push(tier(self.path_of(g), term));
            }
        }
        for (i, entry) in self.entries.iter().enumerate() {
            if !visible(entry) {
                continue;
            }
            let blob = self.blob_of(entry);
            let group = entry.group as usize;
            let mut blob_mask = 0u64;
            let mut all_present = true;
            for (t, term) in terms.iter().enumerate() {
                let in_path = path_tiers[t * group_count + group] > 0;
                if blob.contains(term) {
                    if t < 64 {
                        blob_mask |= 1u64 << t;
                    }
                } else if !in_path {
                    all_present = false;
                    break;
                }
            }
            if !all_present {
                continue;
            }
            let (score, fields) = self.score(entry, &terms, &path_tiers, group_count, blob_mask);
            found.push(Found {
                score,
                index: i,
                fields,
            });
        }
        let order = |a: &Found, b: &Found| b.score.cmp(&a.score).then(a.index.cmp(&b.index));
        if let Some(limit) = options.limit
            && limit < found.len()
        {
            if limit > 0 {
                found.select_nth_unstable_by(limit - 1, order);
            }
            found.truncate(limit);
        }
        found.sort_unstable_by(order);
        self.hits(&found)
    }

    fn hits(&self, found: &[Found]) -> Vec<SearchHit> {
        found
            .iter()
            .map(|f| SearchHit {
                id: self.entries[f.index].id,
                score: f.score,
                fields: f.fields,
            })
            .collect()
    }

    /// Score and matched fields of an entry that contains every term somewhere.
    fn score(
        &self,
        entry: &EntryInfo,
        terms: &[&str],
        path_tiers: &[u32],
        group_count: usize,
        blob_mask: u64,
    ) -> (u32, MatchedFields) {
        let blob = self.blob_of(entry);
        let group = entry.group as usize;
        let slots = self.slots_of(entry);
        let mut total = 0;
        let mut mask = 0u8;
        for (t, term) in terms.iter().enumerate() {
            let path_tier = path_tiers[t * group_count + group];
            let mut best = if path_tier > 0 {
                mask |= Field::Path.bit();
                path_tier * Field::Path.weight()
            } else {
                0
            };
            let in_blob = if t < 64 {
                (blob_mask & (1u64 << t)) != 0
            } else {
                blob.contains(term)
            };
            if in_blob {
                let mut start = 0usize;
                for slot in slots {
                    let end = slot.end() as usize;
                    let field_text = blob.get(start..end).unwrap_or("");
                    start = end + SEPARATOR.len_utf8();
                    let kind = slot.kind();
                    let weight = kind.weight();
                    if weight * 100 <= best {
                        // This slot cannot improve `best`; skip entirely if its field bit is
                        // already set, otherwise check presence with fast `.contains(term)` to
                        // keep `(score, MatchedFields)` bit-for-bit identical (D52).
                        if (mask & kind.bit()) == 0 && field_text.contains(term) {
                            mask |= kind.bit();
                        }
                    } else {
                        let t_val = tier(field_text, term);
                        if t_val > 0 {
                            best = best.max(t_val * weight);
                            mask |= kind.bit();
                        }
                    }
                }
            }
            total += best;
        }
        (total, MatchedFields(mask))
    }

    fn group(&self, index: u32) -> &GroupInfo {
        &self.groups[index as usize]
    }

    fn path_of(&self, group: &GroupInfo) -> &str {
        let end = group.path_start + group.path_len as usize;
        self.text.get(group.path_start..end).unwrap_or("")
    }

    fn blob_of(&self, entry: &EntryInfo) -> &str {
        let end = entry.start + entry.len as usize;
        self.text.get(entry.start..end).unwrap_or("")
    }

    fn slots_of(&self, entry: &EntryInfo) -> &[Slot] {
        let start = entry.slot_start as usize;
        self.slots
            .get(start..start + entry.slot_count as usize)
            .unwrap_or(&[])
    }

    /// The whole folded text of the index, for tests that check what it holds.
    #[cfg(test)]
    fn raw_text(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Debug for SearchIndex {
    /// Shows only counts: the index holds user text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchIndex")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

struct Found {
    score: u32,
    /// Position in `entries`.
    index: usize,
    fields: MatchedFields,
}

/// Match tier of `term` in `field` (both folded); 0 when it is not found.
fn tier(field: &str, term: &str) -> u32 {
    if field == term {
        return 100;
    }
    if field.starts_with(term) {
        return 80;
    }
    let mut inside = false;
    for (pos, _) in field.match_indices(term) {
        let word_start = field
            .get(..pos)
            .and_then(|before| before.chars().next_back())
            .is_none_or(|ch| !ch.is_alphanumeric());
        if word_start {
            return 60;
        }
        inside = true;
    }
    if inside { 30 } else { 0 }
}

/// The text of a standard field, or nothing when the database marks the field as protected.
fn unless(protected: bool, text: &str) -> &str {
    if protected { "" } else { text }
}

#[derive(Default)]
struct Builder {
    text: String,
    groups: Vec<GroupInfo>,
    entries: Vec<EntryInfo>,
    slots: Vec<Slot>,
}

impl Builder {
    fn with_capacity(group_count: usize, entry_count: usize) -> Self {
        Self {
            text: String::with_capacity(entry_count.saturating_mul(128)),
            groups: Vec::with_capacity(group_count),
            entries: Vec::with_capacity(entry_count),
            slots: Vec::with_capacity(entry_count.saturating_mul(5)),
        }
    }

    /// Adds a group with its unfolded `path`; returns its index.
    fn add_group(&mut self, path: &str, in_bin: bool) -> u32 {
        let path_start = self.text.len();
        fold::fold_into(&mut self.text, path);
        self.groups.push(GroupInfo {
            path_start,
            path_len: to_u32(self.text.len() - path_start),
            in_bin,
        });
        to_u32(self.groups.len() - 1)
    }

    /// Streams an entry's fields straight from its vault view without allocating temporary `Vec`s.
    fn add_entry_view(&mut self, group: u32, entry: EntryView<'_>) {
        let start = self.text.len();
        let slot_start = self.slots.len();
        // the title slot always exists (even empty) and is the first one
        self.field(
            start,
            Field::Title,
            unless(entry.title_protected(), entry.title()),
        );
        self.field(
            start,
            Field::Username,
            unless(entry.username_protected(), entry.username()),
        );
        self.field(
            start,
            Field::Url,
            unless(entry.url_protected(), entry.url()),
        );
        self.field(
            start,
            Field::Notes,
            unless(entry.notes_protected(), entry.notes()),
        );
        for tag in entry.tags_iter() {
            self.field(start, Field::Tag, tag);
        }
        for (field, value) in entry.custom_fields_with_unprotected() {
            if !field.is_totp() {
                self.field(start, Field::Custom, field.name);
                if let Some(value) = value {
                    self.field(start, Field::Custom, value);
                }
            }
        }
        self.entries.push(EntryInfo {
            id: entry.id(),
            group,
            start,
            len: to_u32(self.text.len() - start),
            slot_start: to_u32(slot_start),
            slot_count: to_u32(self.slots.len() - slot_start),
        });
    }

    #[cfg(test)]
    fn add_entry(&mut self, id: EntryId, group: u32, entry: &EntryText<'_>) {
        let start = self.text.len();
        let slot_start = self.slots.len();
        // the title slot always exists (even empty) and is the first one
        self.field(start, Field::Title, entry.title);
        self.field(start, Field::Username, entry.username);
        self.field(start, Field::Url, entry.url);
        self.field(start, Field::Notes, entry.notes);
        for tag in &entry.tags {
            self.field(start, Field::Tag, tag);
        }
        for (name, value) in &entry.custom {
            self.field(start, Field::Custom, name);
            if let Some(value) = value {
                self.field(start, Field::Custom, value);
            }
        }
        self.entries.push(EntryInfo {
            id,
            group,
            start,
            len: to_u32(self.text.len() - start),
            slot_start: to_u32(slot_start),
            slot_count: to_u32(self.slots.len() - slot_start),
        });
    }

    /// Appends a field to the entry text that starts at `start`; empty fields are skipped,
    /// except the title (the first field, which is always present).
    fn field(&mut self, start: usize, kind: Field, text: &str) {
        if text.is_empty() && kind != Field::Title {
            return;
        }
        if kind != Field::Title {
            self.text.push(SEPARATOR);
        }
        fold::fold_into(&mut self.text, text);
        self.slots
            .push(Slot::new(kind, to_u32(self.text.len() - start)));
    }

    fn finish(mut self) -> SearchIndex {
        let text = &self.text;
        let groups = &self.groups;
        self.entries.sort_by(|a, b| {
            let key = |e: &EntryInfo| {
                let title_end = self.slots[e.slot_start as usize].end() as usize;
                let title = text.get(e.start..e.start + title_end).unwrap_or("");
                let g = &groups[e.group as usize];
                let path = text.get(g.path_start..g.path_start + g.path_len as usize);
                (title, path.unwrap_or(""), e.id)
            };
            key(a).cmp(&key(b))
        });
        self.text.shrink_to_fit();
        self.groups.shrink_to_fit();
        self.entries.shrink_to_fit();
        self.slots.shrink_to_fit();
        SearchIndex {
            text: self.text,
            groups: self.groups,
            entries: self.entries,
            slots: self.slots,
        }
    }
}

/// `value` as u32; saturates (an entry or arena of 4 GiB does not occur in practice).
fn to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}
