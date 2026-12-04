//! The group of the entries saved from the browser (step 6.20, D137).
//!
//! Passwords saved from the extension and passkeys created by a site used to go to the root group.
//! Now each database names a **default group** for them, chosen in the database settings window,
//! and the user can pick another one at every save (the "Save" bar of the extension, the passkey
//! window of the app), with the default already selected.
//!
//! The default is kept **in the file**, in the database's custom data (`Meta/CustomData`, where
//! KeePassXC keeps its own settings and which it writes back untouched), under
//! [`BROWSER_GROUP_KEY`], as the group's UUID in hyphenated lowercase: it goes wherever the file
//! goes. The root group is the default when the item is missing, is not a UUID, or names a group
//! that no longer exists or is in the recycle bin; choosing the root removes the item. None of
//! these is an error.
//!
//! The groups offered are every group of the tree, root first and in tree order, except the
//! recycle bin and what is inside it; each is named by its readable path ("Mail/Work"), the root
//! by its own name, or else the database's, or else the file's.

use aegis_core::vault::{EditError, GroupId, Vault};

/// The key of the database's custom data item that names the default group.
pub const BROWSER_GROUP_KEY: &str = "AEGIS_BROWSER_GROUP";

/// A group a new entry from the browser can go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupChoice {
    pub id: GroupId,
    /// The readable path, or the root's name.
    pub label: String,
}

/// A group that can take a new entry: it exists and is not in the recycle bin.
pub(crate) fn usable(vault: &Vault, id: GroupId) -> bool {
    vault.group(id).is_some_and(|group| !group.in_recycle_bin())
}

/// The groups a new entry from the browser can go to: root first, then the tree in order, without
/// the recycle bin and its content. `root_label` names the root group.
pub(crate) fn choices(vault: &Vault, root_label: &str) -> Vec<GroupChoice> {
    let paths = crate::db::group_paths(vault);
    vault
        .groups()
        .filter(|group| !group.in_recycle_bin())
        .map(|group| {
            let label = match paths.get(&group.id()) {
                Some(path) if !path.is_empty() => path.to_string(),
                _ => root_label.to_owned(),
            };
            GroupChoice {
                id: group.id(),
                label,
            }
        })
        .collect()
}

/// A UUID as text: hyphenated or not, in either case, spaces around it ignored.
fn parse_uuid(text: &str) -> Option<GroupId> {
    let hex: Vec<u8> = text.trim().bytes().filter(|&b| b != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, pair) in hex.chunks(2).enumerate() {
        let digits = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(digits, 16).ok()?;
    }
    Some(GroupId::from_bytes(out))
}

/// The default group of the database: the one its custom data names, when that group can take a
/// new entry; otherwise the root group.
pub(crate) fn default_group(vault: &Vault) -> GroupId {
    vault
        .metadata()
        .custom_data(BROWSER_GROUP_KEY)
        .and_then(parse_uuid)
        .filter(|&id| usable(vault, id))
        .unwrap_or_else(|| vault.root().id())
}

/// The group a new entry goes to: `wanted` when it can take it, otherwise the default group.
pub(crate) fn target_group(vault: &Vault, wanted: Option<GroupId>) -> GroupId {
    wanted
        .filter(|&id| usable(vault, id))
        .unwrap_or_else(|| default_group(vault))
}

/// Makes `group` the default group: the root removes the item. Returns whether the file changed.
///
/// # Errors
///
/// Those of [`Vault::set_custom_data`] (none for a UUID).
pub(crate) fn set_default_group(vault: &mut Vault, group: GroupId) -> Result<bool, EditError> {
    if group == vault.root().id() {
        vault.set_custom_data(BROWSER_GROUP_KEY, None)
    } else {
        vault.set_custom_data(BROWSER_GROUP_KEY, Some(&group.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids_are_read_in_any_usual_form() {
        let id = GroupId::from_bytes([
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a,
            0x69, 0x78,
        ]);
        for text in [
            "fedcba98-7654-3210-0f1e-2d3c4b5a6978",
            "FEDCBA98-7654-3210-0F1E-2D3C4B5A6978",
            "fedcba9876543210 0f1e2d3c4b5a6978"
                .replace(' ', "")
                .as_str(),
            " fedcba98-7654-3210-0f1e-2d3c4b5a6978\n",
        ] {
            assert_eq!(parse_uuid(text), Some(id), "{text}");
        }
        assert_eq!(parse_uuid(&id.to_string()), Some(id));
        for bad in [
            "",
            "root",
            "fedcba98-7654-3210-0f1e-2d3c4b5a697",
            "zz".repeat(16).as_str(),
        ] {
            assert_eq!(parse_uuid(bad), None, "{bad}");
        }
    }
}
