//! Options for creating a new database.

/// Name of the root group of a new database unless [`CreateOptions::root_group_name`] says
/// otherwise, as KeePassXC's new-database wizard names it.
const DEFAULT_ROOT_GROUP_NAME: &str = "Root";
/// Name of the recycle bin group a deletion creates unless the app says otherwise (KeePassXC's
/// English name).
pub(super) const DEFAULT_RECYCLE_BIN_NAME: &str = "Recycle Bin";

/// Choices for [`Vault::create`](super::Vault::create) and
/// [`VaultFile::create`](super::VaultFile::create) beyond the name, the credentials and the
/// encryption settings. [`CreateOptions::default`] gives what a plain new database has; build
/// others with the methods, so that options added later do not break callers:
///
/// ```
/// # use aegis_core::vault::CreateOptions;
/// let options = CreateOptions::new().root_group_name("Radice");
/// assert_eq!(options.root_group_name, "Radice");
/// assert_eq!(CreateOptions::default().root_group_name, "Root");
/// assert_eq!(CreateOptions::default().recycle_bin_name, "Recycle Bin");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreateOptions {
    /// The name of the root group (the app passes it translated, according to the language).
    /// Any text KeePass can store, the empty string included; a control character an XML file
    /// cannot carry is refused with [`Error::InvalidText`](super::Error::InvalidText).
    /// `"Root"` by default.
    pub root_group_name: String,
    /// The name the recycle bin group gets when the first deletion creates it (the app passes it
    /// translated). Same rules as the root group name; a refused text gives
    /// [`Error::InvalidText`](super::Error::InvalidText) with `recycle bin name`.
    /// `"Recycle Bin"` by default. For a database that is opened, not created, use
    /// [`Vault::set_recycle_bin_name`](super::Vault::set_recycle_bin_name).
    pub recycle_bin_name: String,
}

impl CreateOptions {
    /// The default options (root group named `Root`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the name of the root group.
    #[must_use]
    pub fn root_group_name(mut self, name: &str) -> Self {
        self.root_group_name = name.to_owned();
        self
    }

    /// Sets the name the recycle bin group gets when it is created.
    #[must_use]
    pub fn recycle_bin_name(mut self, name: &str) -> Self {
        self.recycle_bin_name = name.to_owned();
        self
    }
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            root_group_name: DEFAULT_ROOT_GROUP_NAME.to_owned(),
            recycle_bin_name: DEFAULT_RECYCLE_BIN_NAME.to_owned(),
        }
    }
}
