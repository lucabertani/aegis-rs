//! What each file dialog asks for: pure data, the same on every system. How it is shown is in the
//! implementation of each system.

use crate::{PickRequest, PickTexts};

/// Open an existing file, or choose where to save one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialogKind {
    Open,
    Save,
}

/// One entry of the file-type list: the name shown (the app's) and the pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Filter {
    pub name: String,
    pub pattern: &'static str,
}

/// Everything a dialog is built from; pure data, see [`spec_for`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DialogSpec {
    pub kind: DialogKind,
    /// Title of the dialog; `None` keeps the system's default.
    pub title: Option<String>,
    /// In the order shown; the first is selected.
    pub filters: Vec<Filter>,
    /// Extension (no dot) added to a typed name that has none; save dialogs only.
    pub default_extension: Option<&'static str>,
    /// Name proposed in the file-name box; save dialogs only.
    pub file_name: Option<String>,
}

/// The dialog `request` asks for, with the texts the app gave.
pub(crate) fn spec_for(request: &PickRequest, texts: &PickTexts) -> DialogSpec {
    let filter = |name: &str, pattern: &'static str| Filter {
        name: if name.is_empty() {
            pattern.to_owned()
        } else {
            name.to_owned()
        },
        pattern,
    };
    let database = || filter(&texts.database_filter, "*.kdbx");
    let key_file = || filter(&texts.key_file_filter, "*.keyx;*.key");
    let png = || filter(&texts.png_filter, "*.png");
    let all_files = || filter(&texts.all_files_filter, "*.*");
    let title = (!texts.title.is_empty()).then(|| texts.title.clone());
    match request {
        PickRequest::OpenDatabase => DialogSpec {
            kind: DialogKind::Open,
            title,
            filters: vec![database(), all_files()],
            default_extension: None,
            file_name: None,
        },
        PickRequest::SaveNewDatabase => DialogSpec {
            kind: DialogKind::Save,
            title,
            filters: vec![database()],
            default_extension: Some("kdbx"),
            file_name: None,
        },
        PickRequest::OpenKeyFile => DialogSpec {
            kind: DialogKind::Open,
            title,
            filters: vec![key_file(), all_files()],
            default_extension: None,
            file_name: None,
        },
        PickRequest::SaveNewKeyFile => DialogSpec {
            kind: DialogKind::Save,
            title,
            filters: vec![filter(&texts.key_file_filter, "*.keyx")],
            default_extension: Some("keyx"),
            file_name: None,
        },
        PickRequest::OpenAttachment => DialogSpec {
            kind: DialogKind::Open,
            title,
            filters: vec![all_files()],
            default_extension: None,
            file_name: None,
        },
        PickRequest::SaveAttachment { suggested_name } => DialogSpec {
            kind: DialogKind::Save,
            title,
            filters: vec![all_files()],
            default_extension: None,
            file_name: Some(plain_file_name(suggested_name)),
        },
        PickRequest::OpenIcon => DialogSpec {
            kind: DialogKind::Open,
            title,
            filters: vec![png(), all_files()],
            default_extension: None,
            file_name: None,
        },
    }
}

/// The last path component of `name`: a suggested name is a file name, and must not steer the
/// dialog to another folder.
pub(crate) fn plain_file_name(name: &str) -> String {
    name.rsplit(['/', '\\']).next().unwrap_or("").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_requests() -> Vec<PickRequest> {
        vec![
            PickRequest::OpenDatabase,
            PickRequest::SaveNewDatabase,
            PickRequest::OpenKeyFile,
            PickRequest::SaveNewKeyFile,
            PickRequest::OpenAttachment,
            PickRequest::SaveAttachment {
                suggested_name: "a.txt".into(),
            },
            PickRequest::OpenIcon,
        ]
    }

    fn patterns(spec: &DialogSpec) -> Vec<&'static str> {
        spec.filters.iter().map(|f| f.pattern).collect()
    }

    fn names(spec: &DialogSpec) -> Vec<&str> {
        spec.filters.iter().map(|f| f.name.as_str()).collect()
    }

    /// Texts that tell which of them ended up where.
    fn texts() -> PickTexts {
        PickTexts {
            title: "T".into(),
            database_filter: "DB".into(),
            key_file_filter: "KEY".into(),
            png_filter: "PNG".into(),
            all_files_filter: "ALL".into(),
        }
    }

    #[test]
    fn every_request_has_a_filter_and_the_right_kind() {
        for request in all_requests() {
            let spec = spec_for(&request, &texts());
            assert!(!spec.filters.is_empty(), "{request:?}");
            let saving = matches!(
                request,
                PickRequest::SaveNewDatabase
                    | PickRequest::SaveNewKeyFile
                    | PickRequest::SaveAttachment { .. }
            );
            assert_eq!(spec.kind == DialogKind::Save, saving, "{request:?}");
            assert_eq!(
                spec.file_name.is_some(),
                matches!(request, PickRequest::SaveAttachment { .. })
            );
            if spec.kind == DialogKind::Open {
                assert!(spec.default_extension.is_none(), "{request:?}");
            }
        }
    }

    #[test]
    fn filters_and_extensions_match_each_request() {
        assert_eq!(
            patterns(&spec_for(&PickRequest::OpenDatabase, &texts())),
            ["*.kdbx", "*.*"]
        );
        let new_db = spec_for(&PickRequest::SaveNewDatabase, &texts());
        assert_eq!(patterns(&new_db), ["*.kdbx"]);
        assert_eq!(new_db.default_extension, Some("kdbx"));
        assert_eq!(
            patterns(&spec_for(&PickRequest::OpenKeyFile, &texts())),
            ["*.keyx;*.key", "*.*"]
        );
        let new_key = spec_for(&PickRequest::SaveNewKeyFile, &texts());
        assert_eq!(patterns(&new_key), ["*.keyx"]);
        assert_eq!(new_key.default_extension, Some("keyx"));
        assert_eq!(
            patterns(&spec_for(&PickRequest::OpenAttachment, &texts())),
            ["*.*"]
        );
        assert_eq!(
            patterns(&spec_for(&PickRequest::OpenIcon, &texts())),
            ["*.png", "*.*"]
        );
        let attachment = spec_for(
            &PickRequest::SaveAttachment {
                suggested_name: "report.pdf".into(),
            },
            &texts(),
        );
        assert_eq!(patterns(&attachment), ["*.*"]);
        assert_eq!(attachment.file_name.as_deref(), Some("report.pdf"));
        assert_eq!(attachment.default_extension, None);
    }

    #[test]
    fn the_app_names_every_file_type_and_the_dialog() {
        let spec = |r: PickRequest| spec_for(&r, &texts());
        assert_eq!(names(&spec(PickRequest::OpenDatabase)), ["DB", "ALL"]);
        assert_eq!(names(&spec(PickRequest::SaveNewDatabase)), ["DB"]);
        assert_eq!(names(&spec(PickRequest::OpenKeyFile)), ["KEY", "ALL"]);
        assert_eq!(names(&spec(PickRequest::SaveNewKeyFile)), ["KEY"]);
        assert_eq!(names(&spec(PickRequest::OpenAttachment)), ["ALL"]);
        assert_eq!(names(&spec(PickRequest::OpenIcon)), ["PNG", "ALL"]);
        for request in all_requests() {
            let built = spec(request.clone());
            assert_eq!(built.title.as_deref(), Some("T"), "{request:?}");
            // a text of the platform itself never shows: every name is the app's
            for filter in &built.filters {
                assert!(["DB", "KEY", "PNG", "ALL"].contains(&filter.name.as_str()));
            }
        }
    }

    #[test]
    fn empty_texts_fall_back_to_the_system_title_and_the_patterns() {
        let empty = PickTexts::default();
        for request in all_requests() {
            let built = spec_for(&request, &empty);
            assert_eq!(built.title, None, "{request:?}");
            for filter in &built.filters {
                assert_eq!(filter.name, filter.pattern);
            }
        }
    }

    #[test]
    fn a_suggested_name_cannot_steer_the_dialog_to_a_folder() {
        for (given, expected) in [
            ("a.txt", "a.txt"),
            ("..\\..\\x.txt", "x.txt"),
            ("C:\\Windows\\x.txt", "x.txt"),
            ("dir/sub/x.txt", "x.txt"),
            ("\u{e8}\u{e9}.txt", "\u{e8}\u{e9}.txt"),
            ("", ""),
            ("folder\\", ""),
        ] {
            assert_eq!(plain_file_name(given), expected, "{given:?}");
        }
    }
}
