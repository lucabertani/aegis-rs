use gpui::SharedString;

const SITES: [&str; 20] = [
    "alpha", "bravo", "cobalt", "delta", "ember", "falcon", "garnet", "harbor", "indigo", "juniper",
    "krypton", "lumen", "meridian", "nimbus", "onyx", "pylon", "quartz", "raven", "solstice", "tundra",
];

#[derive(Clone)]
pub struct Entry {
    pub title: SharedString,
    pub username: SharedString,
    pub url: SharedString,
    pub modified: SharedString,
    pub password: SharedString,
    pub notes: SharedString,
}

pub fn make_entries() -> Vec<Entry> {
    (0..2000usize)
        .map(|i| {
            let site = SITES[i % SITES.len()];
            Entry {
                title: format!("Entry {i:04} \u{2014} {site}").into(),
                username: format!("user{i}@example.com").into(),
                url: format!("https://{site}.example.com/login").into(),
                modified: format!("2026-{:02}-{:02}", 1 + i % 12, 1 + i % 28).into(),
                password: format!("pw-{i}-Zx9!").into(),
                notes: "This is a fake note for the GUI memory spike. It contains two sentences of fixed text."
                    .into(),
            }
        })
        .collect()
}
