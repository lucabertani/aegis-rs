//! Result data, formatting (table row, summary, JSON) and threshold logic.

use std::fmt::Write as _;

/// Bytes per MB (MiB, as Task Manager displays).
const MB: f64 = 1024.0 * 1024.0;

/// Memory counters of one process, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mem {
    /// Private working set (the official metric).
    pub private_ws: u64,
    /// Total working set.
    pub ws: u64,
    /// Private commit (PrivateUsage).
    pub commit: u64,
    /// Peak working set.
    pub peak_ws: u64,
}

/// One sample: root process plus the sum over its process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// The root process.
    pub root: Mem,
    /// Sum over root and all descendants that could be queried.
    pub tree: Mem,
    /// Number of processes in the tree (including the root).
    pub tree_count: usize,
}

/// Full measurement result.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Row label.
    pub label: String,
    /// "run" or "attach".
    pub mode: String,
    /// Root process id.
    pub pid: u32,
    /// Executable size on disk, bytes.
    pub exe_size: Option<u64>,
    /// Startup time (run mode only).
    pub startup_ms: Option<f64>,
    /// after_start
    pub a: Option<Sample>,
    /// idle_open
    pub b: Option<Sample>,
    /// after_scroll
    pub c: Option<Sample>,
    /// tray
    pub d: Option<Sample>,
}

fn mb(bytes: u64) -> f64 {
    bytes as f64 / MB
}

fn mb1(bytes: u64) -> String {
    format!("{:.1}", mb(bytes))
}

fn opt<T>(v: Option<T>, f: impl Fn(T) -> String) -> String {
    v.map_or_else(|| "-".to_string(), f)
}

fn jopt<T>(v: Option<T>, f: impl Fn(T) -> String) -> String {
    v.map_or_else(|| "null".to_string(), f)
}

impl Report {
    /// Worst private_ws of samples a/b/c, in bytes.
    pub fn worst_open(&self) -> Option<u64> {
        [self.a, self.b, self.c]
            .iter()
            .flatten()
            .map(|s| s.root.private_ws)
            .max()
    }

    /// Markdown table header (two lines).
    pub fn table_header() -> String {
        "| label | exe MB | startup ms | a after_start | b idle_open | c after_scroll | d tray | worst open | ws (b) | commit (b) | commit (d) |\n|---|---|---|---|---|---|---|---|---|---|---|"
            .to_string()
    }

    /// One Markdown table row (all values in MB, one decimal).
    pub fn table_row(&self) -> String {
        let p = |s: Option<Sample>| opt(s, |s| mb1(s.root.private_ws));
        format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            self.label.replace('|', "/"),
            opt(self.exe_size, mb1),
            opt(self.startup_ms, |v| format!("{v:.0}")),
            p(self.a),
            p(self.b),
            p(self.c),
            p(self.d),
            opt(self.worst_open(), mb1),
            opt(self.b, |s| mb1(s.root.ws)),
            opt(self.b, |s| mb1(s.root.commit)),
            opt(self.d, |s| mb1(s.root.commit)),
        )
    }

    /// Human-readable summary.
    pub fn summary(&self) -> String {
        let mut o = String::new();
        let _ = writeln!(
            o,
            "memcheck: {} ({}, pid {})",
            self.label, self.mode, self.pid
        );
        if let Some(ms) = self.startup_ms {
            let _ = writeln!(o, "  startup: {ms:.0} ms");
        }
        for (n, s) in self.named() {
            let Some(s) = s else { continue };
            let _ = writeln!(
                o,
                "  {n:<12} private_ws {:>7} MB  ws {:>7} MB  commit {:>7} MB  peak_ws {:>7} MB",
                mb1(s.root.private_ws),
                mb1(s.root.ws),
                mb1(s.root.commit),
                mb1(s.root.peak_ws)
            );
            if s.tree_count > 1 {
                let _ = writeln!(
                    o,
                    "  {:<12} process tree ({} procs): private_ws {} MB  ws {} MB  commit {} MB",
                    "",
                    s.tree_count,
                    mb1(s.tree.private_ws),
                    mb1(s.tree.ws),
                    mb1(s.tree.commit)
                );
            }
        }
        o
    }

    fn named(&self) -> [(&'static str, Option<Sample>); 4] {
        [
            ("after_start", self.a),
            ("idle_open", self.b),
            ("after_scroll", self.c),
            ("tray", self.d),
        ]
    }

    /// Full JSON (bytes).
    pub fn to_json(&self) -> String {
        let mem = |m: &Mem| {
            format!(
                "{{\"private_ws\":{},\"ws\":{},\"commit\":{},\"peak_ws\":{}}}",
                m.private_ws, m.ws, m.commit, m.peak_ws
            )
        };
        let samples: Vec<String> = self
            .named()
            .iter()
            .map(|(n, s)| {
                let v = jopt(*s, |s| {
                    format!(
                        "{{\"process\":{},\"tree\":{},\"tree_count\":{}}}",
                        mem(&s.root),
                        mem(&s.tree),
                        s.tree_count
                    )
                });
                format!("\"{n}\":{v}")
            })
            .collect();
        format!(
            "{{\"label\":{},\"mode\":{},\"pid\":{},\"exe_size\":{},\"startup_ms\":{},\"worst_open_private_ws\":{},\"samples\":{{{}}}}}",
            json_str(&self.label),
            json_str(&self.mode),
            self.pid,
            jopt(self.exe_size, |v| v.to_string()),
            jopt(self.startup_ms, |v| format!("{v:.1}")),
            jopt(self.worst_open(), |v| v.to_string()),
            samples.join(",")
        )
    }
}

/// Escapes a string as a JSON string literal.
pub fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Returns the violated thresholds (empty = pass). Missing samples are not checked.
pub fn check_thresholds(
    r: &Report,
    max_open_mb: Option<f64>,
    max_tray_mb: Option<f64>,
) -> Vec<String> {
    let mut v = Vec::new();
    if let (Some(limit), Some(w)) = (max_open_mb, r.worst_open())
        && mb(w) > limit
    {
        v.push(format!(
            "open private_ws {:.1} MB exceeds --max-open-mb {limit}",
            mb(w)
        ));
    }
    if let (Some(limit), Some(d)) = (max_tray_mb, r.d)
        && mb(d.root.private_ws) > limit
    {
        v.push(format!(
            "tray private_ws {:.1} MB exceeds --max-tray-mb {limit}",
            mb(d.root.private_ws)
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = 1024 * 1024;

    fn s(p: u64) -> Sample {
        let m = Mem {
            private_ws: p,
            ws: p * 2,
            commit: p * 3,
            peak_ws: p * 4,
        };
        Sample {
            root: m,
            tree: m,
            tree_count: 1,
        }
    }

    fn rep() -> Report {
        Report {
            label: "x".into(),
            mode: "run".into(),
            pid: 1,
            exe_size: Some(5 * M),
            startup_ms: Some(123.4),
            a: Some(s(10 * M)),
            b: Some(s(12 * M)),
            c: Some(s(11 * M)),
            d: Some(s(3 * M)),
        }
    }

    #[test]
    fn row_formatting() {
        assert_eq!(
            rep().table_row(),
            "| x | 5.0 | 123 | 10.0 | 12.0 | 11.0 | 3.0 | 12.0 | 24.0 | 36.0 | 9.0 |"
        );
        let mut r = rep();
        r.c = None;
        r.startup_ms = None;
        assert!(r.table_row().contains("| - |"));
    }

    #[test]
    fn thresholds() {
        let r = rep();
        assert!(check_thresholds(&r, Some(12.0), Some(3.0)).is_empty());
        assert_eq!(check_thresholds(&r, Some(11.9), Some(2.9)).len(), 2);
        assert!(check_thresholds(&Report::default(), Some(0.0), Some(0.0)).is_empty());
    }

    #[test]
    fn json_escape_and_nulls() {
        assert_eq!(json_str("a\"b\\\n"), "\"a\\\"b\\\\\\n\"");
        let j = Report {
            label: "q".into(),
            ..Default::default()
        }
        .to_json();
        assert!(j.contains("\"startup_ms\":null"));
        assert!(j.contains("\"tray\":null"));
    }
}
