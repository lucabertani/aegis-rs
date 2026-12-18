//! Hand-rolled command line parsing (pure, unit-tested).

/// What to measure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Launch an executable and measure it.
    Run {
        /// Path of the executable.
        exe: String,
        /// Arguments passed to the executable.
        args: Vec<String>,
    },
    /// Attach to an already running process.
    Attach {
        /// Process id, if given.
        pid: Option<u32>,
        /// Image name, if given.
        name: Option<String>,
    },
}

/// Parsed command line.
#[derive(Debug, Clone, PartialEq)]
pub struct Cli {
    /// Selected mode; `None` when only `--header`/`--help` was requested.
    pub command: Option<Command>,
    /// Seconds of idle delay (between a and b, and before d).
    pub idle_secs: u64,
    /// Seconds to wait after the window appears before sample a (run mode).
    pub settle_secs: u64,
    /// Row label.
    pub label: Option<String>,
    /// Machine-readable output.
    pub json: bool,
    /// Print the Markdown table header.
    pub header: bool,
    /// Print help.
    pub help: bool,
    /// Skip the scroll phase.
    pub no_scroll: bool,
    /// Skip the minimize phase.
    pub no_minimize: bool,
    /// Open-state threshold in MB.
    pub max_open_mb: Option<f64>,
    /// Tray-state threshold in MB.
    pub max_tray_mb: Option<f64>,
}

/// Usage text.
pub const HELP: &str = "\
memcheck - measure memory and startup time of a GUI executable (Windows, macOS)

USAGE:
  memcheck run <exe> [OPTIONS] [-- <args>...]
  memcheck attach (--pid <n> | --name <exe name>) [OPTIONS]
  memcheck --header

OPTIONS:
  --idle-secs <n>     idle delay in seconds (default 30)
  --settle-secs <n>   run mode: wait after the window appears before sample a (default 5)
  --label <text>      label for the output row
  --json              print full sample data as JSON
  --header            print the Markdown table header
  --no-scroll         skip the WM_MOUSEWHEEL burst (no sample c)
  --no-minimize       skip the minimize phase (no sample d)
  --max-open-mb <f>   exit code 1 if worst open private_ws (a/b/c) exceeds this
  --max-tray-mb <f>   exit code 1 if tray private_ws (d) exceeds this
  --help              show this help

Samples: a=after_start, b=idle_open, c=after_scroll, d=tray. The official metric
is private_ws (private working set, Task Manager's Memory column). MB = MiB.
Attach mode never closes or terminates the process; with --no-scroll and
--no-minimize it is strictly read-only (sample a is taken immediately).
Only PostMessageW is used: no focus or input stealing.
macOS: private_ws is the physical footprint (Activity Monitor's Memory column),
ws the resident size, commit the footprint again. No scroll or minimize phase
(no input without the Accessibility permission): do them by hand and attach.
A launched program is closed with SIGTERM.
Exit codes: 0 ok, 1 threshold exceeded, 2 error.
";

fn value<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<&'a String, String> {
    it.next().ok_or_else(|| format!("{flag} requires a value"))
}

fn num<T: std::str::FromStr>(s: &str, flag: &str) -> Result<T, String> {
    s.parse()
        .map_err(|_| format!("invalid value for {flag}: {s}"))
}

/// Parses arguments (excluding argv[0]).
pub fn parse(args: &[String]) -> Result<Cli, String> {
    let mut cli = Cli {
        command: None,
        idle_secs: 30,
        settle_secs: 5,
        label: None,
        json: false,
        header: false,
        help: false,
        no_scroll: false,
        no_minimize: false,
        max_open_mb: None,
        max_tray_mb: None,
    };
    let mut mode: Option<String> = None;
    let mut exe: Option<String> = None;
    let mut target_args: Vec<String> = Vec::new();
    let mut pid: Option<u32> = None;
    let mut name: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" => {
                target_args.extend(it.by_ref().cloned());
                break;
            }
            "--help" | "-h" => cli.help = true,
            "--json" => cli.json = true,
            "--header" => cli.header = true,
            "--no-scroll" => cli.no_scroll = true,
            "--no-minimize" => cli.no_minimize = true,
            "--idle-secs" => cli.idle_secs = num(value(&mut it, a)?, a)?,
            "--settle-secs" => cli.settle_secs = num(value(&mut it, a)?, a)?,
            "--label" => cli.label = Some(value(&mut it, a)?.clone()),
            "--max-open-mb" => cli.max_open_mb = Some(num(value(&mut it, a)?, a)?),
            "--max-tray-mb" => cli.max_tray_mb = Some(num(value(&mut it, a)?, a)?),
            "--pid" => pid = Some(num(value(&mut it, a)?, a)?),
            "--name" => name = Some(value(&mut it, a)?.clone()),
            s if s.starts_with("--") => return Err(format!("unknown option: {s}")),
            s => {
                if mode.is_none() {
                    mode = Some(s.to_string());
                } else if mode.as_deref() == Some("run") && exe.is_none() {
                    exe = Some(s.to_string());
                } else {
                    return Err(format!(
                        "unexpected argument: {s} (use `--` before target arguments)"
                    ));
                }
            }
        }
    }
    match mode.as_deref() {
        None => {}
        Some("run") => {
            if pid.is_some() || name.is_some() {
                return Err("--pid/--name are only valid with `attach`".into());
            }
            let exe = exe.ok_or("`run` requires an executable path")?;
            cli.command = Some(Command::Run {
                exe,
                args: target_args,
            });
        }
        Some("attach") => {
            if !target_args.is_empty() {
                return Err("`attach` does not take target arguments".into());
            }
            if pid.is_some() == name.is_some() {
                return Err("`attach` requires exactly one of --pid or --name".into());
            }
            cli.command = Some(Command::Attach { pid, name });
        }
        Some(m) => return Err(format!("unknown command: {m}")),
    }
    if cli.command.is_none() && !cli.header && !cli.help {
        return Err("missing command (try --help)".into());
    }
    Ok(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn run_with_target_args() {
        let c = parse(&v(&["run", "a.exe", "--idle-secs", "3", "--", "--x", "y"])).unwrap();
        assert_eq!(c.idle_secs, 3);
        assert_eq!(
            c.command,
            Some(Command::Run {
                exe: "a.exe".into(),
                args: v(&["--x", "y"])
            })
        );
    }

    #[test]
    fn attach_needs_exactly_one_target() {
        assert!(parse(&v(&["attach"])).is_err());
        assert!(parse(&v(&["attach", "--pid", "1", "--name", "x"])).is_err());
        let c = parse(&v(&[
            "attach",
            "--name",
            "k.exe",
            "--no-scroll",
            "--max-tray-mb",
            "2.5",
        ]))
        .unwrap();
        assert!(c.no_scroll);
        assert_eq!(c.max_tray_mb, Some(2.5));
    }

    #[test]
    fn errors_and_header_only() {
        assert!(parse(&v(&[])).is_err());
        assert!(parse(&v(&["run"])).is_err());
        assert!(parse(&v(&["run", "a.exe", "--bogus"])).is_err());
        assert!(parse(&v(&["run", "a.exe", "--idle-secs", "x"])).is_err());
        assert!(parse(&v(&["--header"])).unwrap().command.is_none());
    }
}
