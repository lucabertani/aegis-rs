//! memcheck: measures private working set (physical footprint on macOS) and startup time of a
//! GUI executable using a fixed protocol. Windows and macOS. See `memcheck --help`.

#[cfg(not(any(windows, target_os = "macos")))]
compile_error!("memcheck supports Windows and macOS only");

mod cli;
#[cfg(target_os = "macos")]
mod mac;
mod report;
#[cfg(windows)]
mod win;

#[cfg(target_os = "macos")]
use mac as sys;
#[cfg(windows)]
use win as sys;

use cli::{Cli, Command};
use report::{Report, Sample, check_thresholds};
use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, Instant};
use sys::Window;

fn log(msg: &str) {
    eprintln!("[memcheck] {msg}");
}

fn wait(secs: u64, pid: u32, what: &str) -> Result<(), String> {
    log(&format!("waiting {secs} s ({what})"));
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if !sys::is_running(pid) {
            return Err("target process exited unexpectedly".into());
        }
        sleep(Duration::from_millis(100).min(end - Instant::now()));
    }
    Ok(())
}

fn take(pid: u32, name: &str) -> Result<Sample, String> {
    let s = sys::sample(pid)?;
    log(&format!(
        "sample {name}: private_ws {} bytes",
        s.root.private_ws
    ));
    Ok(s)
}

/// Runs scroll/minimize/tray phases shared by both modes. `r.a` and `r.b` are already set.
fn invasive_phases(
    cli: &Cli,
    pid: u32,
    r: &mut Report,
    driven: &mut Option<Window>,
) -> Result<(), String> {
    if !sys::CAN_DRIVE && !(cli.no_scroll && cli.no_minimize) {
        log(
            "scroll and minimize phases: not on this system (macOS sends no input without the \
             Accessibility permission); do them by hand, then `attach --no-scroll --no-minimize`",
        );
        return Ok(());
    }
    if !cli.no_scroll {
        let pids = sys::tree_pids(pid);
        match sys::main_window(&pids) {
            Some(hwnd) => {
                *driven = Some(hwnd);
                log("posting 200 wheel notches down, 200 up (~4 s)");
                for down in [true, false] {
                    for _ in 0..200 {
                        sys::post_wheel(hwnd, down);
                        sleep(Duration::from_millis(10));
                    }
                }
                r.c = Some(take(pid, "after_scroll")?);
            }
            None => log("no main window found: skipping scroll phase"),
        }
    }
    if !cli.no_minimize {
        let pids = sys::tree_pids(pid);
        match sys::main_window(&pids) {
            Some(hwnd) => {
                *driven = Some(hwnd);
                log("posting SC_MINIMIZE");
                sys::post_minimize(hwnd);
                wait(cli.idle_secs, pid, "tray")?;
                r.d = Some(take(pid, "tray")?);
            }
            None => log("no main window found: skipping minimize phase"),
        }
    }
    Ok(())
}

fn file_size(p: &str) -> Option<u64> {
    std::fs::metadata(p).ok().map(|m| m.len())
}

/// Asks the launched program to close, as gently as it can be asked: WM_CLOSE to its main window
/// only (the one visible now, or the one the run drove if it still exists). Windows the program
/// keeps hidden for its own machinery (winit's event window, a tray icon's window) are left
/// alone: closing them does not make the program quit and can stall it. On macOS the owner of the
/// main window gets `SIGTERM` instead.
///
/// A program with no window at all (it went to the tray) has nothing to be asked, and nothing
/// short of its own "quit" menu item would end it by itself: nothing is posted, and the caller's
/// grace period then ends in `TerminateProcess`.
fn close_launched(pid: u32, driven: Option<Window>) {
    let pids = sys::tree_pids(pid);
    let target = sys::main_window(&pids).or_else(|| driven.filter(|h| sys::window_exists(*h)));
    match target {
        Some(hwnd) => {
            log("closing launched process: close request to its main window, 3 s grace");
            sys::post_close_window(hwnd);
        }
        None => {
            log("no main window to close (the program is in the tray?): 3 s grace, then terminate");
        }
    }
}

fn do_run(cli: &Cli, exe: &str, args: &[String]) -> Result<Report, String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args);
    let t0 = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot launch {exe}: {e}"))?;
    let pid = child.id();
    log(&format!("launched {exe} as pid {pid}"));
    let mut r = Report {
        label: cli.label.clone().unwrap_or_else(|| {
            std::path::Path::new(exe)
                .file_stem()
                .map_or_else(|| exe.into(), |s| s.to_string_lossy().into_owned())
        }),
        mode: "run".into(),
        pid,
        exe_size: file_size(exe),
        ..Default::default()
    };
    // the window the run drives (found at the start): what is closed at the end, if it is still there
    let mut driven: Option<Window> = None;
    let result = (|| -> Result<(), String> {
        // Startup: poll for a visible main window of the root process (every ms), and of its
        // descendants (every 20th poll, a process snapshot is comparatively costly).
        let deadline = t0 + Duration::from_secs(60);
        let mut n = 0u32;
        loop {
            let pids = if n.is_multiple_of(20) {
                sys::tree_pids(pid)
            } else {
                vec![pid]
            };
            n += 1;
            if let Some(hwnd) = sys::main_window(&pids) {
                driven = Some(hwnd);
                r.startup_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
                break;
            }
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!(
                    "process exited ({st}) before showing a window; it may have handed off to another \
                     (packaged) process - choose a classic Win32 exe"
                ));
            }
            if Instant::now() > deadline {
                return Err("no visible window within 60 s".into());
            }
            sleep(Duration::from_millis(1));
        }
        log(&format!(
            "window visible after {:.0} ms",
            r.startup_ms.unwrap_or(0.0)
        ));
        wait(cli.settle_secs, pid, "settle")?;
        r.a = Some(take(pid, "after_start")?);
        wait(cli.idle_secs, pid, "idle")?;
        r.b = Some(take(pid, "idle_open")?);
        invasive_phases(cli, pid, &mut r, &mut driven)
    })();
    // Always clean up what we launched (and only that).
    if matches!(child.try_wait(), Ok(None)) {
        close_launched(pid, driven);
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end && matches!(child.try_wait(), Ok(None)) {
            sleep(Duration::from_millis(50));
        }
        if matches!(child.try_wait(), Ok(None)) {
            log("grace period over: terminate");
            let _ = child.kill();
        }
        let _ = child.wait();
    }
    result.map(|()| r)
}

fn do_attach(cli: &Cli, pid: Option<u32>, name: Option<&str>) -> Result<Report, String> {
    let pid = match (pid, name) {
        (Some(p), _) => p,
        (None, Some(n)) => {
            let pids = sys::pids_by_name(n);
            match pids.as_slice() {
                [] => return Err(format!("no running process named {n}")),
                [p] => *p,
                many => {
                    // Prefer the single process that owns a main window.
                    let with_win: Vec<u32> = many
                        .iter()
                        .copied()
                        .filter(|p| sys::main_window(&[*p]).is_some())
                        .collect();
                    match with_win.as_slice() {
                        [p] => *p,
                        _ => {
                            return Err(format!(
                                "several processes named {n}: {many:?}; use --pid"
                            ));
                        }
                    }
                }
            }
        }
        (None, None) => unreachable!("validated by the parser"),
    };
    if !sys::is_running(pid) {
        return Err(format!("process {pid} is not running"));
    }
    let path = sys::image_path(pid);
    let label = cli.label.clone().unwrap_or_else(|| {
        path.as_deref()
            .and_then(|p| std::path::Path::new(p).file_name())
            .map_or_else(|| pid.to_string(), |s| s.to_string_lossy().into_owned())
    });
    let mut r = Report {
        label,
        mode: "attach".into(),
        pid,
        exe_size: path.as_deref().and_then(file_size),
        ..Default::default()
    };
    log(&format!("attached to pid {pid}"));
    r.a = Some(take(pid, "after_start")?);
    wait(cli.idle_secs, pid, "idle")?;
    r.b = Some(take(pid, "idle_open")?);
    invasive_phases(cli, pid, &mut r, &mut None)?;
    Ok(r)
}

fn real_main() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = cli::parse(&args)?;
    if cli.help {
        print!("{}", cli::HELP);
        return Ok(0);
    }
    let Some(command) = &cli.command else {
        println!("{}", Report::table_header());
        return Ok(0);
    };
    let report = match command {
        Command::Run { exe, args } => do_run(&cli, exe, args)?,
        Command::Attach { pid, name } => do_attach(&cli, *pid, name.as_deref())?,
    };
    if cli.json {
        println!("{}", report.to_json());
    } else {
        print!("{}", report.summary());
        println!();
        if cli.header {
            println!("{}", Report::table_header());
        }
        println!("{}", report.table_row());
    }
    let violations = check_thresholds(&report, cli.max_open_mb, cli.max_tray_mb);
    for v in &violations {
        eprintln!("FAIL: {v}");
    }
    Ok(u8::from(!violations.is_empty()))
}

fn main() -> ExitCode {
    match real_main() {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("memcheck: error: {e}");
            ExitCode::from(2)
        }
    }
}
