# GUI spike — common spec

Every prototype implements exactly this, so memory numbers and screenshots are comparable.
Prototypes are throwaway: no real password logic, no kdbx, fake data only.

## Project layout

- One standalone Cargo project per prototype in `spikes/gui-<name>/`, with its **own** empty `[workspace]`
  table in `Cargo.toml` (it must not join the root workspace) and its own `target/` dir.
- Pin exact dependency versions (`=x.y.z`). Commit `Cargo.lock`.
- Release profile: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`.
- Release build must not open a console window (`#![windows_subsystem = "windows"]`).
- `README.md` in the prototype dir: how to build each variant, exact versions, where every dependency
  comes from (crates.io publisher / git repo), what could not be done and why.

## Window

- Title `Aegis spike — <name>`, initial size 1200x760 logical px, resizable.
- Dark theme, these colours (sRGB): background `#1e1f22`, panels `#2b2d30`, borders `#3c3f41`,
  text `#dfe1e5`, secondary text `#9da0a8`, accent / selection `#3574f0`. UI font: Segoe UI, 13–14 px.
- Layout, left to right, under a toolbar:
  - **Toolbar** (~44 px): 5 icon buttons (New, Edit, Delete, Copy, Lock — any vector icons) and a
    search field aligned right (~280 px wide, placeholder `Search…`).
  - **Group tree** (~220 px): 12 groups, two levels (4 roots, each with 2 children), expandable,
    one selected. No tree widget available → indented list with expand/collapse arrows.
  - **Entry list** (fills): virtualized, **2,000 rows**, columns Title / Username / URL / Modified,
    row height ~28 px, header row, single selection, Up/Down keys move the selection,
    mouse wheel scrolls.
  - **Details panel** (~340 px): title, username, URL, a **masked password field** with a
    show/hide toggle, a notes block, for the selected entry.
- Typing in the search field filters the list by case-insensitive substring on title.

## Fake data (deterministic, no RNG crate needed)

Entry `i` in `0..2000`: title `Entry {i:04} — {site}`, username `user{i}@example.com`,
url `https://{site}.example.com/login`, modified `2026-{1 + i % 12:02}-{1 + i % 28:02}`,
password `pw-{i}-Zx9!`, notes: two sentences of fixed text. `site` cycles through a fixed list of
~20 made-up names. Group = `i % 12`.

## Tray behaviour (this is what the memory test exercises)

- When the window is minimized (the measuring tool posts `WM_SYSCOMMAND / SC_MINIMIZE` to the
  main window), the app goes to tray: it shows a tray icon and **tears down as much UI as the
  framework allows** — destroy the window, drop the component tree, renderer, GPU device, font and
  glyph caches. The process stays alive. Document exactly what was and was not released.
- Left-click on the tray icon recreates the window in the same state (selection may reset).
- Closing the window (X) exits the process.
- Tray icon: the framework's own facility if it has one, else `Shell_NotifyIconW` via the `windows` crate.

## Environment switches

- `AEGIS_SPIKE_TRIM=1`: after the teardown in tray, additionally call
  `SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0)` (empties the working set).
  Without the variable, do not trim.
- `AEGIS_SPIKE_SELFTEST=1`: unattended timing run. 3 s after the first frame go to tray exactly as
  above (honouring `AEGIS_SPIKE_TRIM`), stay there 10 s, then restore the window, and exit 2 s later.
  Append one line to `spike-timings.log` in the current directory:
  `name=<name> variant=<variant> trim=<0|1> startup_ms=<process start → first frame presented> restore_ms=<restore requested → first frame presented>`.
  Use the best "first frame presented" signal the framework offers and say in the README which one.

## Rules

- Never take input focus programmatically beyond normal window creation; no `SendInput`.
- No network access at runtime. No telemetry.
- Do not touch anything outside your own `spikes/gui-<name>/` directory. Do not commit.
- If something in this spec is impossible in your framework, do not silently substitute: implement
  the closest thing and list the gap in the README and in your final report.
