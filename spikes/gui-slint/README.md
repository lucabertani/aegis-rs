# gui-slint — Slint 1.18.1 memory spike

Throwaway prototype implementing `spikes/SPEC.md` with Slint. Same source, three Cargo features
(one renderer compiled in per exe).

## Build

```
cargo build --release --no-default-features --features software      --target-dir target-software
cargo build --release --no-default-features --features femtovg       --target-dir target-femtovg
cargo build --release --no-default-features --features skia-software  --target-dir target-skia-software
copy target-<v>\release\gui-slint.exe dist\gui-slint-<v>.exe
```

Exactly one of the features must be enabled (`compile_error!` otherwise). The renderer is chosen
in code: `BackendSelector::new().backend_name("winit").renderer_name(<name>).select()`; since both
backend and renderer are named, `SLINT_BACKEND` is ignored and there is no silent fallback
(selection failure panics).

## Versions / provenance

All crates come from crates.io (publisher: SixtyFPS GmbH / Slint team for `slint*`, `i-slint-*`;
rust-windowing for `winit`; Microsoft for `windows`). Pinned: `slint =1.18.1`, `slint-build =1.18.1`,
`windows =0.62.2` (same version Slint itself uses). Cargo.lock committed.

`slint` features (default-features = false): `std`, `backend-winit`, `compat-1-2`, `system-tray`,
`unstable-winit-030`, plus one of `renderer-software` / `renderer-skia` / `renderer-femtovg`.
`accessibility` (AccessKit) is deliberately NOT enabled (a real app would want it).
Resolved: winit 0.30.13, softbuffer 0.4.8 (software), skia-safe/skia-bindings 0.153.3 (skia),
femtovg 0.27.0 + glutin 0.32.3 (femtovg), parley 0.11.1 / fontique 0.11.1 / swash / skrifa for text.

## Implementation notes

- UI is `ui/app.slint` (style `fluent-dark` for the few std widgets; everything else is custom
  rectangles/text in the SPEC colours). Icons are glyphs of the Windows 11 font "Segoe Fluent Icons"
  (not path items: the software renderer only draws `Path` with the extra `software-renderer-path`
  feature).
- No tree widget: flat indented list (`Node` model, 4 roots x 2 children, expand/collapse arrows).
- Entries: custom `slint::Model` (`EntryModel`) that stores only a `Vec<u32>` of visible entry ids and
  generates the row strings on demand. Search = recompute the id list + `ModelNotify::reset()`; the
  virtualized `ListView` re-instantiates only the visible rows. Group selection does not filter the
  list (SPEC does not say it should); the list always shows the 2,000 entries.
- Up/Down move the selection (FocusScope), wheel scrolls (ListView), password field is a read-only
  `TextInput` with `input-type: password` toggled by an eye glyph.
- Column widths are fixed fractions of the list width (no table widget used).

## Tray

Slint 1.18.1 has its own `SystemTrayIcon` element (feature `system-tray`, in the default set; it is
implemented in `i-slint-core` with `Shell_NotifyIconW` on a hidden message-only window). It works on
Windows and is what this spike uses: `component Tray inherits SystemTrayIcon` in `app.slint`, icon
built in Rust as an RGBA `slint::Image` (no image decoder needed). A visible `SystemTrayIcon` keeps the
event loop alive; additionally the loop is started with `run_event_loop_until_quit()`.

Minimize detection: a winit window-event hook (`on_winit_window_event`, feature
`unstable-winit-030`) sees `Resized(0,0)` produced by `SC_MINIMIZE` and defers `go_to_tray` to a zero timer.

### Teardown in tray

`go_to_tray`: `MainWindow::hide()`, then the component is dropped (this releases the Slint window
adapter, hence the winit window / HWND, the softbuffer / GL / Skia surface, the `EntryModel` and the
tree `VecModel`, which are owned by property bindings and callback closures of the component). Then
a `Tray` component is created. With `AEGIS_SPIKE_TRIM=1`, `SetProcessWorkingSetSizeEx(-1,-1)` is
called 500 ms later (after the tray icon registration and window destruction settled).
Restore: tray click builds a new `MainWindow`, shows it, and drops the tray 50 ms later.

What is NOT released (Slint offers no API for it): the per-thread backend/platform object created by
`BackendSelector` (winit event loop, `SharedBackendData`, renderer-specific shared state such as the
GL/wgpu/Skia context caches where applicable), the global font database / parley+fontique font and
glyph caches, loaded system font data, the code and static data of the binary. See the measured numbers
below for what actually remained.

## First frame signal

Software renderer has no rendering notifier. For all variants, uniformly: winit `RedrawRequested`
(hook) -> zero timer, which runs after the draw + present of that event has finished. startup_ms =
now minus kernel process creation time (`GetProcessTimes`); restore_ms = tray click -> same signal on
the new window.

## Gaps vs SPEC

- `skia-software`: the exe still contains wgpu 30 / DX12 and GL code, because `renderer-skia` pulls
  `i-slint-renderer-skia` with its default features (`wgpu-30`); only the runtime renderer is forced
  to the CPU ("skia-software"). Cannot be removed without patching Slint.
- Accessibility (AccessKit) not compiled in.
- Selection in the list resets to the first row after restore/search (allowed by SPEC).
- Icons depend on the Segoe Fluent Icons font being installed (Windows 11 default).

## Verification status

- All three variants build in release with zero warnings.
- Screenshots: `dist/gui-slint-<variant>.png` (PrintWindow of the unfocused window).
- Self-test timings (`dist/spike-timings.log`), memcheck results: see the final report of the spike run
  (private working set in tray: software 2.8 MB / 0.6 MB trimmed, skia-software 4.9 / 0.7, femtovg 17.7 / 0.5;
  open window: 11.0 / 13.1 / 33.0 MB private).
- NOT verified: a real left-click on the tray icon (no SendInput allowed). Restore is exercised only
  through the self-test timer (same `restore()` function the click callback calls). Tray icon
  registration failures inside Slint are only debug-logged, so the icon's visibility in the notification
  area was not confirmed visually.
