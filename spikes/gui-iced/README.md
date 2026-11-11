# gui-iced (iced 0.14.0, tiny-skia only)

Variant `iced-tiny-skia`. Build: `cargo build --release` then copy `target/release/gui-iced.exe` to `dist/`.

Dependencies (all pinned): `iced =0.14.0` (default-features=false, features `tiny-skia`, `thread-pool`; publisher iced-rs, crates.io),
`windows =0.62.2` (Microsoft, crates.io) for tray, working-set trim and process start time. No wgpu/naga in `cargo tree`.

First-frame signal: `window::frames()` (RedrawRequested broadcast just before `present`). `startup_ms` = process creation time
(GetProcessTimes) to that event; `restore_ms` = tray-click/restore request to that event of the new window.
Note: `window::events()` does NOT receive RedrawRequested (it is only delivered through listen_raw), so `frames()` is used.

Gaps vs SPEC: toolbar icons are Segoe Fluent Icons glyphs (Win11 font), not vectors; group selection is visual only (does not filter);
toolbar buttons do nothing; Segoe UI is requested by name (system font); minimize detection = winit Resized(0x0).
Tray teardown: window closed (iced drops surface+UI cache and, as the last window closes, the compositor/softbuffer context);
the global cosmic-text FontSystem (iced_graphics OnceLock, system font db), the thread pool, the entries Vec and the tray thread stay.
