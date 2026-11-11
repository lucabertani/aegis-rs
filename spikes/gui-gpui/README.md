# gui-gpui — GPUI + gpui-component spike (variant `gpui`)

Throwaway prototype, see `../SPEC.md`. Standalone Cargo project (own `[workspace]`, own `target/`).

## Build

```
cargo build --release          # fat LTO, ~6.5 min cold, ~2 min incremental
copy target\release\gui-gpui.exe dist\gui-gpui.exe
```

Single variant (`gpui`). Env switches: `AEGIS_SPIKE_TRIM=1`, `AEGIS_SPIKE_SELFTEST=1` (see SPEC).
`dist/gui-gpui.png` is a screenshot taken with PrintWindow (DPI 150 %, so 1822x1196 px).

## Dependencies and provenance (checked on crates.io / GitHub on 2026-11-11)

Chosen set = option (1): official upstream GPUI from crates.io + gpui-component from its official repo/owner.

| crate | version | publisher (crates.io owners) | repo |
|---|---|---|---|
| `gpui` | `=0.2.2` (2025-10-22) | Zed team: maxbrunsfeld, mikayla-maki, MrSubidubi, team `github:zed-industries:crates-io` | zed-industries/zed |
| `gpui-macros`, `gpui_collections`, `gpui_util`, `gpui_sum_tree`, `gpui_refineable`, `gpui_http_client`, `gpui_media`, ... `zed-font-kit`, `zed-reqwest`, `zed-xim`, `zed-scap`, `zed-sum-tree`, `zed-async-tar` (transitive) | per lockfile | same Zed owners/team | zed-industries/zed |
| `gpui-component` | `=0.5.1` (2026-02-05, depends on `gpui ^0.2.2`) | huacnlee (Jason Lee) | longbridge/gpui-kit (org longbridge) |
| `gpui-component-macros` (transitive) | 0.5.1 | huacnlee | same |
| `windows` `=0.61.3`, `raw-window-handle =0.6.2`, `async-channel =2.5.0` | | Microsoft / rust-windowing / smol-rs | |

Not used: `gpui-pre`, `gpui-pre-*`, `gpui-kit`, `gpui-base`, `gpui-fast*`.

Findings behind that choice:
* crates.io `gpui` is by the Zed team but frozen at 0.2.2 (last release 2025-10-22), as the research says.
* `gpui-pre` (+ `-macros`, `-platform`, `-sum-tree`, ...) 0.3.12 (2026-11-09) is published by **huacnlee**
  (Jason Lee), the same individual who owns gpui-component/gpui-kit/gpui-base. Metadata: "gpui-pre snapshot of
  zed@d2a4fb6", authors Nathan Sobo, repository zed-industries/zed (the published tarball carries no
  `.cargo_vcs_info.json`, so the snapshot cannot be tied to a git commit mechanically). The `gpui-pre` crate was created
  2026-09-03. Not an anonymous account, but it is a third-party re-publication of Zed code.
* `gpui-component` 0.9.1 (latest) and `gpui-kit`/`gpui-base` 0.9.1 hard-pin `gpui-pre =0.3.12`. They cannot be used with
  official `gpui` (different package name; `[patch]` cannot rename packages), and the longbridge repo's main branch
  uses the same `gpui-pre` pins, so "latest gpui-component + official GPUI" does not exist.
* gpui-component 0.5.1 (last version before the switch to `gpui-pre`, in 0.6.0 of 2026-09-03) is built against official
  `gpui 0.2.2` and builds fine. That is what this spike uses. Consequence: it is the Oct-2025 GPUI generation, not the
  0.3.x snapshot the research measured (see numbers below: this matters).
* Option (2) (`gpui-pre =0.3.12` + `gpui-component =0.9.1`) was **not built**, since (1) works. It would be a follow-up
  if the numbers should be compared.

## Implementation notes

* Widgets: gpui-component `Table` (virtualized, 2000 rows, header, single row selection, Up/Down), `tree`/`TreeState`
  (group tree, expand/collapse), `Input` (search; masked password with `mask_toggle`), `Button` (ghost icon buttons).
  Dark theme set through `Theme::global_mut` to the SPEC palette; font "Segoe UI" 13 px. Icons are own lucide-style SVGs
  embedded with `include_bytes!` through a custom `AssetSource` (gpui-component's icon assets are a separate crate not used).
* Tray: `Shell_NotifyIconW` (`windows` crate) on its own thread with a message-only window; left click
  (`WM_LBUTTONUP`) is forwarded to GPUI through an `async_channel`. GPUI 0.2.2 has no tray facility.
* Minimize: GPUI exposes no minimize event, so the main window HWND is subclassed (`SetWindowSubclass`) and
  `WM_SYSCOMMAND/SC_MINIMIZE` is intercepted (message swallowed, tray transition started via the channel).
* Staying alive without windows: **GPUI 0.2.2 has no `QuitMode`** (the research claim is wrong for this version).
  On Windows the platform posts `WM_QUIT` when the last window is destroyed. Workaround: before closing the main window a
  hidden 1x1 off-screen anchor window (`show: false`, no titlebar) is opened; it is closed again on restore.
* Teardown: main window `remove_window()` drops the root view, all entities (Table/Tree/Input states, the 2000 fake
  entries) and the per-window `DirectXRenderer` (swap chain, DirectComposition device/visual, glyph/sprite atlas, render
  target, pipelines).
* Trim: 500 ms after teardown (to let the window removal finish) `SetProcessWorkingSetSizeEx(.., MAX, MAX, 0)`.
* First-frame signal: `Window::on_next_frame` callback registered in the first `render`; runs at the start of the next
  frame request, i.e. just after the first frame has been drawn and presented (+ at most one frame interval of error).
  `startup_ms` = process creation time (GetProcessTimes) to that callback; `restore_ms` = restore request to the same
  callback of the new window.

## Measurements (this machine: hybrid NVIDIA RTX 4070 Laptop + Intel Arc; Windows 11)

Exe 9.7 MB, release build 6m31s cold / ~2 min incremental (fat LTO worked fine), zero warnings from own code
(cargo only prints a future-incompat note for the dependency `proc-macro-error2`).

memcheck (MB, private working set unless noted; two runs of `gpui` differ by ~13 MB in the open state):

```
| label | exe MB | startup ms | a after_start | b idle_open | c after_scroll | d tray | worst open | ws (b) | commit (b) | commit (d) |
| gpui      | 9.7 | 235 | 100.9 | 101.0 | 102.6 | 205.1 | 102.6 | 137.5 | 118.1 | 221.6 |   (run 1)
| gpui      | 9.7 | 255 |  87.3 |  87.4 |  88.8 | 190.8 |  88.8 | 125.8 | 104.7 | 207.9 |   (run 2)
| gpui-trim | 9.7 | 229 | 100.7 | 100.7 | 102.0 |   0.8 | 102.0 | 139.2 | 118.0 | 221.2 |
```

spike-timings.log (from `dist/`):

```
name=gpui variant=gpui trim=0 startup_ms=330 restore_ms=105
name=gpui variant=gpui trim=1 startup_ms=315 restore_ms=50
```

### What the tray state really holds

Tray memory is about **double** the open-window memory, not lower. Diagnosis with temporary probe builds (removed):
* a second, hidden 1x1 GPUI window costs about as much as the first (+~105-120 MB private) although it draws nothing;
  the cost looks per-window/per-swap-chain (probably GPU-driver user-mode allocations on the NVIDIA adapter), not
  proportional to window size or content;
* closing the main window while the anchor exists released only ~7 MB;
* with `AEGIS_SPIKE_TRIM=1` the private *working set* goes to 0.8 MB but *commit* stays 221 MB, i.e. the pages are only
  paged out, nothing is returned to the system.

From the GPUI source (0.2.2, `platform/windows`): per-window renderer is dropped with the window, but the
`DirectXDevices` (DXGI factory/adapter, `ID3D11Device`, immediate context) and the `DirectWriteTextSystem` (font
collection, glyph rasterization state) are owned by the platform and live for the whole process; they cannot be
released without exiting. The hidden anchor window keeps one swap chain + DirectComposition device + atlas alive.
Not measured separately: D3D device vs DirectWrite share of the remaining memory.

## Gaps vs SPEC

* Row height is 26 px (`Size::XSmall`; Small is 30, default 32), SPEC says ~28.
* Selected-row colour is `#3574f0` at 40 % alpha over the row (gpui-component paints the selection as an overlay on top
  of the text, so an opaque colour hides the text); the group tree selection is the opaque `#3574f0`.
* Window title is "Aegis spike — gpui" (em dash), good; initial size 1200x760 logical.
* Tray icon uses the stock application icon (no custom icon). The tray-click restore path was not exercised
  (no SendInput allowed); restore was tested through the self-test timer and the same `restore()` function.
  `Shell_NotifyIconW` results are not checked, and the icon's actual presence in the notification area was not verified visually.
* The minimize message is swallowed (window is torn down instead of minimized).
* Hidden anchor window is required while in tray (see above), so "destroy everything" is not fully possible.
* Group selection in the tree does not filter the list (SPEC only asks for the title filter).
* Search filters by case-insensitive substring on title, then selects the first match.
