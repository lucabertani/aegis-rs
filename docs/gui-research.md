# Ricerca framework GUI Rust per Aegis (password manager KDBX)

Data della ricerca: 2026-11-11. Solo ricerca documentale: nessun codice e' stato compilato e **nessuna misura e' stata fatta in prima persona**. Ogni numero di RAM sotto e' di terzi, con fonte. Dove non ho trovato dati: "non verificato".

Vincoli di riferimento: finestra aperta con DB <= 21 MB, tray <= 5 MB (private working set di Task Manager), avvio < 150 ms, popup < 50 ms dopo hotkey, niente webview.

## Sintesi

Tre fatti guidano tutto:

1. **I renderer GPU su Windows costano tipicamente piu' di 21 MB.** Il dato comparativo piu' utile (Windows 11, private working set, finestra nascosta, release): gpui-kit 19.0 MB, gpui-fast 20.4, Slint (FemtoVG/OpenGL) 33.2, FerroUI 45.7, Makepad 124.9, iced (wgpu/DX12) 133.3, egui (wgpu) 184.9, Dioxus Native 189.5 [F1]. Con workload attivo: gpui-kit 24.8, Slint 61.5. Il limite di 21 MB con finestra aperta e' quindi **oltre il budget gia' per GPUI** (non misurato "visibile idle", ma 24.8 sotto carico) e **impossibile per Slint con GPU**.
2. **Solo il renderer software di Slint ha dati che stanno dentro al budget** (~14 MB per finestra vuota su dati 2023; ~20-22 MB su 1.18.0 secondo un report; il rendering a CPU evita driver/swapchain GPU) [F2][F3][F4]. Nessuna misura recente e pulita: va prototipato.
3. **Nessun framework garantisce 5 MB in tray con UI distrutta nello stesso processo.** I maintainer Slint dicono che la memoria dopo il drop della UI non torna indietro ("no easy way to fully unload") [F5]. Per GPUI e iced non ho trovato evidenza. Il solo modo credibile per i 5 MB e' **architettura a due processi**: un processo residente minimo senza framework GUI (tray + hotkey + named pipe, puro Win32) e un processo UI lanciato a richiesta. Questo pero' mette a rischio il requisito popup < 50 ms (spawn di processo + init GUI): da misurare.

### Tabella comparativa (candidato x backend)

| Candidato / backend | Renderer | Rischio RAM | Tema scuro | Lista virtuale | Rilascio UI in tray | Licenza | Maturita' |
|---|---|---|---|---|---|---|---|
| Slint 1.18.1 + `winit-software` | CPU (Slint software) | **Basso-medio**: dati 14-22 MB per finestra vuota; buffer scalano con la finestra [F3][F4] | Si (`Palette.color-scheme`) [F6] | Si (`ListView`, `StandardTableView`); **niente TreeView** std | Parziale: window `hide()`+drop ok, ma la RAM non torna [F5]; tray nativo `SystemTrayIcon` [F7] | GPL-3.0 / Royalty-free 2.0 / Commerciale 3.0 [F8] | Alta (release ogni ~2 mesi, 1.18.1 del 2026-09-21) |
| Slint 1.18.1 + `skia-software` | Skia su CPU | Medio: Skia aggiunge font copiati nel heap (fix su master, non rilasciato) [F9]; binario grande | Si | Come sopra | Come sopra | Come sopra | Alta; in 1.18.0 bug di repaint con software (fix in master) [F10] |
| Slint 1.18.1 + FemtoVG (default winit) | OpenGL | **Alto**: 33.2 MB nascosta, 61.5 con workload [F1]; 51 MB finestra vuota nel 2023 [F3] | Si | Si | Come sopra | Come sopra | Alta |
| Slint 1.18.1 + `skia` (default 1.18) | wgpu/DX12 (+fallback software) | **Molto alto**: 155 MB (1.18.0) vs 19.5 MB (1.17.1); 200+ MB in altro report; chiuso "not planned" [F11][F12] | Si | Si | Come sopra | Come sopra | Alta, ma regressione RAM voluta |
| GPUI (gpui-kit/gpui-component 0.9.1, gpui-pre 0.3.12) | Direct3D 11 + DirectComposition (Win), Metal (mac) | **Medio-alto**: 19.0 MB nascosta / 24.8 con workload [F1]; budget 21 MB probabilmente sforato | Si (temi JSON, modalita' chiaro/scuro) [F13] | Si (`VirtualList`, `Table`) | Non verificato; `QuitMode::Explicit` permette app senza finestre [F14]; nessun dato di rilascio memoria | Apache-2.0 | Media: pre-1.0, rotture frequenti; ecosistema in rapida mutazione |
| GPUI + feature `gpui-fast` | D3D11/DirectComposition (fork ottimizzato) | Medio-alto: 20.4 / 25.9 MB [F1] | Si | Si | Non verificato | Apache-2.0 | Bassa: fork nato 2026-10-06 [F15] |
| iced 0.14.0 + `tiny-skia` | CPU (tiny-skia) | **Medio (non misurato)**: nessun dato Windows; wgpu=133-143 MB [F1][F16]; aneddoto 7.7 MB non affidabile | Si (temi built-in) | Non verificato (niente widget lista virtuale built-in noto) | Plausibile via `iced::daemon` (non verificato) | MIT | Media: "experimental", ultima 0.14.0 il 2025-12-07 [F17] |

## Slint

1. **Versione**: 1.18.1, 2026-09-21 (1.18.0 il 2026-09-16; 1.17.1 2026-07-07) [F18]. Cadenza ~2 mesi; API stabile (compat-1-x), le API winit/wgpu sono dietro feature `unstable-*`. Dipendenza: crates.io (`slint`, `slint-build`); DSL `.slint` compilato da `build.rs`.
2. **Backend di rendering** (Windows e macOS, backend `winit`) [F19]:
   - `software` (CPU): `renderer-software`; selezione `SLINT_BACKEND=winit-software`. Limiti dichiarati: niente rotazione/scala, niente `drop-shadow-*`, `border-radius` con `clip` non supportato, testo "limitato a scritture occidentali" (da riverificare: potrebbe essere datato dopo il passaggio a Parley in 1.14).
   - `femtovg` (OpenGL; variante `renderer-femtovg-wgpu` per Metal/Vulkan/D3D).
   - `skia` (OpenGL, Metal, Vulkan, D3D): features `renderer-skia`, `renderer-skia-opengl`; **da 1.18 su Windows di default usa wgpu/DX12** (feature `wgpu-30`) con fallback software; selezione runtime software: `BackendSelector::renderer_name("skia-software")` o `SLINT_BACKEND=Skia-software` [F11][F12].
   - `vello` sperimentale (`renderer-vello`, `SLINT_BACKEND=winit-vello`), richiede compute shader, nessun fallback software [F20].
   - Qt backend: solo Linux di default.
   - macOS: Metal tramite skia/femtovg-wgpu, oppure software. Dettagli macOS per la selezione di default: non verificato.
3. **Numeri RAM** (con fonti, tutti di terzi):
   - Benchmark Windows 11, FemtoVG/OpenGL (Slint 1.16.1): PWS nascosta 33.2 MB, workload 61.5 MB [F1].
   - Finestra vuota, Windows 10, 2023 (versione non indicata): femtovg 51.1, skia-opengl 52.6, skia-d3d 17.5, **winit-software 14.0 MB**; i buffer crescono con la dimensione della finestra [F3].
   - 1.17.1 skia (software di default su Windows) 19.5 MB; 1.18.0 skia 155.5 MB; 1.18.0 skia-opengl 46.1 MB; con `skia-software` quasi ai livelli di 1.17.1 [F11].
   - Report 1.18.1: 200+ MB vs 30 MB su 1.16.1; workaround `SLINT_BACKEND=Skia-software` [F12].
   - App reale con software renderer ~30 MB (egui 135 MB -> Slint software 30 MB, RSS, metodo non descritto) [F21].
   - NuGet `slint.build` (gallery, non finestra minima): software ~30 MB WS / ~9 MB private; femtovg ~170/135 MB. Non ho potuto aprire la pagina (403): **non verificato**, solo da snippet di ricerca.
   - Regressioni di RAM tra versioni sono frequenti (1.14.1 leak font cache, risolto in 1.15; Skia copia i font nel heap, fix su master) [F9].
4. **Windows/macOS**: entrambi supportati via winit. Gap: drag&drop solo interno all'app (1.17) [F22]; `Shell_NotifyIcon` e `NSStatusItem` per il tray [F7]. Nessun gap bloccante noto.
5. **Tema e widget**: stile `fluent` di default su tutte le piattaforme; `Palette.color-scheme` (dark/light) impostabile [F6]; widget std: `ListView` (virtualizzata), `StandardListView`, `StandardTableView`, `LineEdit`, `TextEdit`, ecc. **Nessun TreeView standard** [F23]: l'albero gruppi va costruito a mano (ListView con indentazione e modello piatto). Password mask: `input-type: password` esiste in Slint (verificare nel docs, la pagina non l'ha confermato). IME e selezione testo: supportati dal text input (non verificato in dettaglio). Accessibilita': AccessKit; da 1.18 gli screen reader leggono contenuto e selezione dei text input [F24].
6. **Multi-finestra e popup**: ogni `Window` e' un componente; `no-frame: true`, `always-on-top: true` documentati [F25]; `WindowMoveArea` per barre titolo custom (1.18). DPI gestito da winit. `hide()` rilascia il riferimento forte alla finestra.
7. **Distruzione UI e ricreazione**: possibile a livello API (hide + drop, ricreare un componente). Evidenza sulla memoria: **negativa**. Discussione #6718: dopo il drop la RAM resta (167 -> 167 MB su Linux/femtovg), "no easy way to fully unload", consigliano `winit` + `software` e, come alternativa, un processo separato per la UI [F5]. Un tray-only senza finestra e' supportato (`SystemTrayIcon` mantiene vivo l'event loop) [F7].
8. **Event loop**: winit possiede il loop. Si possono iniettare hook con `BackendSelector::with_winit_event_loop_builder` / `with_winit_custom_application_handler` (feature `unstable-winit-030`, API instabili) [F26]. `slint::invoke_from_event_loop` per spingere stato da altri thread. Un hotkey/tray Win32 su un thread dedicato con message loop proprio e' compatibile (nessun blocco noto). `run_event_loop_until_quit` serve per restare vivi senza finestre.
9. **Licenza** (crates.io: `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`) [F8][F27]:
   - GPL-3.0: ok per open source; se distribuisci, l'insieme deve essere GPL-3.0.
   - Royalty-free Desktop/Mobile/Web 2.0: gratis, vietato embedded, obbligo di mostrare `AboutSlint` in una schermata About (o il badge su pagina di download); non puoi esporre le API Slint.
   - Commerciale 3.0: a pagamento; "royalties non necessarie per progetti non commerciali, personali, open source".
   - Per Aegis personale e poi forse open source: **GPL-3.0 (o Royalty-free con About) bastano**; sceglierne una prima di rilasciare. Non e' consulenza legale.
10. **Ergonomia**: DSL `.slint` + Rust (non Rust puro), live-preview e LSP buoni, docs molto buone. Binario: ~3.5-4 MB con software (2023, dato di maintainer) [F3]; Skia 19-20 MB. Tempi di compilazione: non verificato (il compilatore 1.18 dichiara codice piu' snello).
11. **Rischi**: (a) 1.18 ha cambiato il default su GPU "con piu' RAM" e ha chiuso le segnalazioni come not planned: **pinnare il renderer esplicitamente** e testare ad ogni upgrade; (b) assenza TreeView; (c) limiti del renderer software (ombre, testo non occidentale); (d) RAM non rilasciata dopo drop UI.

## GPUI (+ gpui-component / GPUI Kit)

1. **Stato e versioni**: quadro confuso, verificare prima di partire.
   - GPUI upstream (Zed) e' **pre-1.0**, "rotture frequenti", dipendenza **via git** dal monorepo Zed [F28]. Su crates.io `gpui` e' ferma a 0.2.2 (2025-10-22) [F29]: obsoleta.
   - `gpui-pre` 0.3.12 (2026-11-09) e' uno **snapshot comunitario** (publisher individuale, repo `zed-industries/zed` commit d2a4fb6) [F30].
   - `gpui-component` e' stato **rinominato GPUI Kit** (organizzazione longbridge); `gpui-component` 0.9.1 e `gpui-base` 0.9.1 sono del 2026-11-09; release settimanali. gpui-component 0.9.1 dipende da `gpui-pre =0.3.12` (pin esatto) e opzionalmente da `gpui-fast ^0.1.14` [F31][F32]. Il README raccomanda la dipendenza unica `gpui-kit` (esempio mostrato: `0.7`, verificare l'ultima).
   - `gpui-fast` 0.1.14: fork "con ottimizzazioni di rendering e layout", attivabile con la feature `gpui-fast`; creato 2026-10-06 [F15][F33].
   - Come dipendere: crates.io `gpui-kit = "0.9"` (oppure `gpui-component = "=0.9.1"`) con pin esatto; in alternativa git di Zed con `gpui` + `gpui_platform`.
2. **Rendering**: Windows: **Direct3D 11 + DirectComposition**, testo DirectWrite; nessuna feature richiesta [F28][F34]. macOS: **Metal** sempre. Nessun renderer software ufficiale; nessun fallback WARP documentato (non verificato). Linux e' passato a wgpu, Windows/macOS restano nativi [F35]. Varianti da prototipare: (a) gpui-pre/gpui-kit default; (b) con feature `gpui-fast`.
3. **Numeri RAM**: unico dato Windows utile: PWS finestra nascosta 19.0 MB (gpui-kit 0.8.1 su gpui-pre 0.3.10), 24.8 MB con workload; gpui-fast 20.4/25.9; gpui-ce 23.7/36.6 [F1]. Il dato "visibile idle" non e' pubblicato. Altri: bake-off macOS picco RSS 125.5 MiB per GPUI 0.2.2 (100k righe, M4 Max) [F36]; blog Zed: il backend D3D11 "riduce in modo significativo" la memoria [F34]; empty-window wgpu ~100 MB vs Blade ~10 MB su Linux (non Windows) [F35b]. Test a 50 finestre 420 MB (fonte debole) [F37].
4. **Windows/macOS**: entrambi supportati. Gap: una finestra GPUI minimizzata su Windows continua a processare WM_PAINT a ogni vsync (~3% di un core) - issue aperta #66221 [F38].
5. **Tema/widget** (gpui-component): oltre 75 componenti stile shadcn/ui, temi JSON con modalita' chiaro/scuro e sync col sistema [F13][F31]; `Input` con password mascherata, IME, selezione, clipboard [F39]; **Tree** presente (`TreeState`, `TreeItem`) [F40]; `VirtualList` e `Table` con scroll virtuale. Accessibilita': AccessKit dichiarato da GPUI Kit [F33]; GPUI upstream non verificato. Docs: sito gpui-kit.com (il vecchio sito punta al nuovo).
6. **Multi-finestra/popup**: `WindowKind::PopUp` ("sopra tutte le altre finestre"), `Floating`, `Normal`; `WindowOptions` con `titlebar`, `focus`, `show`, `is_movable`, `is_resizable` [F41]. Borderless: `titlebar: None` (da verificare). DPI: gestito dalla piattaforma Windows di GPUI (non verificato in dettaglio).
7. **Distruzione UI**: `Application::with_quit_mode(QuitMode::Explicit)` evita l'uscita quando si chiude l'ultima finestra [F14]; esiste anche `Application::headless()` [F42]. **Nessuna evidenza** che device D3D11, glyph atlas, font DirectWrite vengano rilasciati chiudendo le finestre. Il benchmark misura "hide", non "destroy" [F1].
8. **Event loop**: GPUI possiede il thread principale (`Application::run`, loop Win32 proprio). Hotkey/tray su thread separato con message loop proprio e finestra nascosta e' fattibile; accesso allo stato GPUI da fuori richiede canali/`AsyncApp`. Un hook sul message loop di GPUI: non verificato.
9. **Licenza**: Apache-2.0 per GPUI, gpui-component, gpui-kit [F29][F31]. Nessun vincolo per uso personale/open source.
10. **Ergonomia**: Rust puro, API entity/view/context non banale (curva ripida), documentazione frammentaria; compile time e dimensione binario: non verificato (binario standalone 3.8 MiB su macOS nel bake-off [F36]). Architettura: GPUI vuole che lo stato sia in `Entity<T>`: il crate-contratto va collegato tramite un adattatore che aggiorna le entity da canali.
11. **Rischi**: dipendenza dai pin comunitari (`gpui-pre` snapshot, rinomina in corso, `gpui-fast` fork giovane); budget 21 MB probabilmente sforato (24.8 MB); nessun rilascio memoria dimostrato; bug vsync minimizzato; API instabili.

## iced (+ tiny-skia)

Incluso solo perche' e' l'unico altro candidato **Rust puro** con renderer CPU ufficiale e modalita' "daemon" senza finestre; la RAM con GPU lo escluderebbe.

1. **Versione**: 0.14.0, 2025-12-07 [F17]; "currently experimental software" [F43]. crates.io; licenza MIT.
2. **Backend**: `wgpu` (Vulkan/Metal/DX12) e `tiny-skia` (software); entrambi nelle default features: usare `default-features = false, features = ["tiny-skia", ...]`, oppure `ICED_BACKEND=tiny-skia` a runtime [F44][F45]. Elenco feature: [F45].
3. **RAM**: iced 0.14 wgpu/DX12: 133.3 MB nascosta / 152 MB [F1]; 143 MB idle [F16]. Per tiny-skia: nessun dato Windows affidabile (un aneddoto 7.7 MB senza piattaforma/renderer confermati: non verificato).
4. **Piattaforme**: Windows, macOS, Linux, Web [F43].
5. **Tema/widget**: temi built-in (inclusi scuri); niente TreeView ne' lista virtualizzata built-in noti (non verificato); accessibilita': nessuna feature `a11y` nelle features 0.14 [F45]; IME: non verificato.
6. **Multi-finestra**: `iced::daemon` / programmi multi-finestra [F46]; borderless e always-on-top via `window::Settings` (non verificato).
7. **Distruzione UI**: il daemon dovrebbe poter restare vivo senza finestre (non verificato dalla pagina docs). Rilascio RAM: nessuna evidenza.
8. **Event loop**: winit; integrazione con loop Win32 esterno non verificata.
9. **Licenza**: MIT.
10. **Ergonomia**: Rust puro, architettura Elm (stato+messaggi): chiede di possedere il ciclo update/view, adattabile al contratto con `Subscription`/`Task`, ma e' l'opzione piu' "invasiva". Compile time: non verificato.
11. **Rischi**: nessuna accessibilita', widget mancanti (albero, lista virtuale da scrivere), RAM tiny-skia ignota, API instabile.

## Scartati

- **egui/eframe 0.37.0** (2026-10-15): 72 MB idle con OpenGL [F16], 184.9 MB con wgpu [F1]; immediate-mode, meno "native look", niente renderer CPU ufficiale.
- **Makepad** (Widgets 1.0.0): 124.9 MB nascosta (D3D11) [F1]; DSL e architettura proprie.
- **Dioxus Native / Blitz**: 189.5 MB [F1]; issue Blitz #286 segnala 200 MB con calo a ~50 MB dopo 30 minuti idle [F47]; usa motore HTML/CSS anche se senza browser.
- **Freya 0.5.1** (2026-11-08, Skia) [F48]: nessun dato di RAM trovato; stack Skia/GPU, gia' in territorio >40 MB per analogia (non verificato).
- **FerroUI 0.4.0-preview.1** (Skia/ANGLE): 45.7 MB nascosta [F1]; preview.
- **KAS 0.17.0** (wgpu/DX12): 151.7 MB [F1].
- **Xilem/Masonry 0.4** (2025-10-29) [F49]: alpha; supporto a `vello_cpu` in Masonry annunciato nel Q1 2026 [F50] ma senza dati di RAM e senza release stabile; da rivalutare piu' avanti.
- **Floem 0.2.0** (ultima release 2024-11-14) [F51]: crate fermo da un anno.
- **FLTK-rs 1.5.23** (2026-05-03, MIT) [F52]: quasi certamente il piu' leggero in RAM (non misurato), ma aspetto datato, tema scuro solo con crate di terzi, niente lista/albero moderni e accessibilita' debole: fallisce il target visivo "alla Qt".
- **Qt (qmetaobject/cxx-qt)**: fuori ambito (non Rust puro, runtime 22+ MB [F36]).

## Prototipi consigliati

Per ogni prototipo: finestra con albero gruppi, lista virtuale da 10.000 voci, pannello dettagli, campo password, tema scuro. Misurare in Task Manager (colonna Memoria) e con `Get-Process | Select PrivateMemorySize64,WorkingSet64`, a finestra ferma da 30 s, in release con LTO. Misurare anche tempo di avvio e di `show` di una finestra popup 400x300 borderless always-on-top.

| # | Framework | Versione | Backend | Cargo features / env |
|---|---|---|---|---|
| P1 | Slint | 1.18.1 | winit + software (priorita' massima) | `slint = { version = "=1.18.1", default-features = false, features = ["std", "backend-winit", "renderer-software", "compat-1-2"] }` (nomi feature da verificare sul Cargo.toml); `SLINT_BACKEND=winit-software`; `slint-build` in build.rs; per l'hook winit: `unstable-winit-030` |
| P2 | Slint | 1.18.1 | Skia su CPU | feature `renderer-skia`; `SLINT_BACKEND=Skia-software` o `BackendSelector::new().renderer_name("skia-software")` impostato **prima** di creare finestre; confronto qualita' ombre/testo vs P1 |
| P3 | Slint | 1.18.1 | FemtoVG (riferimento GPU) | `renderer-femtovg`; `SLINT_BACKEND=winit-femtovg`; serve solo come controllo (atteso 33-60 MB) |
| P4 | GPUI Kit | gpui-kit 0.9.1 (= gpui-component 0.9.1 + gpui-pre =0.3.12) | D3D11/DirectComposition | `gpui-kit = "=0.9.1"` (verificare l'ultima versione); `Application::with_quit_mode(QuitMode::Explicit)`; popup con `WindowKind::PopUp`; includere `Tree` e `Table` di gpui-component |
| P5 | GPUI Kit | stesso | D3D11 con fork ottimizzato | `gpui-kit = { version = "=0.9.1", features = ["gpui-fast"] }` (gpui-fast ^0.1.14) |
| P6 | iced | 0.14.0 | tiny-skia (CPU) | `iced = { version = "0.14", default-features = false, features = ["tiny-skia", "thread-pool"] }` + `ICED_BACKEND=tiny-skia`; usare `iced::daemon`; solo per misurare la RAM CPU-render di una UI Rust pura |
| P7 | (trasversale) | - | Test architettura a due processi | processo residente Win32 minimo (tray, hotkey, named pipe) che lancia l'exe UI; misurare: RAM del residente (<= 5 MB), tempo hotkey -> popup visibile (obiettivo < 50 ms), con P1 e P4. In parallelo: test "hide/drop UI nello stesso processo e rimisura della RAM" per P1, P4, P6 |

Ordine consigliato: P1 e P7 per primi (unica via plausibile ai 21/5 MB), poi P4 come alternativa "look moderno" accettando di rivedere i budget, P6 solo se P1 fallisce per limiti del renderer software.

## Fonti

- [F1] https://github.com/kkRelation/rust-ui-benchmark-windows (dati: https://raw.githubusercontent.com/kkRelation/rust-ui-benchmark-windows/main/docs/assets/comparison/comparison-data.json) - benchmark terzo, Windows 11, PWS, hidden/workload. Slint 1.16.1 con FemtoVG; "hidden" = finestra nascosta, non distrutta; autore indipendente, non peer-reviewed.
- [F2] https://github.com/Looty/skylight - app Slint software ~30 MB
- [F3] https://github.com/slint-ui/slint/discussions/3376 - finestra vuota per renderer (2023, Windows 10)
- [F4] https://github.com/slint-ui/slint/issues/13500 - software ~20-22 MB in 1.18.0, bug di repaint (fix in PR #13506)
- [F5] https://github.com/slint-ui/slint/discussions/6718 - RAM non rilasciata dopo drop UI
- [F6] https://docs.slint.dev/latest/docs/slint/reference/global-structs-enums/ (redirect a built-in structs) - `Palette.color-scheme`
- [F7] https://docs.slint.dev/latest/docs/slint/reference/window/systemtrayicon/ - SystemTrayIcon (doc della versione "next")
- [F8] https://slint.dev/terms-and-conditions
- [F9] https://github.com/slint-ui/slint/issues/10837 - regressioni RAM font cache/Skia
- [F10] https://github.com/slint-ui/slint/issues/13500
- [F11] https://github.com/slint-ui/slint/issues/13470
- [F12] https://github.com/slint-ui/slint/issues/13713
- [F13] https://longbridge.github.io/gpui-component/docs/theme (avviso di spostamento a https://gpui-kit.com/docs/theme/)
- [F14] ricerca su QuitMode: https://git.secluded.site/zed/commit/ddf5937899087b03893c4f1038033781e4ac96e7 e https://git.secluded.site/zed/commit/401637a347a860d12f2b15e45b8552c5badeeeba
- [F15] https://crates.io/api/v1/crates/gpui-fast
- [F16] https://www.michaelblaess.de/en/blog/egui-vs-iced/
- [F17] https://crates.io/api/v1/crates/iced
- [F18] https://crates.io/api/v1/crates/slint
- [F19] https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backends_and_renderers/
- [F20] https://slint.dev/blog/slint-1.18-released
- [F21] https://trystan-sarrade.com/article/rust-gui-135mb-to-30mb-egui-to-slint/
- [F22] https://slint.dev/blog/slint-1.17-released
- [F23] https://docs.slint.dev/latest/docs/slint/reference/std-widgets/overview/
- [F24] https://slint.dev/blog/slint-1.18-released
- [F25] https://docs.slint.dev/latest/docs/slint/reference/window/window/
- [F26] https://docs.slint.dev/latest/docs/rust/slint/struct.BackendSelector
- [F27] https://github.com/slint-ui/slint/blob/master/FAQ.md
- [F28] https://github.com/zed-industries/zed/blob/main/crates/gpui/README.md
- [F29] https://crates.io/api/v1/crates/gpui
- [F30] https://crates.io/api/v1/crates/gpui-pre
- [F31] https://crates.io/api/v1/crates/gpui-component e /0.9.1/dependencies
- [F32] https://crates.io/api/v1/crates/gpui-base
- [F33] https://github.com/longbridge/gpui-kit
- [F34] https://zed.dev/blog/windows-progress-report
- [F35] https://news.lavx.hu/article/zed-editor-replaces-blade-with-wgpu-for-linux-rendering ; [F35b] stesso link per 100 MB vs 10 MB
- [F36] https://github.com/zed-industries/zed/discussions/63832 - bake-off macOS
- [F37] https://dev.to/chloe_chen/benchmarking-gpui-kit-rendering-throughput-and-memory-overhead-in-cross-platform-rust-gui-49ai (debole, Linux, 50 finestre)
- [F38] https://github.com/zed-industries/zed/issues/66221
- [F39] https://longbridge.github.io/gpui-component/docs/components/input
- [F40] https://docs.rs/gpui-component/0.5.0/gpui_component/tree/index.html
- [F41] https://docs.rs/gpui/0.2.2/gpui/enum.WindowKind.html e https://docs.rs/gpui/0.2.2/gpui/struct.WindowOptions.html
- [F42] https://docs.rs/gpui/0.2.2/gpui/struct.Application.html
- [F43] https://github.com/iced-rs/iced
- [F44] https://mintlify.com/iced-rs/iced/advanced/renderers (mirror non ufficiale: ICED_BACKEND)
- [F45] https://docs.rs/crate/iced/0.14.0/features
- [F46] https://docs.rs/iced/0.14.0/iced/
- [F47] https://gh.r-mj.com/DioxusLabs/blitz/issues/286
- [F48] https://crates.io/api/v1/crates/freya
- [F49] https://crates.io/api/v1/crates/xilem
- [F50] https://linebender.org/blog/tmil-25/
- [F51] https://crates.io/api/v1/crates/floem
- [F52] https://crates.io/api/v1/crates/fltk
- Altre: https://crates.io/api/v1/crates/eframe (0.37.0, 2026-10-15)

Non verificato in questa ricerca: RAM visibile idle di GPUI; RAM di iced/tiny-skia; rilascio reale della memoria dopo distruzione UI in GPUI e iced; supporto IME e password mask di Slint a livello di documentazione; nomi esatti delle feature Cargo di Slint; tempi di avvio a freddo di tutti i candidati; tempi di compilazione.
