# Verifica finale V1–V8 (step 8.3)

Stato verificato: `master` al commit `6a737b1` (worktree isolato, nessuna modifica al codice). Data: 2026-12-04. Windows 11 Pro 10.0.26300. Rapporto di sola misura: nulla è stato corretto; le domande aperte sono in fondo (890–892).

## Tabella riassuntiva

| # | Vincolo | Misura | Soglia | Esito |
|---|---------|--------|--------|-------|
| V1 | RAM aperta, db aperto | 499 voci: mediana 11,97, intervallo 11,95–11,98 MB; 5.000 voci: mediana 15,91, intervallo 15,90–15,91 MB (senza db: mediana 8,29, intervallo 8,28–8,31 MB) | ≤ 21,1 MB | rispettato |
| V2 | RAM in tray | 499 voci: mediana 1,19, intervallo 1,15–1,67 MB; 5.000 voci: mediana 1,18, intervallo 1,11–1,20 MB; senza db: mediana 2,92, intervallo 2,90–2,93 MB | ≤ 5 MB | rispettato |
| V3 | nessuna webview | nessun pacchetto webview/wry/tauri/electron/webkit/CEF nel `Cargo.lock` | nessuna | rispettato |
| V4 | velocità | avvio 45–67 ms; popup 40,5–55,9 ms alla prima apertura, 17–37 ms alle successive (demo); ricerca peggiore 1,79 ms su 5.000 voci | < 150 ms; < 50 ms; < 5 ms | avvio e ricerca rispettati; popup al limite (domanda 890) |
| V5 | Rust | tutto il codice applicativo è `.rs` (e `.slint` per la GUI); l'estensione è TypeScript | — | rispettato (estensione in TypeScript per necessità) |
| V6 | codice OS solo in `platform` | fuori da `platform`: `aegis` (avvio), `nm-host` (crate `windows`), due righe in `ui-slint` (winit), test/esempi | — | rispettato con tre eccezioni da classificare (domanda 891) |
| V7 | nessun plagio di KeePassXC | nessun file, asset, icona o testo copiato; solo commenti di compatibilità | — | rispettato |
| V8 | GUI intercambiabile | `dependency_graph`: 25 test verdi; `ui-slint` dipende solo da `aegis-ui-api` e da `slint` | — | rispettato |

Gate: `cargo fmt --check` sulle crate nostre verde; `cargo build --release` verde; `cargo clippy --all-targets -- -D warnings` verde; `cargo test --workspace` 1.698 test passati, 0 falliti, 8 ignorati; `cargo test -p aegis-core --test hygiene --release` 1/1 verde; estensione `npm test` 344/344, `npm run typecheck` senza errori.

## V1 e V2 — memoria

**Come:** `cargo build --release`; per ogni caso una cartella temporanea in cui `target/release/examples/custody_seed.exe <cartella> <cartella>/db.kdbx spike-test-pw-1` prepara il db sbloccato dalla custodia (scrive anche `minimize_to_tray = true` in `settings.conf`) su una copia di `testdata/`; poi `target/release/memcheck.exe run target/release/aegis.exe --label <nome> --json -- --data-dir <cartella>`. Il db è ricaricato da zero a ogni giro (copia nuova + custody_seed). Metrica: working set privato (colonna Memoria di Gestione attività), MB = MiB. a = dopo l'avvio (5 s), b = a riposo (30 s), c = dopo 200 giri di rotellina, tray = dopo SC_MINIMIZE e 30 s.

Casi: 499 voci = `testdata/medium-argon2id.kdbx`; 5.000 voci = `testdata/large-aes.kdbx` (come nel 4.13); senza db = cartella con la sola riga `minimize_to_tray = true`. L'eseguibile `aegis.exe` pesa 17,72 MB.

Valori in MB (3 giri per caso):

499 voci (medium-argon2id):

| giro | avvio ms | a | b | c | tray | WS totale tray |
|---|---|---|---|---|---|---|
| 1 | 63 | 11,98 | 11,98 | 11,98 | 1,67 | 4,71 |
| 2 | 62 | 11,97 | 11,92 | 11,92 | 1,19 | 2,66 |
| 3 | 67 | 11,95 | 11,98 | 11,98 | 1,15 | 2,54 |

5.000 voci (large-aes):

| giro | avvio ms | a | b | c | tray | WS totale tray |
|---|---|---|---|---|---|---|
| 1 | 65 | 15,91 | 15,92 | 15,93 | 1,18 | 2,45 |
| 2 | 64 | 15,90 | 15,90 | 15,91 | 1,11 | 2,23 |
| 3 | 67 | 15,91 | 15,90 | 15,91 | 1,20 | 2,48 |

Senza db:

| giro | avvio ms | a | b | c | tray | WS totale tray |
|---|---|---|---|---|---|---|
| 1 | 63 | 8,28 | 8,27 | 8,30 | 2,90 | 22,39 |
| 2 | 62 | 8,29 | 8,25 | 8,28 | 2,93 | 22,43 |
| 3 | 45 | 8,31 | 8,30 | 8,32 | 2,92 | 22,42 |

Esito: V1 rispettato con ampio margine (massimo 15,93 MB contro 21,1). V2 rispettato in tutti i 9 giri (massimo 2,93 MB contro 5). Le misure sono molto stabili (±0,05 MB aperta), quindi non sembrano disturbate dall'altro subagent in parallelo. Rispetto al log: 12,0 / 15,9 / 8,3 MB aperta coincidono con le misure del 2026-12-03 sul `main` del 7.8 (il +4 MB della sera era già noto). Il working set totale in tray senza db (22 MB) non è la metrica ufficiale. Il db risulta sbloccato dalla differenza di memoria rispetto al caso senza db; non è stata guardata la finestra (nessuno screenshot).

**KeePassXC:** era in esecuzione (pid 14108). Misurato solo in lettura con `memcheck attach --name KeePassXC.exe --no-scroll --no-minimize`: working set privato 48,1 MB (WS totale 98,2 MB, picco 171 MB). È molto più dei 21,1 MB di riferimento del piano, perché lo stato dell'istanza di adesso (db aperto, finestra aperta, tre proxy browser attivi) non è quello del protocollo originale; la soglia V1 resta il valore fissato dall'utente (21,1 MB). Nessuna finestra né database di KeePassXC sono stati toccati.

## V3 — nessuna dipendenza web

Comando: ricerca nel `Cargo.lock` (594 pacchetti) dei nomi `webview*, wry, tauri*, electron, webkit*, cef*, chromiumoxide, headless_chrome, servo, gtk*, web-view, tao, sciter*, dioxus*, egui, eframe, iced*` (più `wasm-bindgen`, `web-sys`, `js-sys`). Risultato: nessuna corrispondenza per i framework web; compaiono solo `js-sys`, `wasm-bindgen` e `web-sys`, dipendenze indirette per il target wasm (Slint/winit), non una webview e non compilate su Windows. GUI: Slint 1.18.1 con renderer software e backend winit.

## V4 — velocità

- **Avvio a freddo:** memcheck, tempo alla finestra visibile: 62,8 / 61,7 / 66,8 ms (499 voci), 65 / 64 / 67 ms (5.000), 63,4 / 62,3 / 45,1 ms (senza db). Soglia 150 ms: rispettato.
- **Popup di ricerca rapida:** `target/release/examples/quick_demo.exe --stay --entries 5000 --measure N`, "primo fotogramma" dopo l'apertura, quattro lanci: prima apertura (finestra fredda del processo) 55,9 / 48,5 / 41,9 / 40,5 ms; aperture successive 16,8–36,7 ms (mediana circa 32 ms). Soglia 50 ms. Nel log del 4.7 la prima apertura era 43 ms e le successive 19–21 ms. Una prima apertura su quattro supera i 50 ms, quindi il vincolo è al limite sulla prima apertura. Non è il tempo vero shortcut → popup nell'eseguibile (mai misurato, già noto dal 4.8). Domanda 890.
- **Ricerca per tasto:** esiste il benchmark del core: `cargo test --release -p aegis-core search::tests::report -- --ignored --nocapture`. Su 5.000 voci sintetiche: 1 carattere 1,79 ms (caso peggiore), 3 caratteri 0,73 ms, 8 caratteri 0,77 ms, due parole 1,32 ms, quattro parole 0,28 ms, accenti 0,61 ms, con limite di 20 risultati 1,65 ms; costruzione dell'indice 7,6 ms (3,5 ms da un Vault), indice 1,46 MiB. Su 500 voci il peggiore è sotto 0,4 ms. Soglia 5 ms: rispettato. La ricerca end-to-end con rendering della lista non è misurata qui.

## V5 — Rust

File tracciati fuori da `vendor/`: 251 `.rs`, 22 `.slint` (descrizione della GUI di Slint, compilata a Rust da `build.rs`), 73 `.ts` (estensione, TypeScript per necessità), 16 `.mjs` e 1 `.js` (script di build e prove dell'estensione in `extension/`), 34 `.html` (pagine di prova e popup dell'estensione), 2 `.sh` e 1 `.ps1` (script di prova e impacchettamento). Il codice applicativo dell'app è tutto in Rust. Rispettato.

## V6 — codice specifico del sistema operativo

Comando: ricerca di `cfg(windows)`, `cfg(unix)`, `target_os`, `windows::`, `winapi`, `extern "system"` in `crates/` fuori da `crates/platform`. Classificazione:

- **Eseguibile `crates/aegis` (avvio):** `#[cfg(windows)]` in `main.rs`, `startup.rs`, `browser.rs`, `nativehost.rs`, `uninstall.rs`, più la dipendenza `windows` in `Cargo.toml` (pipe, sicurezza, file). Previsto dal vincolo ("e nell'eseguibile per l'avvio").
- **`crates/nm-host`:** eseguibile a parte (ponte native messaging) con la crate `windows` per la named pipe (`pipe.rs`, `#[cfg(windows)]`, D66). Fuori da `platform` e fuori dall'eseguibile principale: è un secondo eseguibile, quindi da classificare.
- **`crates/ui-slint`:** due blocchi `#[cfg(windows)]` (`shell.rs:2292` icona della barra delle applicazioni; `shell/popup.rs:238` finestra del popup fuori dalla barra) che usano `winit::platform::windows::WindowExtWindows`. Sono dentro la GUI, non in `platform`.
- **`crates/core`:** `#[cfg(unix)]` in `vault/atomic.rs` e `vault/credentials.rs` (permessi 0600, sync della cartella): specifico Unix, ma solo standard library, e il ramo Windows è il comportamento di default. Il core non contiene codice Windows.
- **Test, esempi e prove:** `#[cfg(windows)]` o `std::os::windows` in test e esempi di `aegis`, `app`, `core`, `nm-host`, `ui-null` (stringhe di prova del test di dipendenze): non entrano nell'eseguibile.
- **`app`, `ui-api`, `ipc`, `ui-null` (sorgenti):** nessun codice specifico del sistema operativo.

Esito: il core e l'app sono indipendenti dall'OS. Le tre eccezioni (nm-host, i due blocchi winit in ui-slint, i `cfg(unix)` del core) sono elencate nella domanda 891.

## V7 — nessun plagio di KeePassXC

Comandi: `git grep -i keepassxc`, `git grep -E 'GNU General Public|GPL'`, elenco dei file tracciati con nomi `*keepassxc*`/`xc-*`, elenco di icone e immagini.

- **Testi:** il nome KeePassXC compare in commenti, test e documenti che spiegano il comportamento di compatibilità (formato dell'`otp`, tag, key file, passkey), con riferimenti a funzioni di KeePassXC 2.8.0 letti per compatibilità (es. `Totp::parseSettings`), e in `vendor/keepass/VENDORED.md`. Nessun blocco di codice o testo di KeePassXC è copiato; i comportamenti sono riscritti in Rust. Un'unica stringa funzionale: il segnaposto `KeePassXC` come issuer in `totp.rs` quando il titolo è vuoto, scritto così per compatibilità del formato `otp`.
- **Licenze GPL:** nessun file di licenza GPL nel repository; "GPL" compare solo in `docs/gui-research.md`, `docs/gui-spike.md`, `docs/plan/log.md` (valutazione di librerie). La licenza del progetto è in `LICENSE`; `vendor/keepass` è la crate `keepass` 0.17.0 (MIT).
- **Asset:** le icone dell'estensione (`extension/icons/`) e le icone dei prototipi (`spikes/`) non sono di KeePassXC; nessun file con "keepassxc" nel nome fuori da `testdata/`.
- **`testdata/` (escluso dalla verifica, annotato):** contiene `xc-ref-*.kdbx` e `xc-seed.xml` generati con `keepassxc-cli` 2.8.0 (database di riferimento con password finte pubbliche, come documentato in `testdata/README.md`): sono dati di prova prodotti dallo strumento, non codice né asset di KeePassXC.

Limite: la verifica è per ricerca di stringhe e nomi; non è un confronto automatico del codice con i sorgenti di KeePassXC.

## V8 — GUI intercambiabile

Comando: `cargo test -p aegis-ui-null --test dependency_graph` (`crates/ui-null/tests/dependency_graph.rs`): 25 test passati (3 test sul workspace reale, gli altri provano che il controllo fallisce su manifest sbagliati). Regole: ogni crate `ui-*` ha come unica dipendenza interna `aegis-ui-api`, `aegis-ui-api` non ne ha, nessuna raggiungibilità transitiva del resto del workspace. Controllo manuale di `crates/ui-slint/Cargo.toml`: dipende da `aegis-ui-api` e da `slint` 1.18.1 (`slint-build` come build-dependency). `aegis-ui-api` ha la sola dipendenza esterna `zeroize`. Rispettato. Il test non guarda cosa importa il framework scelto, né il codice `cfg(windows)` di ui-slint (V6).

## Gate generali

| comando | esito |
|---|---|
| `cargo fmt --check -p <crate nostre>` (10 crate, senza `vendor/keepass`) | verde (con `--check` sull'intero workspace fallisce solo `vendor/keepass`, escluso per D69) |
| `cargo build --release` | verde |
| `cargo clippy --all-targets -- -D warnings` | verde |
| `cargo test --workspace` | 1.698 passati, 0 falliti, 8 ignorati |
| `cargo test -p aegis-core --test hygiene --release` | 1 passato (il difetto noto del 4.13 non si presenta più) |
| `npm test` in `extension/` | 344 passati, 0 falliti (dopo `npm ci`) |
| `npm run typecheck` in `extension/` | verde |

## Domande aperte (890–892)

**890 — V4, popup alla prima apertura (40,5–55,9 ms, soglia 50 ms).**
| opzione | cosa comporta |
|---|---|
| A | accettare: il valore è della demo, la riapertura è sotto i 37 ms e V4 era "da ricalibrare" |
| B | misurare il tempo vero shortcut → popup nell'eseguibile (prima prova a mano guidata) prima di decidere |
| C | aprire uno step di ottimizzazione della prima finestra (es. prerisaldare font/renderer) |
Raccomandazione: B, poi A se il valore vero è sotto i 50 ms.

**891 — V6, codice del sistema operativo fuori da `platform`.**
| opzione | cosa comporta |
|---|---|
| A | accettare e annotare in PLAN.md: il vincolo ammette già l'eseguibile; `nm-host` è un eseguibile a parte, i due blocchi winit stanno nella GUI e usano un'API di winit, `cfg(unix)` del core usa solo la std |
| B | spostare in `platform` la parte Windows di `nm-host` e un'API "finestra senza barra / icona" per la GUI |
Raccomandazione: A (B richiederebbe una nuova interfaccia in `ui-api` e lavoro con poco guadagno).

**892 — Confronto con KeePassXC (48,1 MB oggi contro 21,1 MB di riferimento).**
| opzione | cosa comporta |
|---|---|
| A | tenere 21,1 MB come soglia fissa dell'utente e non rimisurare |
| B | rimisurare KeePassXC con il protocollo della Fase 0 (db aperto, stato pulito) per aggiornare il riferimento |
Raccomandazione: A (Aegis è sotto entrambi i valori).
