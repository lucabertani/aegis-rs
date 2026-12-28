# Verifica finale V1–V8 e revisione di sicurezza su macOS (step M6.1)

Stato verificato: branch `macos` dopo `4efb6e2` + adeguamenti M5.9/A2/A3 (D152). Data: 2026-12-28. MacBook Pro M2 Max (Apple Silicon, Retina 2x), macOS 27.3, Rust 1.100.1.

Per la verifica Windows su `master` resta valido [`docs/verify-8.3.md`](verify-8.3.md) (i test Windows vanno rieseguiti sul PC prima del merge `macos` → `master`, Q21).

## Tabella riassuntiva V1–V8 (macOS)

| # | Vincolo | Misura | Soglia (macOS) | Esito |
|---|---------|--------|----------------|-------|
| V1 | RAM aperta, db aperto | 499 voci: 42,7 MiB; 5.000 voci: 46,4–47,0 MiB (senza db: 38,2–38,4 MiB) — misure `memcheck` di M1.4 con allocatore A5 e `MallocLargeCache=0` | ≤ 55 MiB (A8) | rispettato |
| V2 | RAM nella barra dei menu | Senza db: 19,7 MiB; 5.000 voci: 23,7 MiB (M1.4/M2.2, impronta fisica) | ≤ 30 MiB (A8) | rispettato |
| V3 | Nessuna webview | Nessun pacchetto webview/wry/tauri/electron/webkit/CEF nel `Cargo.lock` (solo `js-sys`/`wasm-bindgen`/`web-sys` indiretti per wasm, non compilati su macOS/Windows) | nessuna | rispettato |
| V4 | Velocità | Ricerca (release, Apple Silicon, 2026-12-28): peggiore 1,304 ms su 5.000 voci (`2 words`), 1,164 ms su 1 carattere, 0,199 ms su 500 voci, `Vault -> index` 2,13 ms (1,13 MiB); popup ~40 ms mediana (M2.4); avvio 233–384 ms (M1.4) | ricerca < 5 ms; popup < 50 ms | ricerca e popup rispettati; avvio macOS documentato in M1.4 |
| V5 | Rust | File tracciati fuori da `vendor/`: 302 `.rs`, 23 `.slint`, 81 `.ts` (estensione), 16 `.mjs`, 37 `.html`, 4 `.sh` | — | rispettato |
| V6 | Codice OS solo in `platform` | Eccezioni accettate (D133/891, C2): `crates/aegis` (avvio/ponte), `crates/nm-host` (pipe/socket), `crates/safari` (estensione Safari macOS), `crates/ui-slint` (`shell/appkit.rs` senza `unsafe` e due blocchi `cfg(windows)`), `crates/core` (`cfg(unix)` solo std) | — | rispettato con eccezioni documentate |
| V7 | Nessun plagio di KeePassXC | Nessun codice, asset o testo copiato; nessuna licenza GPL fuori da `vendor/i-slint-renderer-software/LICENSES/` (file di licenza standard di Slint) | — | rispettato |
| V8 | GUI intercambiabile | `dependency_graph`: 25/25 test verdi; `ui-slint` dipende solo da `aegis-ui-api`, `slint` e (solo macOS, C2) `objc2-app-kit`/`objc2-foundation` senza `unsafe` | — | rispettato |

## Gate automatici (2026-12-28)

| Comando | Esito |
|---|---|
| `cargo fmt` sulle 11 crate nostre (escluso `vendor/keepass`, D69) | pulito |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` (macOS) | verde, 0 avvisi |
| `cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings` (cross-check Windows) | verde, 0 avvisi |
| `cargo test --workspace --locked --exclude memcheck` | 1.882 passati, 0 falliti, 9 ignorati (eseguito fuori sandbox per `bridge.rs`) |
| `cargo test -p aegis-app -p aegis-ui-slint --locked` (dopo A2, A3, M5.9) | tutti verdi (inclusi i nuovi test su `⌘⌫` e i testi Touch ID / Apple Watch / password Mac) |
| `cargo test -p aegis-ui-null --test dependency_graph --locked` | 25 passati, 0 falliti |
| `cargo test -p aegis-core --test hygiene --release --locked` | 1 passato (`no_secret_left_in_memory_after_lock`) |
| `cargo test --release --locked -p aegis-core search::tests::report -- --ignored --nocapture` | 1 passato (5.000 voci peggiore 1,304 ms) |
| `npm --prefix extension test` | 427 passati, 0 falliti |
| `npm --prefix extension run typecheck` | verde |

## Revisione di sicurezza (socket Unix, Portachiavi, Safari)

### 1. Socket Unix (`crates/platform/src/mac/browserlink.rs`)
- **Permessi su disco:** cartella creata con `0o700`, file del socket portato subito a `0o600` (`listen`).
- **Autenticazione del peer:** a ogni `accept`, il server chiama `getpeereid` e confronta l'UID con `geteuid()`. Qualsiasi processo di un altro utente — incluso `root` — viene chiuso immediatamente prima che venga letto un solo byte.
- **Anti-DoS / stabilità:** massimo `MAX_CONNECTIONS = 16` client simultanei; `WRITE_TIMEOUT_MS = 3000` per evitare che un client bloccato fermi gli altri; pulizia dei buffer con `Zeroizing`/`zeroize`.
- **Anti-symlink / file preesistenti:** controlla con `symlink_metadata` che un file già presente sia davvero un socket non più ascoltato (`ConnectionRefused`) prima di rimuoverlo; se è un file regolare o un socket attivo, l'avvio rifiuta (`AlreadyInUse`) senza toccarlo.
- **Autenticazione applicativa:** un processo dello stesso utente non è fidato per il solo accesso al socket; il protocollo richiede la chiave di associazione approvata dall'utente (`docs/protocol.md` §7).

### 2. Custodia della chiave nel Portachiavi (`crates/platform/src/mac/keyprotect.rs`)
- **Generazione e cifratura:** chiave casuale a 64 byte (`STORED_LEN = 2 * KEY_LEN`) salvata come elemento `kSecClassGenericPassword` nel Portachiavi di login (`service = io.github.lucabertani.aegis`, `account = key custody`, o distinto per `--data-dir`). Metà cifra (AES-256-CBC con IV casuale per ogni blob), metà autentica (HMAC-SHA-256 Encrypt-then-MAC con separazione di dominio `DOMAIN = "Aegis key custody (Q10) v1"` e confronto in tempo costante `same_mac`).
- **Validazione prima dell'accesso al Portachiavi:** `unprotect` verifica header `AEGISMK1`, lunghezza e multipli di blocco prima di interrogare `SecItemCopyMatching`, evitando prompt spuri su file corrotti o estranei.
- **Nessuna sovrascrittura su rifiuto:** se il Portachiavi rifiuta o l'utente annulla, la chiave non viene mai rigenerata/sostituita.
- **Protezione in memoria:** la chiave caricata una volta per sessione viene tenuta protetta con `MacMemoryProtector` (chiave casuale di processo in pagine `mlock`, C4) e azzerata con `Wiped` al drop; `Debug` non espone alcun byte.
- **Rimozione:** `--uninstall` chiama `forget_custody_key` (`SecItemDelete`), rendendo illeggibili `key-custody.bin` e `browsers.bin`.

### 3. Estensione Safari (`crates/safari/src/main.rs`, `crates/platform/src/mac/safari.rs`, `crates/platform/src/mac/safariext.rs`, `crates/nm-host/src/exchange.rs`, `tools/package-macos.sh`)
- **Sandbox minima:** `AegisSafari.appex` gira nella App Sandbox con l'unica eccezione `(allow network-outbound (home-literal "/Library/Application Support/Aegis/nm.sock"))`. Non accede a file utente, database né rete esterna.
- **Inoltro cieco:** `Exchange` in `nm-host` inoltra i frame byte per byte tra Safari e `nm.sock` senza decifrarli né conservare chiavi, rispettando `MAX_FRAME_LEN` (1 MiB), `MAX_PORTS = 8`, `MAX_NAME = 64` e chiudendo automaticamente le porte inattive dopo 15 secondi (così uno script sospeso da Safari non lascia richieste/connessioni aperte).
- **Registrazione automatica sicura:** `MacSafariExtension::new` lancia `/usr/bin/pluginkit -a` (percorso assoluto fisso, nessun shell) solo se l'eseguibile è in una cartella `Applications` e non in una copia temporanea (*app translocation*).
- **Separazione della distribuzione:** `tools/dmg-macos.sh` rifiuta di impacchettare un'app che contiene `AegisSafari.appex`, così il certificato personale "Apple Development" non entra mai nel DMG pubblico.

## Cosa resta da verificare fuori dal Mac

- **Windows (Q21):** rieseguire la suite completa su Windows (`cargo test --workspace`, `cargo clippy`, `hygiene --release`, prova manuale di D149/D150/D151 e controllo del bug `Ctrl+1` sul popup) prima del merge `macos` → `master`.
- **GitHub Actions (M4.4–M4.5):** esportare il backup `.p12` di "Aegis Code Signing" (A6), configurare i segreti `MACOS_CERTIFICATE_P12` e `MACOS_CERTIFICATE_PASSWORD` su GitHub ed eseguire `build-macos.yml`.
