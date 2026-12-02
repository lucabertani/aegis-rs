# PLAN — Aegis

Password manager personale su archivio `.kdbx`: app desktop nativa in Rust + estensione per Firefox, Chrome ed Edge.

> **Questo file è il contesto di ripresa.** È diviso in tre file:
> - `PLAN.md` (questo): stato attuale, regole (vincoli, architettura, orchestrazione), step, domande aperte;
> - [`docs/plan/decisions.md`](docs/plan/decisions.md): decisioni prese (D1…), citate ovunque come "D84" o "D84/287" (decisione 84, domanda 287);
> - [`docs/plan/log.md`](docs/plan/log.md): storia di ogni step chiuso, delle risposte e delle prove a mano.
>
> Chi riprende il lavoro legge nell'ordine: *Stato attuale* → *Domande aperte* → primo step non completato → le decisioni che quello step cita (in `decisions.md`) → le righe del Log degli step collegati (in `log.md`, si cercano per numero di step).
> A ogni step concluso: stato nella tabella degli step, riga in `docs/plan/log.md`, *Stato attuale* aggiornato. Le risposte dell'utente diventano una riga nuova di `decisions.md`.

## Stato attuale

- **Fase corrente:** Fasi 4–7 in parallelo. Fasi 0–3 complete. Uniti a `main` il 2026-11-26: 4.11, 5.1, 4.5, 4.10, 4.6, 7.1, 5.3, 4.7, 6.1, 7.2 (rapporti dei subagent nel Log). Chiusi del tutto: 5.1, 5.3, 7.1, 7.2. Uniti il 2026-11-28 e chiusi: 5.2, 4.12, 5.5, 4.8, 5.4. Uniti ma da chiudere: 4.5, 4.6, 4.7, 4.10, 4.11 (prove con la tastiera dell'orchestratore), 6.1 (ping/pong da Firefox, ora possibile dopo il 5.4), 7.5 (prova sull'eseguibile vero). Prossimi: 4.13, 6.2.
- **Ripreso il 2026-11-28.** Domande 430–435 e 460–464 chiuse (D96): nuovi step 4.14 e 5.6; domanda 470 chiusa (D97). Uniti e chiusi: 6.2 (D98), 6.3 (D99), 6.4 (D100), 6.5 (D101; resta la 529, dopo la prova in un browser vero), 6.6 (D102), 6.7 (D104). 5.6 unito il 2026-11-29, domande 550–553 chiuse (D105), da chiudere con la prova in Chrome ed Edge veri. **4.13, 4.14, 1.14 e 5.7 uniti e chiusi il 2026-11-29.** 6.8 unito e chiuso (D108: step 6.10). 1.15 unito e chiuso (D109). 6.10 unito e chiuso (domande 620–624). **Ripreso il 2026-11-30:** domande 620–624 chiuse (D110), nuovo step 6.11, unito e chiuso (domande 640–642). 6.9 unito e chiuso (prove headless in Chrome ed Edge; domande 630–633). Domande 630–633 e 640–642 chiuse (D111): nuovi step 6.12 e 6.13, uniti e chiusi; domande 650 e 660–666 chiuse (D112): nuovi step 6.14 e 6.15. **Ripreso il 2026-12-02:** uniti 7.4, 6.14, 7.3, 8.2 (senza la firma Firefox) e 6.15; chiusi 6.14 e 6.15. **In pausa dal 2026-12-02 su richiesta dell'utente; nessuno step in corso, nessun worktree aperto** (resta forse su disco la cartella `.claude/worktrees/agent-a912770b5947719c2`, con DLL bloccate: da cancellare a mano). Alla ripresa: domande aperte 670–673, 680–684, 690–699, 700–702, 710–716 (la 700 riguarda la sicurezza, la 681 decide se le passkey funzionano con l'app in tray); poi 8.1 (pacchetto Windows: D29 da rivedere con l'utente, D96/463); firma Firefox dell'8.2 insieme all'utente; prove a mano con l'app vera in Chrome, Edge e Firefox (ping/pong del 6.1, passi 6.2–6.7, passkey 7.3/7.4 su webauthn.io con Windows Hello vero); prove con la tastiera dell'orchestratore. **Attenzione (5.4, D96/461):** un avvio di `aegis` senza `--data-dir` scrive in silenzio nel registro dell'utente la registrazione native messaging di Firefox.
- **Scelte di fondo:** GUI Slint 1.18.1 con renderer software (D33), crate `ui-slint`; KDBX con la copia nostra di `keepass` 0.17.0 in `vendor/keepass` (D36); `platform` usa solo la crate `windows` (D66); toolchain Rust 1.100.0; codice nostro sempre formattato con `cargo fmt`, `vendor/keepass` escluso (D69).
- **Memoria:** con 5.000 voci V1 rispettato dal 4.13 (memcheck dell'orchestratore su `main` (`d0c147b`): 16,0 MB aperta, 0,8 MB in tray, avvio 86 ms, eseguibile 17,2 MB; heap a segmenti col manifest di `crates/aegis`). Prima del 4.13: V2 con un db aperto risolto dal 4.8 (memcheck dell'orchestratore su `main` (`2be6e93`) a macchina scarica: 499 voci 17,3 MB aperta, **1,9 MB in tray**; senza db 12,5 MB aperta, 3,2 MB in tray; avvio 58 ms; eseguibile 17,0 MB). Con 5.000 voci la riapertura del popup dal db parcheggiato costa ~90 ms lato app (V4: domanda 430). Dal 4.11 in poi i subagent misurano circa 12,5 MB aperta senza db contro gli 8,3 MB del 4.4b, con la macchina carica; rimisurato dall'orchestratore il 2026-11-27 a macchina scarica su `main` (`7d6eeea`): **13,1 MB aperta, 3,9 MB in tray**, avvio 123 ms, eseguibile 16,0 MB. L'aumento è reale (dentro V1 e V2), causa non indagata.
- **Demo della GUI** (`cargo run --release -p aegis-ui-slint --example <nome>`): `gallery` (componenti, `docs/gui-4.1/`); `main_window_demo` (`-- --entries 5000 --light --italian --dialog --notice`, `docs/gui-4.2/`); `unlock_demo` (`-- --light --italian --create --busy --error --hello --key-file`, password `demo`, `docs/gui-4.3/`, `docs/gui-4.11/`); `editor_demo` (`-- --editor --new --light --italian --select --generator --code --left <n>`, `docs/gui-4.4a/`, `docs/gui-4.4b/`, `docs/gui-4.5/`); `settings_demo` (`docs/gui-4.6/`); `dbsettings_demo` (`-- --custody`, `docs/gui-4.10/`); `quick_demo` (`-- --stay --entries 200 --italian --light --locked --measure N`, `docs/gui-4.7/`).
- **Database sbloccato all'avvio senza digitare la password:** `cargo run --release -p aegis-app --example custody_seed` (4.8; argomenti nel sorgente); `memprobe` conta la memoria del modello, dell'indice e degli allegati.
- **Eseguibile vero:** `cargo run --release -p aegis -- --data-dir <cartella temporanea>`; sempre con `--data-dir` finché non si vuole creare la vera `%APPDATA%\Aegis`. Solo copie dei db di `testdata/` (password in `testdata/README.md`); il `Passwords.kdbx` reale non si tocca mai.
- **memcheck:** `cargo run --release -p memcheck -- run target/release/aegis.exe --label <nome> --header -- --data-dir <tmp>`; per misurare la tray scrivere prima in `<tmp>/settings.conf` la riga `minimize_to_tray = true` (spenta in partenza). Per avere un db sbloccato all'avvio si usa la custodia della chiave (un primo avvio con la password la scrive). `... -- attach --name KeePassXC.exe --no-scroll --no-minimize` misura in sola lettura.
- **Demo di `platform`** (`cargo run --release -p aegis-platform --example <nome>`): `tray_demo`, `hotkey_demo`, `clipboard_demo`, `autotype_demo`, `hello_demo`, `services_demo` (`-- pick-open`, `pick-save`, `url`). Tutte provate a mano dall'utente.
- **Prove a mano ancora da fare:** secondo avvio che porta in primo piano la finestra del primo, anche dalla tray (3.12); date nell'altra stagione (3.12); file chiave vero, Hello e finestre "scegli file" dai pulsanti della GUI (4.3, 4.4a); avviso del font su un PC senza "Segoe Fluent Icons" (4.9).
- **Prove con la tastiera dell'orchestratore, sull'eseguibile vero, da fare una alla volta:** freccette delle caselle numeriche fuori dal Tab e indicatore dello sblocco (4.11); codice TOTP col conto alla rovescia e sezione TOTP dell'editor (4.5); impostazioni, registrazione della shortcut (anche Ctrl+lettera), Informazioni (4.6); impostazioni del database su un db vero (4.10); popup dalla shortcut vera, auto-type nella finestra di prima e prima apertura entro 50 ms (4.7).
- **Da ricordare agli step futuri:** 4.6: la GUI rifiuta, mentre si registra la shortcut, i tasti senza codice fisso (D68/216). 4.10: su un database aperto dalla sola custodia o da Hello i cambi di master password, file chiave e cifratura sono rifiutati (D75/240): la GUI può disattivarli in anticipo.
- **Escluso:** variante `gpui-fast` (fork di un mese; ribaltabile dall'utente). Non più necessario il prototipo a due processi.

---

## 1. Vincoli non negoziabili

| # | Vincolo | Come viene verificato |
|---|---------|-----------------------|
| V1 | RAM a finestra aperta e db aperto ≤ **21,1 MB**, cioè il valore misurato per KeePassXC sulla macchina dell'utente (obiettivo iniziale: 20 MB) | `tools/memcheck`, a ogni step che tocca la UI |
| V2 | RAM ridotta a icona ≤ **5 MB** su Windows (su macOS sono accettati MB in più) | Idem |
| V3 | UI **100% nativa**, niente webview/Electron/Tauri | Nessuna dipendenza web nel `Cargo.lock` |
| V4 | **Velocità** prioritaria | Budget: avvio a freddo < 150 ms, popup di ricerca visibile < 50 ms dalla shortcut, ricerca < 5 ms per tasto. Da ricalibrare sui numeri della Fase 0 |
| V5 | Rust | — |
| V6 | Windows prima, macOS dopo, **con la stessa UI** | Core e UI indipendenti dall'OS; codice specifico solo in `platform` |
| V7 | Nessun plagio di KeePassXC | Nessun codice, asset, icona o testo copiato; solo ispirazione sulle interazioni |
| V8 | **GUI completamente slegata e intercambiabile** | Vedi §2.1; verificato da test automatici |

**Metrica RAM ufficiale:** colonna "Memoria" di Gestione attività = working set privato. Il picco di circa un secondo allo sblocco del db (Argon2) è accettato e non conta.

Fuori scope: YubiKey/hardware key, agente SSH, e ogni funzione di KeePassXC non richiesta.

### Rischi

- **R1 — Il working set privato non è un valore stabile.** Windows lo riduce quando un processo è inattivo. KeePassXC a 21,1 MB aveva 94,6 MB allocati. Per questo memcheck misura con un protocollo fisso (§Fase 0) e rimisura KeePassXC con lo stesso protocollo, così il confronto è alla pari.
- **R2 — 5 MB a icona con un framework grafico.** Non è detto che un framework restituisca la memoria quando la finestra viene distrutta. La Fase 0 lo misura per ogni candidato. Se nessuno ci arriva, l'alternativa da sottoporre all'utente è separare un processo residente minuscolo (db, tray, shortcut, ponte browser) dal processo della finestra, avviato su richiesta.
- **R3 — Passkey via estensione** funziona sostituendo `navigator.credentials` nella pagina. È la tecnica comune dei password manager, ma alcuni siti che pretendono un autenticatore specifico possono rifiutarla.
- **R4 — Avvio già sbloccato senza richieste (D10).** Chiunque usi la sessione Windows dell'utente già sbloccata ha accesso al db. Scelta consapevole dell'utente.

---

## 2. Architettura

```
aegis/
├─ crates/
│  ├─ core/        # kdbx, modello, CRUD, TOTP, ricerca, passkey (crypto WebAuthn). Nessun codice OS o UI
│  ├─ ipc/         # protocollo app <-> estensione
│  ├─ platform/    # trait + impl per OS: tray, shortcut globale, autostart, auto-type, appunti,
│  │               #   custodia chiave, Windows Hello. Indipendente dal framework grafico
│  ├─ app/         # logica applicativa senza UI: stato, comandi, impostazioni, blocco automatico, traduzioni
│  ├─ ui-api/      # CONTRATTO tra app e GUI (vedi 2.1)
│  ├─ ui-slint/    # implementazione GUI: Slint 1.18.1, renderer software (sostituibile)
│  ├─ ui-null/     # implementazione GUI finta, senza finestre, usata dai test
│  ├─ aegis/       # eseguibile: collega app + platform + una ui-*
│  └─ nm-host/     # eseguibile minuscolo: ponte native messaging (stdio) <-> app (named pipe)
├─ extension/      # estensione Manifest V3, sorgente unico per Firefox / Chrome / Edge
├─ spikes/         # prototipi usa-e-getta della Fase 0
├─ tools/memcheck/ # misura RAM e tempi, usato come gate
├─ docs/
└─ PLAN.md
```

### 2.1 GUI intercambiabile (V8)

- `ui-api` definisce **tutto** ciò che passa tra logica e interfaccia: strutture di stato da mostrare (lista entry, dettaglio, risultati di ricerca, impostazioni, dialoghi) e azioni che la UI può inviare (seleziona, modifica, copia, digita, cerca…). Solo dati semplici, nessun tipo del framework grafico.
- Una crate `ui-*` dipende **solo** da `ui-api` e dal proprio framework. Non vede `core`, `platform`, `ipc`. Non contiene logica: disegna lo stato e inoltra le azioni.
- Tray, shortcut globale, auto-type e appunti stanno in `platform`, non nella GUI: cambiare framework non li tocca.
- La scelta della GUI è una feature di compilazione dell'eseguibile `aegis`. Sostituire la GUI = scrivere una nuova crate `ui-*`, nient'altro.
- **Verifica automatica:** (1) un test controlla il grafo delle dipendenze e fallisce se una `ui-*` importa altro; (2) tutta la logica applicativa è testata attraverso `ui-null`, quindi funziona per costruzione senza alcun framework.

### 2.2 Dialogo app ↔ estensione

Native Messaging standard dei browser. Il browser avvia `nm-host`, che inoltra i messaggi all'app via named pipe locale. Nessuna porta di rete. Ogni browser viene approvato una volta nell'app; poi nessuna conferma per sito (D24).

### 2.3 Librerie candidate

`keepass` (KDBX 4), RustCrypto (`argon2`, `aes`, `chacha20`, `hmac`, `sha1`/`sha2`, `p256`), `zeroize`, `windows`, `ciborium`, `serde`. Uso approvato (D26); se lo spike 0.7 mostra che `keepass` consuma troppo, si torna a chiedere all'utente.

---

## 3. Orchestrazione

- **Orchestratore:** Fable 5.2 (sessione principale). Non scrive codice di feature: scompone, lancia i subagent, revisiona il diff, esegue i gate, aggiorna PLAN.md e i file in `docs/plan/`.
- **Esecutori:** un subagent per step, col modello in tabella (assegnazione approvata, D31).
  - `haiku` — boilerplate, scaffolding, configurazioni
  - `sonnet` — default per implementazione e ricerca
  - `opus` — step dove un errore compromette segreti o integrità del db
- **Parallelo (D90, D91):** lo sviluppo va sempre in parallelo quando gli step non dipendono uno dall'altro, **al massimo 2 subagent alla volta** (D93, sostituisce i 4 di D92), ognuno in un worktree git, con un intervallo di numeri riservato alle sue domande. Solo le verifiche grafiche con input simulato (tastiera, primo piano) si fanno una alla volta, dall'orchestratore, dopo l'unione.
- **Regole per ogni step:**
  1. Il subagent riceve: obiettivo, file toccabili, criteri di accettazione, vincoli V1–V8, decisioni pertinenti.
  2. Gate di chiusura: `cargo fmt` sulle crate nostre (D69; mai `--all`, che toccherebbe `vendor/keepass`), `cargo build --release`, `cargo clippy -- -D warnings`, `cargo test`, `cargo test -p aegis-core --test hygiene --release` (D106), più `memcheck` per gli step con UI.
  3. Se `memcheck` sfora V1/V2 lo step non è chiuso.
  4. A step chiuso: stato `✅` in tabella, riga in `docs/plan/log.md` (data, step, cosa è stato fatto, numeri RAM/tempi, deviazioni), *Stato attuale* aggiornato.
  5. Un dubbio emerso durante uno step diventa una nuova domanda numerata in *Domande aperte*, mai una scelta autonoma. Quando l'utente risponde, la risposta diventa una riga di `docs/plan/decisions.md` e la domanda esce dalla tabella.
- **Il `Passwords.kdbx` reale non viene mai toccato:** solo db generati apposta in `testdata/`.

Legenda stato: `⬜` da fare · `🔄` in corso · `✅` fatto · `⛔` bloccato

---

## 4. Step

### Fase 0 — Scelta della GUI su misure reali (gate dell'intero progetto)

Obiettivo: trovare il framework con **la grafica migliore tra quelli che stanno entro V1**, misurando e non stimando. Nessun framework viene adottato prima della decisione dell'utente allo step 0.6.

**Protocollo di misura (uguale per tutti, KeePassXC incluso):** build release; working set privato, working set totale e memoria allocata rilevati (a) 5 s dopo l'avvio, (b) dopo 30 s di inattività a finestra aperta, (c) subito dopo uno scorrimento automatico della lista, (d) dopo 30 s ridotto a icona. Più tempo di avvio a freddo e dimensione dell'eseguibile. Valore che conta per V1: il peggiore tra (a), (b), (c). Per V2: (d).

**Schermata di prova (uguale per tutti):** tema scuro; albero gruppi a sinistra, lista virtuale di 2.000 entry finte al centro, pannello dettagli a destra, barra con campo di ricerca e pulsanti con icone; riduzione a icona nella tray con rilascio della UI.

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 0.1 | `git init`, workspace Cargo, struttura cartelle, profilo release, lint | haiku | — | Build vuota verde | ✅ |
| 0.2 | **Ricerca GUI** (subagent con accesso web): rosa di 3–4 candidati, **GPUI e Slint obbligatori**, più eventuali altri validi (es. iced, egui, Freya, Makepad). Per ciascuno: renderer disponibili (GPU/software), supporto Windows e macOS, tema scuro, lista virtuale, IME e accessibilità, licenza, maturità, possibilità di rilasciare la UI in tray | sonnet | — | `docs/gui-research.md` con fonti; nessun codice | ✅ |
| 0.3 | `tools/memcheck`: applica il protocollo di misura a un eseguibile qualsiasi, produce una tabella | sonnet | 0.1 | Provato su KeePassXC in esecuzione (sola lettura) | ✅ |
| 0.4 | **Prototipi**: la schermata di prova in ogni candidato, in `spikes/gui-<nome>/`. Un subagent per candidato, in parallelo; per i framework con più renderer, una variante per renderer | sonnet ×3 | 0.2 | Ogni prototipo compila, si avvia, va in tray e torna | ✅ |
| 0.5 | **Misura e confronto**: memcheck su tutti i prototipi e su KeePassXC, screenshot di ognuno | sonnet | 0.3, 0.4 | `docs/gui-spike.md`: tabella numeri + screenshot + licenze + note sulla facilità di sviluppo | ✅ |
| 0.6 | **Decisione dell'utente**: l'orchestratore presenta una tabella di riepilogo (numeri, screenshot, pro e contro) e **si ferma**. Il framework lo sceglie l'utente, non l'orchestratore; nessuno step successivo parte prima della sua scelta. Se nessuno rispetta V2 si discute R2 | — | 0.5 | Scelta scritta in *Decisioni prese* | ✅ |
| 0.7 | **Spike KDBX**: apertura/salvataggio di db di test, RAM a regime e di picco, tempo di sblocco | sonnet | 0.1, D26 | Round-trip senza perdita di dati; numeri nel Log | ✅ |

### Fase 1 — Core (`crates/core`)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 1.0 | Copia di `keepass` 0.17.0 in `vendor/keepass` (MIT, licenza e provenienza conservate) e correzioni (D36): azzeramento dei buffer intermedi con segreti, back-reference degli allegati ricostruite all'apertura, ordine della cronologia, tolleranza e conservazione degli elementi sconosciuti, scrittura dei file 4.0 come 4.1 esplicita, via `totp`/`url` | opus | 0.7, D36 | Test della libreria verdi + test nuovi per ogni correzione; round-trip su tutti i db di `testdata/` | ✅ |
| 1.1 | Apertura KDBX 4 con password e/o key file; modello in memoria compatto; segreti azzerati al rilascio | opus | 1.0 | Test su db con KDF e cifrari diversi | ✅ |
| 1.2 | Salvataggio atomico (file temporaneo + rename); rilevamento modifica esterna del file | opus | 1.1 | Interruzione a metà scrittura: db mai corrotto | ✅ |
| 1.3 | Creazione db nuovo; cambio master password / key file; modifica impostazioni di cifratura | opus | 1.2 | File risultante apribile da KeePassXC | ✅ |
| 1.4 | CRUD entry e gruppi; cestino; cronologia modifiche | sonnet | 1.1 | Test unitari | ✅ |
| 1.5 | Campi personalizzati, tag, scadenza, note, icone standard e personalizzate; ordine stabile nel file (D41) | sonnet | 1.4 | Compatibilità verificata con KeePassXC | ✅ |
| 1.6 | Allegati, caricati in memoria solo su richiesta | sonnet | 1.4 | RAM a regime invariata con db pieno di allegati | ✅ allegati tenuti in RAM per decisione dell'utente (D54) |
| 1.7 | TOTP: RFC 6238, `otpauth://`, SHA1/256/512, 6–8 cifre, periodo variabile; stesso formato di KeePassXC | sonnet | 1.4 | Vettori RFC; codici identici a KeePassXC | ✅ |
| 1.8 | Indice di ricerca in memoria con ranking | sonnet | 1.4 | < 5 ms su 5.000 entry | ✅ (due limiti da chiudere con l'1.5) |
| 1.9 | Generatore di password | haiku | — | Test | ✅ |
| 1.10 | Corrispondenza URL → entry per l'estensione (regola da D20) | sonnet | 1.4, D20 | Test su sottodomini, porte, percorsi | ✅ |
| 1.11 | Adeguamenti decisi con D43–D46: collegamento simbolico risolto prima di salvare; TOTP letto come KeePassXC; tetto 4 GiB alla memoria di Argon2; "Generator" a ogni salvataggio; nome della radice come parametro; errore "il file esiste già"; controllo del codice dei key file | sonnet | 1.4 | Test per ogni punto | ✅ |
| 1.12 | Adeguamenti decisi con D48–D56: nome del cestino passato dall'app (`CreateOptions` o equivalente); entry `http` proposta su pagina `https` (D50); TOTP Steam senza `digits` = 6 caratteri (D51); memoria Argon2 oltre 4 GiB accettata se è quella già nel file; key file XML 2.0 malformati rifiutati come KeePassXC (`FileKey::loadXml`); tetto di 256 KB alle icone personalizzate; campi TOTP rifiutati dalle funzioni dei campi personalizzati con errore dedicato | sonnet | 1.5, 1.7, 1.10 | Test per ogni punto; `keepassxc-cli` dove pertinente | ✅ |
| 1.13 | Adeguamenti decisi con D57: key file XML senza versione o con versione sconosciuta e file troncati dopo `</Data>` trattati come KeePassXC (`FileKey::loadXml`); nome vuoto (o di soli spazi) rifiutato per cestino e radice | sonnet | 1.12 | Test per ogni punto; confronto con `keepassxc-cli` sui key file | ✅ |
| 1.14 | Adeguamento deciso con D106: dopo il calcolo di un codice TOTP la chiave decodificata non resta in memoria nemmeno in release (test `hygiene`, riga "1.7: code computed"); `hygiene` in release aggiunto ai gate | opus | 1.7 | `cargo test -p aegis-core --test hygiene --release` verde | ✅ (unito il 2026-11-29; residuo vero sullo stack dal `get_der_key` di `hmac`, azzerato dopo ogni codice; domande 560–561 chiuse, D107) |
| 1.15 | Adeguamenti decisi con D107: test `hygiene` esteso alla firma delle passkey (`passkey_key`, firma P-256: scalari, nonce) anche in release, con lo stesso azzeramento dello stack dell'1.14 se serve (560); azzeramento dello stack in un modulo `crates/core/src/secure.rs` condiviso da `core` (561) | opus | 1.14, 7.1 | `hygiene` in release verde con la firma passkey | ✅ (unito il 2026-11-29; residuo vero: copie del `SigningKey` a ogni move, chiave ora in un `Box`; nonce mai trovato; domande 590–591 chiuse, D109) |

### Fase 2 — Logica applicativa e contratto GUI (`crates/app`, `ui-api`, `ui-null`)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 2.1 | `ui-api`: stato e azioni per finestra principale, sblocco, editor, popup di ricerca, impostazioni, dialoghi | opus | 0.6, 1.4 | Revisione dell'orchestratore; nessun tipo di framework | ✅ |
| 2.2 | `app`: macchina a stati (bloccato / sbloccato / in tray), comandi, coda di salvataggio | sonnet | 2.1 | Testato via `ui-null` | ✅ |
| 2.3 | `ui-null` + test del grafo delle dipendenze (V8) | sonnet | 2.1 | Il test fallisce se una `ui-*` importa `core`/`platform` | ✅ |
| 2.4 | Impostazioni persistenti: avvio con Windows, avvio a icona, X riduce a icona, minimizza in tray, shortcut, tempi; voce "salvataggio automatico", spenta in partenza (D60/152); lingua iniziale = lingua del sistema, inglese come ripiego (D60/153); file in `%APPDATA%\Aegis\`, testo `chiave = valore` senza dipendenze nuove, con i percorsi dell'ultimo db e del suo key file (D61/168–170) | haiku (eseguito da sonnet) | 2.2 | Test | ✅ |
| 2.5 | Traduzioni italiano / inglese, cambio lingua dalle impostazioni | haiku | 2.2 | Nessuna stringa visibile fuori dal catalogo | ✅ |
| 2.6 | Blocco automatico per inattività: configurabile, default 15 min, max 999 (resto da D11) | sonnet | 2.2, D11 | Test con orologio simulato | ✅ |
| 2.7 | File modificato su disco: ricarica automatica se non ci sono modifiche locali, altrimenti chiede | sonnet | 2.2, 1.2 | Test | ✅ |
| 2.8 | Adeguamenti decisi con D60: dopo "Elimina" la selezione viene tolta (157); i messaggi di stato spariscono da soli dopo 5–8 secondi (158); corretto il commento di `ui-api` su "Applica" nelle impostazioni del db (154) | sonnet | 2.7 | Test per ogni punto | ✅ |
| 2.9 | Adeguamenti decisi con D61: shortcut globale e uso del popup contano come attività (172); al blocco automatico la bozza dell'editor o delle impostazioni del db viene applicata e salvata, scartata con avviso solo se non valida (174); l'avviso "bloccato, modifiche perse" resta fino alla prima azione dell'utente (176) | sonnet | 2.6 | Test per ogni punto | ✅ |
| 2.10 | Adeguamenti decisi con D62: al blocco automatico i cambi di master key e di cifratura rimasti nella bozza delle impostazioni del db non vengono mai applicati, ma scartati con avviso; le altre impostazioni sì (183). Al blocco manuale una bozza modificata delle impostazioni del db fa comparire la stessa domanda dell'editor (181) | sonnet | 2.9, 2.4 | Test per ogni punto | ✅ |
| 2.11 | Adeguamenti decisi con D63: accendendo "salva automaticamente" le modifiche in sospeso vengono salvate subito (185); prima di riscrivere un file delle impostazioni danneggiato o illeggibile se ne conserva una copia `settings.conf.bad` (187) | sonnet | 2.4, 2.5 | Test per ogni punto | ✅ |
| 2.12 | Adeguamenti ai testi decisi con D64: nomi dei tasti tradotti in italiano (191); "Salva ed esci" / "Scarta ed esci" (192); messaggi tradotti per "key file illeggibile" e "operazione rifiutata" al posto del dettaglio tecnico inglese (193) | sonnet | 2.11 | Test per ogni punto | ✅ |
| 2.13 | Adeguamento deciso con D65/203: messaggi dedicati, in italiano e in inglese, per "file chiave non trovato" e "accesso al file chiave negato"; frase generica per gli altri casi | sonnet | 2.12 | Test per ogni punto | ✅ |

### Fase 3 — Servizi di sistema Windows (`crates/platform`)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 3.1 | Icona nella tray con menu; avvio con Windows | sonnet | 2.2 | — | ✅ (provato a mano dall'utente con `tray_demo` il 2026-11-14: funziona; due icone chieste, D72) |
| 3.2 | Shortcut globale configurabile (default `Ctrl+Shift+Spazio`) | sonnet | 2.2 | — | ✅ (provato a mano dall'utente con `hotkey_demo` il 2026-11-14: funziona) |
| 3.3 | Auto-type nella finestra che aveva il focus prima del popup | sonnet | 3.2 | Prova su browser, terminale, app native | ✅ (provato a mano dall'utente con `autotype_demo` il 2026-11-14: funziona) |
| 3.4 | Appunti: copia esclusa dalla cronologia di Windows, cancellazione automatica (tempo da D17) | sonnet | 2.2, D17 | — | ✅ (provato a mano dall'utente con `clipboard_demo` il 2026-11-14: funziona) |
| 3.5 | Custodia della chiave del db legata all'account Windows; avvio già sbloccato senza richieste (D10) | opus | 2.2 | Chiave mai in chiaro su disco; disattivabile; ripiego su master password | ✅ (3.5a + 3.5b; avvio vero da provare quando l'eseguibile sarà collegato, Fase 4) |
| 3.6 | Windows Hello come conferma, dove richiesto (D11, D25) | opus | 3.5, D11, D25 | — | ✅ (richiesta vera di Hello mai mostrata: da provare a mano con `hello_demo`) |
| 3.9 | Custodia: l'avviso per i database con file chiave, dovuto ma non ancora mostrato, è ricordato nel file delle impostazioni (D76/243) | sonnet | 3.5 | — | ✅ |
| 3.8 | Due icone della tray diverse da bloccato e da sbloccato (D72, D73: blu da sbloccato, grigio da bloccato) | sonnet | 3.1 | — | ✅ (visto a mano dall'utente con `tray_demo` il 2026-11-14: va bene) |
| 3.10 | Servizi di sistema mancanti per collegare l'eseguibile: cartella delle impostazioni (`%APPDATA%\Aegis`), lingua del sistema, finestre "scegli file" native (D58/140, D66), apertura degli URL nel browser, avvisi di blocco schermo e sospensione (D11) | sonnet | 3.1 | Test; demo per la prova a mano | ✅ (finestre vere, browser, blocco e sospensione veri: da provare a mano con `services_demo`) |
| 3.11 | Adeguamenti decisi con D79: titoli e nomi dei filtri delle finestre "scegli file" passati dall'app e tradotti (258); avviso all'utente se gli avvisi di blocco schermo non sono disponibili (260); ora locale al posto di UTC nelle date (lacuna trovata nel 4.0: manca in `platform` lo scarto dall'ora UTC); memcheck chiude solo la finestra principale | sonnet | 3.10, 4.0 | Test per ogni punto | ✅ |
| 3.12 | Adeguamenti decisi con D80: istanza unica, il secondo avvio porta avanti la finestra del primo (266); errore all'avvio in una finestra di messaggio (267); avvisi "che restano" tolti solo dai comandi veri (269); testo dell'avviso di sessione completato (270); date con lo scarto del loro giorno (271) | sonnet | 3.11, 4.1 | Test per ogni punto | ✅ (finestra di errore vista dall'utente il 2026-11-16; da provare a mano: secondo avvio) |
| 3.7 | All'avvio "avvia con Windows" segue il registro: l'impostazione mostrata viene corretta in silenzio (D68/211) | sonnet | 3.1 | — | ✅ |

### Fase 4 — GUI (`crates/ui-slint`: Slint 1.18.1, renderer software)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 4.0 | Crate `ui-slint` vuota (finestra senza contenuto, rilascio in tray) ed eseguibile `aegis` collegato ad `app` + `platform` + GUI: tray, shortcut, avvio con Windows, appunti, auto-type, custodia, Hello (D78/252); accessibilità spenta (D78/257) | sonnet | 3.10, 2.3 | memcheck V1 e V2; test V8 verde | ✅ (7,2–10,8 MB aperta, 2,6 MB in tray; provato a mano dall'utente il 2026-11-15 con l'eseguibile del 3.11: "funziona") |
| 4.1 | Tema scuro e chiaro, componenti di base, icone (D78/253–256) | sonnet | 4.0 | memcheck V1 | ✅ (galleria guardata dall'utente: D81) |
| 4.2 | Finestra principale: gruppi / lista / dettagli, tutto navigabile da tastiera; controllo del file al ritorno in primo piano (D79/262); dialoghi dentro la finestra (D81/277) | sonnet | 4.1, 3.12, 4.9 | memcheck V1 | ✅ (8,0 MB aperta senza db, 2,8 MB in tray; 11,3 MB con 5.000 entry finte nella demo; da provare a mano con `main_window_demo`; su un db vero solo dopo il 4.3; domande 285–289) |
| 4.3 | Schermata di sblocco, apertura e creazione db, impostazioni di cifratura (modulo "nuovo database" con cifratura sotto "Impostazioni avanzate", componente di cifratura riusabile: D85) | sonnet | 4.1, 1.3, 3.11 | memcheck V1 su un db vero sbloccato | ✅ (12,3 MB aperta senza db, 3,1 MB in tray; 17,0 MB aperta con 499 voci; V2 con db aperto rimandato al 4.8, D86/294) |
| 4.4a | Editor entry, prima parte (D87/300): campi standard e personalizzati, note, tag, scadenza, icone standard e personalizzate (feature `image-default-formats` di Slint misurata, D87/297; PNG salvati come sono, D87/298); `Invio` su una entry apre l'editor (D84/287); tastiera dell'elenco a discesa (limite del 4.1); radice senza nome mostrata col nome del db o del file (D86/296) | sonnet | 4.2 | memcheck V1; costo della feature immagini dichiarato | ✅ (13,0 MB aperta senza db, 3,7 MB in tray; 17,3 MB aperta con 499 voci; feature immagini +0,1 MB di RAM, +1,2 MB di eseguibile, +47 crate: domanda 301) |
| 4.4b | Editor entry, seconda parte (D87/300): allegati, cronologia, generatore; tolta la feature `image-default-formats` di Slint, con le icone PNG personalizzate ancora visibili (D88/301) | sonnet | 4.4a | memcheck V1 | ✅ (8,3 MB aperta senza db, 3,0 MB in tray; 13,0 MB aperta con 499 voci; −47 crate; provato sull'eseguibile vero, due difetti trovati e corretti; domande 305–307) |
| 4.5 | TOTP: codice con conto alla rovescia, aggiunta, rimozione | sonnet | 4.4b, 1.7 | — | 🔄 unito il 2026-11-26; da chiudere: memcheck e prove con la tastiera |
| 4.6 | Finestra impostazioni e schermata Informazioni con "About Slint" (D34) | sonnet | 4.1, 2.4 | — | 🔄 unito il 2026-11-26; da chiudere: memcheck e prove con la tastiera |
| 4.7 | **Popup di ricerca rapida**. `Invio` non fa nulla. `Ctrl+1` digita username, `Ctrl+Shift+1` lo copia; `Ctrl+2` / `Ctrl+Shift+2` password; `Ctrl+3` / `Ctrl+Shift+3` TOTP. Scorciatoie sempre visibili nel popup | sonnet | 4.1, 3.2, 3.3 | Popup entro il budget V4 | 🔄 unito il 2026-11-26 (demo: 19–29 ms alle riaperture, 43 ms alla prima, una volta 392 ms); da chiudere: shortcut vera, auto-type, prima apertura nell'eseguibile |
| 4.8 | Modalità tray a basso consumo: UI rilasciata, memoria restituita; **V2 anche con un database aperto** (7,7 MB in tray con 499 voci al 4.3: prima misurare dove va la memoria, D86/294) | opus | 4.2, 3.1 | memcheck V2 | ✅ (opzioni B e A di D94/370; 1,9 MB in tray con 499 voci, 0,3 MB con 5.000; riapertura ~15 ms con 499 voci, ~90 ms con 5.000; domande 430–435) |
| 4.9 | Adeguamenti decisi con D81, da fare prima del 4.2: avviso all'avvio quando manca il font "Segoe Fluent Icons" (272); bordo dei campi di testo con contrasto di almeno 3 a 1 in entrambi i temi (275); un `--data-dir` esplicito è un'istanza a parte (D82/278) | sonnet | 4.1, 3.12 | Test per ogni punto; memcheck V1; galleria aggiornata | ✅ (7,3 MB aperta, 2,6 MB in tray; avviso del font mai visto dal vero: questo PC ha il font) |
| 4.11 | Adeguamenti decisi con D90: il generatore riceve la password proposta solo quando viene chiesta (305); loader dello sblocco più evidente, indicatore che gira nel pulsante "Sblocca" e barra più spessa (306); freccette delle caselle numeriche fuori dal giro del Tab (307) | sonnet | 4.4b | Test per ogni punto; memcheck V1 | 🔄 unito il 2026-11-26; da chiudere: memcheck e prove con la tastiera |
| 4.10 | Finestra "impostazioni del database": nome, descrizione, cestino, cronologia, master password, file chiave, cifratura (D13, D85/292), riusando il componente di cifratura del 4.3 | sonnet | 4.3 | memcheck V1 | 🔄 unito il 2026-11-26; da chiudere: memcheck e prove su un db vero |
| 4.12 | Adeguamento deciso con D94/330: campo `credentials_locked` in `DatabaseSettings` di `ui-api`; con un db aperto dalla sola custodia o da Hello la GUI disattiva in anticipo master password, file chiave e cifratura | sonnet | 4.10 | Test; memcheck V1 | ✅ (12,5 MB aperta senza db) |
| 4.13 | V1 con 5.000 voci (23,7–27,7 MB aperta, D94/372): misura e riduzione partendo dal modello del core in `vendor/keepass` e dalla memoria lasciata dall'apertura | opus | 4.8 | memcheck V1 con 5.000 voci | ✅ (unito il 2026-11-29; 16,0 MB aperta con 5.000 voci, 0,8 MB in tray; 11,9 MB con 499 voci; nessuna domanda) |
| 4.14 | Adeguamenti decisi con D96: con bozze aperte o modifiche non salvate, in tray si riduce comunque la memoria (opzione A di D94/370) senza parcheggiare (431); dopo una richiesta del browser col db parcheggiato il modello resta in memoria per 30 s prima di riparcheggiare (433) | sonnet | 4.13, 5.2 | Test per ogni punto; memcheck V2 | ✅ (unito il 2026-11-29; 1,7 MB in tray con 499 e con 5.000 voci; 431 e 433 coperti solo dai test con l'orologio simulato) |

### Fase 5 — Ponte app ↔ browser

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 5.1 | Protocollo `ipc`: messaggi, versioni, associazione del browser, cifratura della sessione | opus | 1.10 | `docs/protocol.md` + test | ✅ (39 test; domande 340–341) |
| 5.2 | Server named pipe nell'app, attivo anche in tray | sonnet | 5.1, 2.2 | memcheck V2 con client connesso | ✅ (3,2 MB in tray con un client collegato; unito il 2026-11-28) |
| 5.3 | `nm-host`: ponte stdio ↔ pipe | sonnet | 5.1 | Eseguibile < 300 KB | ✅ (178 KB; domande 390–391) |
| 5.4 | Registrazione native messaging per Firefox, Chrome, Edge + approvazione del browser nell'app | sonnet | 5.2, 5.3 | — | ✅ (solo Firefox registrato finché Chrome/Edge non hanno un id fisso; allineamento a ogni avvio dell'istanza di default; da provare a mano: ping/pong da Firefox; domande 460–464) |
| 5.5 | Adeguamento deciso con D94/390: `nm-host` con l'app spenta risponde col codice apposito `app_unavailable` (protocollo, `docs/protocol.md`, estensione) | sonnet | 5.3, 6.1 | Test | ✅ (nm-host 181 KB; ritenta la pipe a ogni messaggio; D95) |
| 5.7 | Adeguamenti decisi con D102: richiesta `check_password` nel protocollo (`ipc`, `docs/protocol.md`, app), confronto fatto dall'app senza far uscire la password salvata (531); l'estensione la usa al posto di `get_credentials` nelle proposte del 6.6; messaggio "app spenta" una volta per sessione del browser (536); etichetta "2FA" accanto alle voci con TOTP nel popup (D104/548) | opus | 6.6, 5.2 | Test | ✅ (unito il 2026-11-29; risposta `password_checked` con `same`; 184 test dell'estensione; da provare in un browser vero; domande 580–582 chiuse, D107) |
| 5.6 | Id fisso per Chrome ed Edge (D96/460): chiave pubblica `key` nel manifest Chrome/Edge, id ricavato dalla chiave, registrazione del native host anche per Chrome ed Edge | sonnet | 5.4, D97, D103 | Test; id calcolato uguale a quello mostrato dal browser | 🔄 unito il 2026-11-29 (id `ljjmblabdfpibdlpgpkpekhpckaceede`; domande 550–553 chiuse, D105); da chiudere: prova in Chrome ed Edge veri |

### Fase 6 — Estensione (`extension/`) — priorità Firefox, poi Chrome ed Edge

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 6.1 | Scaffolding Manifest V3, build, connessione al native host | haiku | 5.3, D32 | Ping/pong con l'app da Firefox | 🔄 unito il 2026-11-26 (eseguito da sonnet; 28 test con gli stessi byte di `ipc`); ping/pong da Firefox dopo 5.2 e 5.4; domande 410–411 |
| 6.2 | Rilevamento campi username/password: pagine dinamiche, iframe, login in due passaggi | sonnet | 6.1 | Suite di pagine di prova locali | ✅ (49 test; non provato in un browser vero; D98) |
| 6.3 | Iconcina nel campo + menu a tendina; con una sola corrispondenza compila direttamente | sonnet | 6.2 | UI isolata dalla pagina | ✅ (81 test; D99; prova in un browser vero insieme al ping/pong del 6.1) |
| 6.4 | Compilazione compatibile con React / Vue / Angular | sonnet | 6.3 | Pagine di prova | ✅ (96 test; D100; prova in un browser vero insieme al ping/pong del 6.1) |
| 6.5 | Popup dell'estensione: stato connessione, db bloccato (comportamento da D23), entry del sito; con `app_unavailable` decidere se ritentare mentre il popup è aperto (D95/450); comando configurabile `commands` per aprire il menu (D99/501); voce del primo passo in `storage.session` (D99/505) | sonnet | 6.1, D23 | — | ✅ (121 test; D101; prova in un browser vero insieme al ping/pong del 6.1, poi domanda 529) |
| 6.6 | Proposta di salvataggio di nuove credenziali e di aggiornamento della password cambiata | sonnet | 6.4 | — | ✅ (151 test; D102; prova in un browser vero insieme al ping/pong del 6.1; da adeguare a D102/536 e al 5.7) |
| 6.7 | Compilazione del TOTP nei campi del secondo fattore | sonnet | 6.4 | — | ✅ (177 test; D104; prova in un browser vero insieme al ping/pong del 6.1) |
| 6.8 | Revisione di sicurezza: phishing per dominio, iframe di altra origine, permessi minimi | opus | 6.6 | Report + correzioni | ✅ (unito il 2026-11-29; `docs/security-review-6.8.md`; corretti S1 clickjacking e S4 `aegis.ping`; 200 test; da provare in un browser vero; domande 610–615 chiuse, D108) |
| 6.9 | Verifica completa su Chrome ed Edge; prova del menu nel top layer con la Popover API e di `IntersectionObserver` v2 (D108/611) | sonnet | 6.8 | Stesse pagine di prova | ✅ (unito il 2026-11-30; Chrome 158 ed Edge 158 headless, 91 verifiche ciascuno, `npm run browser-check`; `docs/browser-check-6.9.md`; app e native messaging veri non provati; domande 630–633 chiuse, D111) |
| 6.10 | Adeguamenti decisi con D108: menu al posto della compilazione immediata con una sola voce che combacia solo per dominio o su `http`, host in Punycode (610); username del primo passo e barra di salvataggio legati all'host (612); `save_login` salva `schema://host[:porta]/percorso`, tagliato dall'app (613); chiave di associazione nell'IndexedDB dell'estensione con migrazione, `docs/protocol.md` §4.1 (614) | opus | 6.8 | Test per ogni punto | ✅ (unito il 2026-11-29; 222 test dell'estensione; da provare in un browser vero; domande 620–624 chiuse, D110) |
| 6.11 | Adeguamento deciso con D110/621: la voce ricordata dal primo passo si compila subito al secondo passo solo se il secondo passo è sullo stesso host del primo; altrimenti vale la regola della 610 (menu con l'host) | sonnet | 6.10 | Test | ✅ (unito il 2026-11-30; 226 test dell'estensione; da provare in un browser vero; domande 640–642 chiuse, D111) |
| 6.12 | Adeguamento deciso con D111/640: la voce ricordata si compila subito al secondo passo solo su `https` e sullo stesso host e porta del primo; altrimenti menu con l'host come nella 610 | sonnet | 6.11 | Test | ✅ (unito il 2026-11-30; 230 test dell'estensione; da provare in un browser vero; domanda 650 chiusa, D112) |
| 6.13 | Adeguamenti decisi con D111/630–631: prima una prova in Firefox della Popover API (script di `extension/browser-check/`); host dell'estensione con `popover="manual"`, stili UA azzerati, ri-mostrato a ogni `toggle` dei popover della pagina (631); con un `<dialog>` modale aperto l'host va dentro il dialog e torna sotto `<html>` alla chiusura, `guard.ts` adattato (630) | opus | 6.9 | Test; `npm run browser-check` in Chrome ed Edge; esito in Firefox | ✅ (unito il 2026-11-30; 247 test; `browser-check` 236/236 in Chrome ed Edge, `browser-check:firefox` 77/77 in Firefox 161; S2 solo in parte corretto; domande 660–666 chiuse, D112) |
| 6.14 | Adeguamenti decisi con D112: il guard agisce solo se l'host è `:popover-open` (dove c'è la Popover API), altrimenti lo ri-mostra e ignora quel clic; a un `toggle` "closed" non chiesto da noi l'host si ri-mostra subito (666); dialog modale cercato tra gli antenati "composti" dei campi, anche attraverso le shadow root (663); con un modale aperto solo le icone dei campi dentro di esso (664) | opus | 6.13 | Test; `browser-check` in Chrome, Edge e Firefox | ✅ (unito il 2026-12-02; 262 test, `browser-check` 286/286, `browser-check:firefox` 100/100; siti veri non provati; domande 670–673) |
| 6.15 | Adeguamento deciso con D112/662: residuo S2 con popover della pagina ri-mostrati a ogni nostro `toggle` e con `requestFullscreen()`: ascoltare `fullscreenchange` e ri-mostrare l'host, misurando nei tre browser; rifiutare i clic dopo un ingresso nel top layer solo se non basta (domanda all'utente) | opus | 6.14 | Test; `browser-check` in Chrome, Edge e Firefox | ✅ (unito il 2026-12-02; ri-mostrare non basta: col fullscreen nessun clic arriva comunque, col ping-pong resta un residuo vero, domanda 700; 312 test, `browser-check` 380/380, Firefox 127/127; domande 700–702) |

### Fase 7 — Passkey

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 7.1 | Autenticatore WebAuthn nel core: chiavi ES256, registrazione, asserzione; salvataggio negli stessi campi di KeePassXC | opus | 1.4 | Verificato contro una libreria relying-party; passkey leggibili da KeePassXC e viceversa | ✅ (relying party scritta nei test; `keepassxc-cli` 2.8.0 nei due sensi; domande 350–353) |
| 7.2 | Messaggi `ipc` per creazione e uso passkey | sonnet | 7.1, 5.1 | — | ✅ (domande 400–403) |
| 7.3 | Estensione: intercetta `navigator.credentials.create/get`; quando un sito crea una passkey la salva nell'app; se l'utente rifiuta passa all'autenticatore di sistema | opus | 7.2, 6.1 | webauthn.io + siti reali, su Firefox e Chrome | 🔄 unito il 2026-12-02 (script nel main world, ponte, background con l'URL di `sender.url`; ripiego sull'autenticatore del browser; 287 test, `browser-check` 320/320, Firefox 108/108); da chiudere: webauthn.io e siti reali con l'app vera; domande 690–699 |
| 7.4 | App: conferma a ogni creazione/uso (modalità da D25) | sonnet | 7.2, D25 | — | 🔄 unito il 2026-12-02 (Hello a ogni creazione e uso, rifiuto = `not_allowed`, creazione salvata prima della risposta; 13 test nuovi); da chiudere: richiesta vera di Hello; domande 680–684 |
| 7.5 | GUI: elenco passkey, dettaglio, eliminazione | sonnet | 7.1, 4.4 | — | 🔄 unito il 2026-11-28; da chiudere: prova sull'eseguibile vero |

### Fase 8 — Distribuzione Windows

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 8.1 | Pacchetto Windows (forma da D29), registrazione native host e avvio automatico | sonnet | 5.4, D29 | Installazione su macchina pulita; la disinstallazione toglie la registrazione del native host (D96/462); D29 rivisto: due eseguibili (D96/463) | ⬜ |
| 8.2 | Estensione: icona per la barra del browser disegnata da zero (D101/526); pacchetto per caricamento locale su Chrome/Edge; elenco "Mai per questo sito" con rimozione dal popup (D102/533); firma privata Firefox con l'account dell'utente (da configurare insieme), che riserva l'id `aegis@aegis.local` su AMO prima dell'uso quotidiano (D108/615) | haiku | 6.9 | — | 🔄 unito il 2026-12-02 senza la firma Firefox (icona scudo con serratura, `npm run package` per Chrome/Edge, `docs/extension-local-install.md`, elenco "Mai per questo sito" nel popup; 304 test); da fare: firma Firefox insieme all'utente, prova del popup vero; domande 710–716 |
| 8.3 | Verifica finale V1–V8 con numeri nel Log | sonnet | tutto | — | ⬜ |

### Fase 9 — macOS (rimandata)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 9.1 | Build della stessa GUI su macOS + misure RAM; definizione del tetto macOS con l'utente | sonnet | 8.3 | Numeri reali | ⬜ |
| 9.2 | `platform` macOS: menu bar, shortcut, avvio al login, Touch ID / Apple Watch, Keychain, auto-type, appunti | opus | 9.1 | — | ⬜ |
| 9.3 | Native messaging e pacchetto macOS (firma, notarizzazione) | sonnet | 9.2 | — | ⬜ |

---

## Esito Fase 0 (misurato, dettagli in `docs/gui-spike.md`)

| Candidato | RAM aperta | RAM in tray | Avvio | Riapertura | V1 / V2 |
|---|---|---|---|---|---|
| Slint 1.18.1, renderer software | 11,0 MB | 2,8 MB | 39–51 ms | 25–29 ms | sì / sì |
| Slint 1.18.1, Skia su CPU | 13,2 MB | 4,9 MB | 46–76 ms | 23–75 ms | sì / sì (al limite) |
| iced 0.14, tiny-skia | 15,1 MB | 4,2 MB | 67–72 ms | 42–47 ms | sì / sì |
| Slint 1.18.1, FemtoVG (GPU) | 33,0 MB | 17,7 MB | ~210 ms | 113–135 ms | no / no |
| GPUI 0.2.2 ufficiale + gpui-component 0.5.1 | 89–103 MB | 191–205 MB | 229–255 ms | 50–105 ms | no / no |

---

## Domande aperte

Le nuove domande vanno aggiunte qui, numerate da 720 in poi.

| # | Domanda | Opzioni | Raccomandazione |
|---|---------|---------|-----------------|
| 670 | (6.14) Una pagina che chiude sempre il nostro popover: quante volte ri-mostrarlo | A) al più 10 al secondo, poi stop fino alla prossima azione (oggi); B) senza limite; C) come A, ma stop definitivo su quella pagina | A: i clic sono comunque rifiutati dal guard, la sicurezza non dipende dal limite |
| 671 | (6.14) Con un modale aperto, la compilazione dal popup senza campo a fuoco prende il primo gruppo della pagina, magari quello inerte fuori dal modale | A) lasciare così (oggi); B) preferire i campi dentro il modale aperto, come per le icone (664) | B |
| 672 | (6.14) Il guard non vede l'opacità dentro una shadow root **chiusa** della pagina | A) accettare e documentare (in Chrome ed Edge l'host nel top layer non subisce l'opacità degli antenati); B) non c'è altro modo: una shadow root chiusa non si legge | A |
| 673 | (6.14) Un dialog dentro una shadow root senza campi rilevati non viene visto: la barra di salvataggio su una pagina senza campi resterebbe inerte sotto quel dialog | A) accettare (oggi); B) osservare tutte le shadow root aperte che il rilevatore attraversa | A per ora, da rivedere dopo le prove su siti veri |
| 680 | (7.4) Windows Hello non disponibile o non configurato quando un sito crea o usa una passkey | A) rifiuto `not_allowed` (oggi); B) conferma con la master password; C) uso senza conferma | A per ora, B in uno step successivo; C solo con avviso esplicito |
| 681 | (7.4) App in tray col db parcheggiato (4.8) | A) rifiuto `not_allowed` (oggi); B) riaprire il db, chiedere Hello, tenere il modello 30 s come D96/433 | B: con A le passkey non funzionano quasi mai, perché la finestra di solito è nascosta |
| 682 | (7.4, D94/402) Nuova passkey per un account che ne ha già una | A) si aggiunge sempre (oggi, non distruttivo); B) chiedere "sostituisci o aggiungi"; C) sostituire | A: sostituire cancellerebbe una credenziale ancora valida sul sito |
| 683 | (7.4) Più passkey per lo stesso sito | A) si usa la prima del db e il prompt nomina l'account (oggi); B) selettore dell'account (serve la GUI) | A per la v1; B nel 7.3 o in uno step di GUI |
| 684 | (7.4, nota dell'orchestratore) La creazione di una passkey salva subito il db: con "salvataggio automatico" spento salva anche le altre modifiche non ancora salvate dall'utente | A) accettare (oggi); B) rifiutare la creazione (`not_allowed`) se ci sono altre modifiche non salvate; C) salvare comunque ma avvisare nella finestra | A: la passkey senza salvataggio è il caso peggiore, e le modifiche dell'utente non vanno perse, finiscono solo prima su disco |
| 690 | (7.3) mediation `conditional` (passkey proposte nell'autocompletamento) | A) lasciata al browser (oggi); B) proporre le passkey nel menu di Aegis (serve GUI) | A ora, B in uno step dedicato |
| 691 | (7.3) `isUserVerifyingPlatformAuthenticatorAvailable`, `isConditionalMediationAvailable`, `getClientCapabilities` | A) risposta del browser (oggi); B) sempre "sì" | A: con B i siti proporrebbero le passkey anche dove Aegis non può servirle |
| 692 | (7.3) Db bloccato a una richiesta passkey | A) autenticatore di sistema (oggi); B) far mostrare lo sblocco all'app e attendere | A ora, B da valutare con la 681 |
| 693 | (7.3) App occupata (`busy`) | A) `NotAllowedError` (oggi); B) autenticatore di sistema | A: niente due finestre di conferma insieme |
| 694 | (7.3) La pagina annulla (AbortSignal) o scade il tempo durante una creazione: l'app può salvare la passkey lo stesso | A) risposta ignorata, al più resta una passkey orfana (oggi); B) chiudere la connessione (cadono anche le altre richieste); C) nuovo messaggio `cancel` nel protocollo | A ora, C più avanti |
| 695 | (7.3) Attesa massima della risposta dell'app | A) `timeout` della pagina tra 30 s e 10 min, 5 min se manca (oggi); B) tempo fisso | A |
| 696 | (7.3) `url_mismatch` / `not_supported` | A) autenticatore di sistema, che fa i suoi controlli (oggi); B) `SecurityError` / `NotSupportedError` come in `docs/protocol.md` §5.2 | A |
| 697 | (7.3) `hints` e `authenticatorAttachment` | A) ad Aegis solo con `client-device` o senza hints, mai con `cross-platform` (oggi); B) sempre ad Aegis | A |
| 698 | (7.3) Rifiuto in Windows Hello → autenticatore di sistema, come chiede lo step: Windows mostra subito un secondo dialogo | A) così (oggi); B) ripiego solo per `no_credentials`, app spenta e db bloccato; il rifiuto dà `NotAllowedError` | da decidere dopo la prova a mano |
| 699 | (7.3) Estensione `credProps` | A) `rk: true` se chiesta (oggi: le passkey di Aegis sono individuabili); B) nessun risultato | A |
| 710 | (8.2) Dove tenere l'elenco "Mai per questo sito" | A) IndexedDB dell'estensione (oggi); B) `storage.local`, leggibile dai content script e quindi più esposto alle pagine | A |
| 711 | (8.2) Portata di "Mai" | A) proposte di salvataggio e di aggiornamento insieme, per host con porta (oggi); B) le due proposte separate; C) ignorare la porta | A |
| 712 | (8.2) Icona diversa per stato (connesso, bloccato, app spenta) con `action.setIcon` | A) solo icona fissa (oggi); B) tre varianti | A per ora; B è un'aggiunta piccola se la si vuole |
| 713 | (8.2) Rimozione di un sito dall'elenco | A) subito, senza conferma (oggi); B) con "annulla" per qualche secondo | A |
| 714 | (8.2) Limite dell'elenco | A) 500 siti, oltre il pulsante dà errore (oggi); B) nessun limite | A |
| 715 | (8.2) Pacchetto Firefox | A) aspettare la firma da fare insieme (oggi); B) zip non firmato pronto per AMO | A |
| 716 | (8.2) Il popup vero non si apre nelle prove automatiche (CDP): elenco e rimozione coperti solo dai test jsdom | A) accettare il residuo (oggi); B) pagina di debug nelle build di sviluppo | A per ora |
| 700 | (6.15, residuo S2 misurato) Dopo 10 giri di ping-pong il popover-esca della pagina, con `pointer-events: none`, resta sopra l'icona, il clic arriva all'overlay e il guard non se ne accorge | A) accettare e documentare; B) il guard rifiuta clic e tasti quando una ri-mostrata è stata negata dal limite, e il clic rifiutato rimette l'host in cima; C) B più un rifiuto per N ms dopo ogni ingresso della pagina nel top layer; D) superato il limite, togliere l'overlay da quella pagina fino al ricaricamento | B |
| 701 | (6.15) A schermo intero l'host fuori dall'elemento è inerte (nessun rischio di clic), ma ora le icone si vedono sopra il fullscreen (es. un video) e non fanno nulla | A) tenere così (D112); B) non ri-mostrare al fullscreen; C) come per i dialog modali: host dentro l'elemento a schermo intero, solo le icone dei campi lì dentro; D) nascondere tutte le icone durante il fullscreen | C (oggi A) |
| 702 | (6.15) Limite di 10 ri-mostrate al secondo anche per tornare sopra la pagina: con più di 10 popover al secondo (tooltip veloci) le icone restano sotto fino alla prossima azione | A) 10 al secondo (oggi); B) alzarlo, es. 30; C) nessun limite (ciclo infinito) | A |
| 529 | (6.5) Se nei browser veri `activeTab` non basta per leggere l'URL della scheda | A) aggiungere il permesso `tabs` (avviso all'installazione); B) far leggere l'URL al content script (meno sicuro: l'URL non verrebbe più dal browser) | da decidere dopo la prova a mano; la revisione 6.8 consiglia di restare con `activeTab`: `tabs` darebbe l'URL di tutte le schede, B va contro il §1 del protocollo |

In corso: nessuno step.

---
