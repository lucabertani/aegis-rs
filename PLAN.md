# PLAN — Aegis

Password manager personale su archivio `.kdbx`: app desktop nativa in Rust + estensione per Firefox, Chrome ed Edge.

> **Questo file è il contesto di ripresa.** È diviso in cinque file:
> - `PLAN.md` (questo): stato attuale, regole (vincoli, architettura, orchestrazione), step, domande aperte;
> - [`docs/plan/decisions.md`](docs/plan/decisions.md): decisioni prese (D1…), citate ovunque come "D84" o "D84/287" (decisione 84, domanda 287);
> - [`docs/plan/log.md`](docs/plan/log.md): storia di ogni step chiuso, delle risposte e delle prove a mano;
> - [`docs/plan/steps-closed.md`](docs/plan/steps-closed.md): tabelle delle fasi completate per intero (oggi 0–3);
> - [`docs/plan/tools.md`](docs/plan/tools.md): demo, eseguibile vero, memcheck e numeri di memoria.
>
> Chi riprende il lavoro legge nell'ordine: *Stato attuale* → *Domande aperte* → primo step non completato → le decisioni che quello step cita (in `decisions.md`) → le righe del Log degli step collegati (in `log.md`, si cercano per numero di step).
> A ogni step concluso: stato nella tabella degli step, riga in `docs/plan/log.md`, *Stato attuale* aggiornato. Le risposte dell'utente diventano una riga nuova di `decisions.md`.

## Stato attuale

- **Fase corrente:** Fasi 4–8 in parallelo. Fasi 0–3 complete (tabelle in [`docs/plan/steps-closed.md`](docs/plan/steps-closed.md)). La storia delle riprese e delle unioni è nel Log.
- **Ripreso il 2026-12-03:** domande 670–673, 680–684, 690–697, 699, 700–702, 710–716 chiuse con le raccomandazioni (D113): nuovi step 6.16 (700), 6.17 (671, 701) e 7.6 (681). 698 e 529 chiuse il 2026-12-04 (D131).
- **2026-12-03:** uniti 6.16 (chiuso) e 7.6 (da chiudere: memcheck V2 e Hello vero); domande 720–723, 730–731. 6.17 unito e chiuso (domande 740–744). Domande 720–723 e 730–731 chiuse (D114): nuovo step 6.18, dopo il 6.17 (stessi browser: le prove in parallelo sono la causa probabile di una delle instabilità).
- **8.0 unito** (da chiudere: prova a mano dell'utente del ponte con l'app vera nei tre browser, D111/633). **6.18, 8.0a e 6.19 uniti e chiusi**; domande 740–744, 760–763 (D116) e 770–771 (D117) chiuse. **8.1 unito** (D29 confermata da D115: un solo `.exe` portabile; da chiudere: prova su macchina pulita; domande 790–792). **Prossimi:** domanda 800; prove a mano con l'utente; prova dell'8.1 su macchina pulita; firma Firefox dell'8.2 insieme all'utente; poi 8.3.
- **2026-12-03, sera:** 7.8 unito (gate verdi, e2e Chrome 23/23); da chiudere con il giro a mano dell'utente; domande 850–851. memcheck con 499 voci: 15,9 MB aperta, identico su `main` prima dell'unione: i +4 MB rispetto ai 12,0 del mattino vengono da uno step tra il 4.5 e il 7.7 (dentro V1, causa non indagata).
- **2026-12-03:** prove con la tastiera dell'orchestratore sull'eseguibile vero: 4.5, 4.6, 4.7, 4.10 e 4.11 chiusi; domande 790–792 chiuse (D118); domanda 800.
- **Uniti ma da chiudere:** 8.1 (macchina pulita); 8.2 (firma Firefox, popup vero). Il 2026-12-04 chiusi 5.6, 6.1, 7.4 e 8.0 con la prova a mano del 2026-12-03, 7.3 con D129, 7.5 e 7.6 con la prova e la misura dell'orchestratore.
- **Attenzione (5.4, D96/461):** un avvio di `aegis` senza `--data-dir` scrive in silenzio nel registro dell'utente la registrazione native messaging di Firefox.
- **Scelte di fondo:** GUI Slint 1.18.1 con renderer software (D33), crate `ui-slint`; KDBX con la copia nostra di `keepass` 0.17.0 in `vendor/keepass` (D36); `platform` usa solo la crate `windows` (D66); toolchain Rust 1.100.0; codice nostro sempre formattato con `cargo fmt`, `vendor/keepass` escluso (D69); renderer software di Slint corretto per il contrasto del testo in `vendor/i-slint-renderer-software` (D144).
- **Strumenti, demo, memcheck e ultimi numeri di memoria:** in [`docs/plan/tools.md`](docs/plan/tools.md). Con 5.000 voci V1 e V2 rispettati dal 4.13 (16,0 MB aperta, 0,8 MB in tray).
- **Prove a mano:** tutte fatte. Il 2026-12-04 l'utente ha provato le ultime (3.12, 4.3, 4.4a, 4.6 "Avvia con Windows", 4.9) e l'estensione firmata in Firefox: "funziona alla grande" (D134).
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
- **Eccezioni accettate (D133/891):** codice Windows anche fuori da `platform`: l'eseguibile `aegis` (avvio, ponte), `nm-host` con la crate `windows` per la pipe, due blocchi `cfg(windows)` in `ui-slint` per API di winit; nel core solo `cfg(unix)` della libreria standard. Da rivedere con la Fase 9 (macOS).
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
- **Durata (D140):** un subagent non deve durare più di 30 minuti. Uno step che tocca più livelli (core, protocollo, GUI, estensione, e2e) si divide in step più piccoli. Nel subagent bastano controlli mirati (test delle crate toccate, build non release dove basta); build release, `cargo test --workspace`, e2e e memcheck li esegue l'orchestratore una volta, dopo l'unione.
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

Le Fasi 0–3 sono complete: tabelle ed esito della Fase 0 in [`docs/plan/steps-closed.md`](docs/plan/steps-closed.md).

### Fase 4 — GUI (`crates/ui-slint`: Slint 1.18.1, renderer software)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 4.0 | Crate `ui-slint` vuota (finestra senza contenuto, rilascio in tray) ed eseguibile `aegis` collegato ad `app` + `platform` + GUI: tray, shortcut, avvio con Windows, appunti, auto-type, custodia, Hello (D78/252); accessibilità spenta (D78/257) | sonnet | 3.10, 2.3 | memcheck V1 e V2; test V8 verde | ✅ (7,2–10,8 MB aperta, 2,6 MB in tray; provato a mano dall'utente il 2026-11-15 con l'eseguibile del 3.11: "funziona") |
| 4.1 | Tema scuro e chiaro, componenti di base, icone (D78/253–256) | sonnet | 4.0 | memcheck V1 | ✅ (galleria guardata dall'utente: D81) |
| 4.2 | Finestra principale: gruppi / lista / dettagli, tutto navigabile da tastiera; controllo del file al ritorno in primo piano (D79/262); dialoghi dentro la finestra (D81/277) | sonnet | 4.1, 3.12, 4.9 | memcheck V1 | ✅ (8,0 MB aperta senza db, 2,8 MB in tray; 11,3 MB con 5.000 entry finte nella demo; da provare a mano con `main_window_demo`; su un db vero solo dopo il 4.3; domande 285–289) |
| 4.3 | Schermata di sblocco, apertura e creazione db, impostazioni di cifratura (modulo "nuovo database" con cifratura sotto "Impostazioni avanzate", componente di cifratura riusabile: D85) | sonnet | 4.1, 1.3, 3.11 | memcheck V1 su un db vero sbloccato | ✅ (12,3 MB aperta senza db, 3,1 MB in tray; 17,0 MB aperta con 499 voci; V2 con db aperto rimandato al 4.8, D86/294) |
| 4.4a | Editor entry, prima parte (D87/300): campi standard e personalizzati, note, tag, scadenza, icone standard e personalizzate (feature `image-default-formats` di Slint misurata, D87/297; PNG salvati come sono, D87/298); `Invio` su una entry apre l'editor (D84/287); tastiera dell'elenco a discesa (limite del 4.1); radice senza nome mostrata col nome del db o del file (D86/296) | sonnet | 4.2 | memcheck V1; costo della feature immagini dichiarato | ✅ (13,0 MB aperta senza db, 3,7 MB in tray; 17,3 MB aperta con 499 voci; feature immagini +0,1 MB di RAM, +1,2 MB di eseguibile, +47 crate: domanda 301) |
| 4.4b | Editor entry, seconda parte (D87/300): allegati, cronologia, generatore; tolta la feature `image-default-formats` di Slint, con le icone PNG personalizzate ancora visibili (D88/301) | sonnet | 4.4a | memcheck V1 | ✅ (8,3 MB aperta senza db, 3,0 MB in tray; 13,0 MB aperta con 499 voci; −47 crate; provato sull'eseguibile vero, due difetti trovati e corretti; domande 305–307) |
| 4.5 | TOTP: codice con conto alla rovescia, aggiunta, rimozione | sonnet | 4.4b, 1.7 | — | ✅ (unito il 2026-11-26; chiuso il 2026-12-03: prove con la tastiera sull'eseguibile vero, codici uguali a KeePassXC con 6, 8 e 7 cifre SHA-256/45 s, ambra negli ultimi 5 s, Ctrl+T e appunti svuotati; memcheck 499 voci 12,0 MB aperta, 1,3 MB in tray) |
| 4.6 | Finestra impostazioni e schermata Informazioni con "About Slint" (D34) | sonnet | 4.1, 2.4 | — | ✅ (unito il 2026-11-26; chiuso il 2026-12-03: Ctrl+, apre le impostazioni, registrate Ctrl+Alt+K e Ctrl+Q, Ctrl da solo ignorato, Esc annulla; Informazioni con "About Slint"; "Avvia con Windows" non provato (registro vero); domanda 800) |
| 4.7 | **Popup di ricerca rapida**. `Invio` non fa nulla. `Ctrl+1` digita username, `Ctrl+Shift+1` lo copia; `Ctrl+2` / `Ctrl+Shift+2` password; `Ctrl+3` / `Ctrl+Shift+3` TOTP. Scorciatoie sempre visibili nel popup | sonnet | 4.1, 3.2, 3.3 | Popup entro il budget V4 | ✅ (unito il 2026-11-26; chiuso il 2026-12-03: popup in 36 ms alla prima apertura nell'eseguibile, 47–49 ms alle riaperture; focus al popup con la shortcut vera confermato dall'utente (coi tasti simulati Windows non lo concede); Invio non fa nulla, Ctrl+1 digita nella finestra di prima, Ctrl+Shift+2 copia) |
| 4.8 | Modalità tray a basso consumo: UI rilasciata, memoria restituita; **V2 anche con un database aperto** (7,7 MB in tray con 499 voci al 4.3: prima misurare dove va la memoria, D86/294) | opus | 4.2, 3.1 | memcheck V2 | ✅ (opzioni B e A di D94/370; 1,9 MB in tray con 499 voci, 0,3 MB con 5.000; riapertura ~15 ms con 499 voci, ~90 ms con 5.000; domande 430–435) |
| 4.9 | Adeguamenti decisi con D81, da fare prima del 4.2: avviso all'avvio quando manca il font "Segoe Fluent Icons" (272); bordo dei campi di testo con contrasto di almeno 3 a 1 in entrambi i temi (275); un `--data-dir` esplicito è un'istanza a parte (D82/278) | sonnet | 4.1, 3.12 | Test per ogni punto; memcheck V1; galleria aggiornata | ✅ (7,3 MB aperta, 2,6 MB in tray; avviso del font mai visto dal vero: questo PC ha il font) |
| 4.11 | Adeguamenti decisi con D90: il generatore riceve la password proposta solo quando viene chiesta (305); loader dello sblocco più evidente, indicatore che gira nel pulsante "Sblocca" e barra più spessa (306); freccette delle caselle numeriche fuori dal giro del Tab (307) | sonnet | 4.4b | Test per ogni punto; memcheck V1 | ✅ (unito il 2026-11-26; chiuso il 2026-12-03: anteprima del generatore nascosta, indicatore e barra visti con Argon2 8×512 MiB, freccette fuori dal Tab) |
| 4.10 | Finestra "impostazioni del database": nome, descrizione, cestino, cronologia, master password, file chiave, cifratura (D13, D85/292), riusando il componente di cifratura del 4.3 | sonnet | 4.3 | memcheck V1 | ✅ (unito il 2026-11-26; chiuso il 2026-12-03: nome, descrizione, utente predefinito, Twofish, Argon2 8×512 MiB e master password cambiati da tastiera e letti da KeePassXC; "Applica" salva già il file) |
| 4.12 | Adeguamento deciso con D94/330: campo `credentials_locked` in `DatabaseSettings` di `ui-api`; con un db aperto dalla sola custodia o da Hello la GUI disattiva in anticipo master password, file chiave e cifratura | sonnet | 4.10 | Test; memcheck V1 | ✅ (12,5 MB aperta senza db) |
| 4.13 | V1 con 5.000 voci (23,7–27,7 MB aperta, D94/372): misura e riduzione partendo dal modello del core in `vendor/keepass` e dalla memoria lasciata dall'apertura | opus | 4.8 | memcheck V1 con 5.000 voci | ✅ (unito il 2026-11-29; 16,0 MB aperta con 5.000 voci, 0,8 MB in tray; 11,9 MB con 499 voci; nessuna domanda) |
| 4.14 | Adeguamenti decisi con D96: con bozze aperte o modifiche non salvate, in tray si riduce comunque la memoria (opzione A di D94/370) senza parcheggiare (431); dopo una richiesta del browser col db parcheggiato il modello resta in memoria per 30 s prima di riparcheggiare (433) | sonnet | 4.13, 5.2 | Test per ogni punto; memcheck V2 | ✅ (unito il 2026-11-29; 1,7 MB in tray con 499 e con 5.000 voci; 431 e 433 coperti solo dai test con l'orologio simulato) |
| 4.15 | Adeguamenti decisi con D119/800: nelle impostazioni nessuna tappa del Tab senza focus visibile tra "About" e "Close"; nell'editor, dopo "Rimuovi" e "Imposta" del TOTP il focus va su un controllo visibile della sezione (campo `otpauth://` dopo Rimuovi, "Mostra codice" dopo Imposta) | sonnet | 4.6, 4.5 | Test; prova con la tastiera dell'orchestratore; memcheck V1 | ✅ |
| 4.16 | Adeguamenti decisi con D121: ogni controllo dell'interfaccia (pulsanti, pulsanti a icona, caselle, scelte, schede, campi) risponde al primo clic; oggi il `FocusScope` disegnato sopra il `TouchArea` si prende il primo clic. Il doppio clic sulla riga della tabella resta | sonnet | 4.1–4.14 | Test per tipo di controllo; prova col mouse dell'orchestratore su ogni schermata; memcheck V1 | ✅ |
| 4.17 | Adeguamenti decisi con D123: ogni cancellazione o rimozione (voce, gruppo, cestino, campo, allegato, etichetta, TOTP, passkey, browser approvato, cronologia) chiede conferma con un dialogo; Invio e Esc valgono Annulla | sonnet | 4.1–4.16 | Test per ogni cancellazione; prova col mouse e con la tastiera dell'orchestratore; memcheck V1 | ✅ |
| 4.18 | Adeguamento deciso con D128/860: dopo "riduci a icona" e "ripristina" di Windows ogni finestra che si può ridurre torna disegnata per intero; al ripristino (riconosciuto in `signals.rs`) si cambia una proprietà che copre tutta la finestra, così il renderer software di Slint 1.18.1 la ridipinge tutta | sonnet | 4.17 | Test; prova dell'orchestratore con `SC_MINIMIZE`/`SC_RESTORE` e screenshot della sola finestra; memcheck V1 | ✅ (unito il 2026-12-03; rettangolo grande quanto la finestra sotto tutto il resto, colore dello sfondo con alfa 1,0/0,99 alternata da `repaint-token`, cambiato al ripristino e di nuovo dopo 100 ms; solo la finestra principale (le altre schermate stanno dentro di lei); memcheck 499 voci 16,0 MB aperta, 1,5 MB in tray; provato a mano dall'utente il 2026-12-04: "funziona") |
| 4.19 | Adeguamento deciso con D135/900: "Altri indirizzi" di una voce. Nell'editor, sotto "Indirizzo", una sezione con "+" per aggiungere e cestino (con conferma, D123) per togliere; nel dettaglio gli indirizzi aggiuntivi sotto il principale (apri e copia come l'indirizzo). Salvati nei campi `KP2A_URL*` come KeePassXC 2.8 (letti già dal core, `urlmatch`), tolti dall'elenco dei campi personalizzati | sonnet | 4.4a, 1.10 | Test; prova col mouse e con la tastiera dell'orchestratore; interoperabilità con KeePassXC (`keepassxc-cli`); memcheck V1 | ✅ unito il 2026-12-04 (`e6bae84`; campi `KP2A_URL`, `KP2A_URL_1`, … come KeePassXC, verificato con `keepassxc-cli`; 12 test dell'app; memcheck 12,0 MB aperta con 499 voci); prova dell'orchestratore e gate finali ok il 2026-12-04; domande 901–902 chiuse (D138) |
| 4.20 | Adeguamenti decisi con D136: colonne della tabella "Voci" con larghezze comuni a tutte le righe (ferme scorrendo), intestazione con bordi trascinabili; larghezza iniziale adattata al contenuto di tutte le voci dell'elenco mostrato (910), ricalcolata a ogni cambio di gruppo o ricerca finché l'utente non trascina una colonna, doppio clic sul bordo = adatta al contenuto (911), larghezze dell'utente salvate nelle impostazioni (912); i tooltip delle tre icone in alto a destra disegnati sopra il pannello "Dettagli" | sonnet | 4.2, 4.18 | Test; prova col mouse dell'orchestratore; memcheck V1 con 499 e 5.000 voci | ✅ unito il 2026-12-04 (`4cb2cce`, merge `e54ba64`; larghezze comuni, intestazione trascinabile, adattamento stimato sulle classi di caratteri (0,6 ms con 5.000 voci), larghezze dell'utente in `settings.conf`; tooltip in uno strato `TipLayer` sopra tutto; memcheck 12,0/16,0 MB aperta con 499/5.000 voci); prova dell'orchestratore e gate finali ok il 2026-12-04; domande 913–919 chiuse (D139) |
| 4.21 | Adeguamento deciso con D138: nel pannello dettagli gli indirizzi aggiuntivi stanno sotto un'unica etichetta "Altri indirizzi" / "Other URLs" (non più "URL" ripetuto su ognuno), con apri e copia per ciascuno | sonnet | 4.19 | Test; screenshot; prova dell'orchestratore | ✅ unito il 2026-12-04 (`9dba880`; un'etichetta "Altri indirizzi" nel dettaglio; strato dei tooltip spento mentre è aperto un dialogo; memcheck 12,0 MB aperta con 499 voci); prova dell'orchestratore e gate finali ok il 2026-12-04 |
| 4.22 | Adeguamenti decisi con D139 sulla tabella "Voci" del 4.20: l'adattamento automatico restringe le colonne in proporzione finché stanno nel pannello (913); la terza colonna ha una larghezza salvata per l'URL e una per il gruppo mostrato nelle ricerche (915); voce "Larghezze automatiche" nel menu col tasto destro sull'intestazione, che torna all'adattamento automatico (916) | sonnet | 4.20 | Test; prova col mouse dell'orchestratore; memcheck V1 | ✅ unito il 2026-12-04 (`119a321`, 31 min; spazio delle colonne dalla GUI con `SetColumnSpace`, restringimento proporzionale ≥ 40 px, `column_group` in `settings.conf`, menu "Larghezze automatiche" col tasto destro, tasto Menu e Shift+F10; memcheck 12,1/16,0 MB aperta con 499/5.000 voci); prova dell'orchestratore e gate finali ok il 2026-12-04; domande 940–945 chiuse (D141) |
| 4.23 | Adeguamento deciso con D144 (G1, G2): barra trascinabile tra "Gruppi" e "Voci" (`ColumnGrip` senza linea a riposo), larghezza da 140 px a metà finestra, doppio clic = 200 px; larghezza dell'utente in `settings.conf` (`groups_width`), azione `SetGroupsWidth(Option<u16>)` | sonnet | 4.20 | Test; prova col mouse dell'orchestratore | ✅ 2026-12-09 (6 min; 3 test nuovi; prova di trascinamento e doppio clic sulla `main_window_demo`; all'orchestratore: linea a riposo trasparente e larghezza riportata a quella mostrata alla pressione); provato a mano dall'utente il 2026-12-09: "perfetto" |
| 4.24 | Adeguamento deciso con D144 (testo): correzione di contrasto della copertura dei glifi nel renderer software di Slint, copia in `vendor/i-slint-renderer-software` (`VENDORED.md`), esclusa dal workspace | orchestratore | — | Confronto prima/dopo sulla `main_window_demo`, tema scuro e chiaro | ✅ 2026-12-09; gate: clippy pulito, 1793 test passati; build release e memcheck non eseguiti; provato a mano dall'utente il 2026-12-09: "perfetto" |
| 4.25 | Adeguamento deciso con D145 (1, 2, 3, 4): trascinamento di una voce dalla tabella "Voci" su un gruppo del pannello "Gruppi" (`DragArea` / `DropArea` di Slint 1.18.1); il gruppo sotto il puntatore si evidenzia; cestino, gruppi dentro il cestino e gruppo attuale della voce non accettano; il rilascio manda `MainAction::MoveEntry`, si resta nel gruppo di partenza. Domande 950–959 | sonnet | 4.23 | Test; prova col mouse dell'orchestratore | ✅ 2026-12-11 (12 min; 7 test nuovi; campo `group` in `EntryRow` di `ui-api`; global `DragBridge`, decisione in `nav::can_drop`); prova col mouse dell'orchestratore sull'eseguibile release: trascinamento su un altro gruppo, evidenziazione, rifiuto su gruppo attuale e cestino, clic e doppio clic come prima; non ancora committato, in attesa della prova dell'utente |
| 4.26 | Adeguamento deciso con D145 (1, 3, 4): "Sposta in…" nel menu della voce (tasto destro, tasto Menu, Shift+F10) apre una scelta del gruppo usabile da tastiera (Su/Giù, Invio, Esc); cestino e gruppo attuale esclusi; manda `MainAction::MoveEntry`, si resta nel gruppo di partenza. Domande 960–969 | sonnet | 4.23 | Test; prova da tastiera dell'orchestratore | ✅ 2026-12-11 (11 min; azione `ChooseEntryGroup`, dialogo `GroupPicker` con elenco di percorsi); prova dell'orchestratore: menu col tasto destro, Su/Giù, Invio, Esc, salvataggio; non ancora committato, in attesa della prova dell'utente |
| 4.27 | Adeguamento deciso con D147 e D148: la finestra principale ricorda dimensione, posizione e se era massimizzata (`AppAction::WindowPlaced`, `Snapshot::window`, `ui-slint/src/placement.rs`) | orchestratore | — | Test; prova sull'eseguibile release | ✅ 2026-12-15 (19 test nuovi); provato a mano dall'utente: "perfetto, funziona tutto" |

### Fase 5 — Ponte app ↔ browser

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 5.1 | Protocollo `ipc`: messaggi, versioni, associazione del browser, cifratura della sessione | opus | 1.10 | `docs/protocol.md` + test | ✅ (39 test; domande 340–341) |
| 5.2 | Server named pipe nell'app, attivo anche in tray | sonnet | 5.1, 2.2 | memcheck V2 con client connesso | ✅ (3,2 MB in tray con un client collegato; unito il 2026-11-28) |
| 5.3 | `nm-host`: ponte stdio ↔ pipe | sonnet | 5.1 | Eseguibile < 300 KB | ✅ (178 KB; domande 390–391) |
| 5.4 | Registrazione native messaging per Firefox, Chrome, Edge + approvazione del browser nell'app | sonnet | 5.2, 5.3 | — | ✅ (solo Firefox registrato finché Chrome/Edge non hanno un id fisso; allineamento a ogni avvio dell'istanza di default; da provare a mano: ping/pong da Firefox; domande 460–464) |
| 5.5 | Adeguamento deciso con D94/390: `nm-host` con l'app spenta risponde col codice apposito `app_unavailable` (protocollo, `docs/protocol.md`, estensione) | sonnet | 5.3, 6.1 | Test | ✅ (nm-host 181 KB; ritenta la pipe a ogni messaggio; D95) |
| 5.7 | Adeguamenti decisi con D102: richiesta `check_password` nel protocollo (`ipc`, `docs/protocol.md`, app), confronto fatto dall'app senza far uscire la password salvata (531); l'estensione la usa al posto di `get_credentials` nelle proposte del 6.6; messaggio "app spenta" una volta per sessione del browser (536); etichetta "2FA" accanto alle voci con TOTP nel popup (D104/548) | opus | 6.6, 5.2 | Test | ✅ (unito il 2026-11-29; risposta `password_checked` con `same`; 184 test dell'estensione; da provare in un browser vero; domande 580–582 chiuse, D107) |
| 5.6 | Id fisso per Chrome ed Edge (D96/460): chiave pubblica `key` nel manifest Chrome/Edge, id ricavato dalla chiave, registrazione del native host anche per Chrome ed Edge | sonnet | 5.4, D97, D103 | Test; id calcolato uguale a quello mostrato dal browser | ✅ unito il 2026-11-29 (id `ljjmblabdfpibdlpgpkpekhpckaceede`; domande 550–553 chiuse, D105); chiuso il 2026-12-04: la prova a mano del 2026-12-03 in Chrome ed Edge veri si collega all'app, quindi l'id è quello registrato; e2e verde su entrambi) |
### Fase 6 — Estensione (`extension/`) — priorità Firefox, poi Chrome ed Edge

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 6.1 | Scaffolding Manifest V3, build, connessione al native host | haiku | 5.3, D32 | Ping/pong con l'app da Firefox | ✅ unito il 2026-11-26 (eseguito da sonnet; 28 test con gli stessi byte di `ipc`); ping/pong da Firefox dopo 5.2 e 5.4; domande 410–411; chiuso il 2026-12-04: nella prova a mano del 2026-12-03 Firefox si collega all'app vera (compilazione, salvataggio, popup) |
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
| 6.16 | Adeguamento deciso con D113/700: quando il limite di 10 al secondo nega una ri-mostrata, il guard rifiuta clic e tasti sull'overlay finché l'host non torna in cima; il clic rifiutato rimette l'host in cima | opus | 6.15 | Test; residuo S2 rimisurato con `browser-check` nei tre browser | ✅ (unito il 2026-12-03; stato `covered` in `layer.ts`, `mayAct()` in `guard.ts` per overlay e barra; 320 test, `browser-check` 408/408, Firefox 138/138; S2 chiuso nei tre browser; domande 720–723) |
| 6.17 | Adeguamenti decisi con D113: con un modale aperto la compilazione dal popup senza campo a fuoco preferisce i campi dentro il modale (671); a schermo intero l'host va dentro l'elemento a schermo intero e mostra solo le icone dei campi lì dentro, come per i dialog modali (701) | sonnet | 6.16 | Test; `browser-check` nei tre browser | ✅ (unito il 2026-12-03; host dentro l'elemento a schermo intero, nessun overlay per `<video>` e simili, `scope` per icone e compilazione dal popup; 336 test, `browser-check` 502/502, Firefox 168/168 al secondo giro; domande 740–744) |
| 6.18 | Adeguamento deciso con D114/723: stabilizzare le attese dei test instabili dell'estensione: `test/popup.test.ts` "locked database … `unlocked` refreshes the popup" (timeout, 2 giri su 4) e "save bar through the real background" di `browser-check:firefox` (1 giro su 2, visto anche nell'8.2) | sonnet | 6.17 | 10 giri di fila verdi per ciascuno, a macchina scarica e senza altri subagent sui browser | ✅ (unito il 2026-12-03; cause vere: ordine di invio nell'app finta dei test, proposta registrata dopo una lettura IndexedDB in `proposals.ts` (difetto reale: barra mai disegnata su pagine veloci), attese fisse in `detect*.test.ts`; 10 giri verdi per ciascuno; 337 test) |
| 6.19 | Adeguamento deciso con D116/742: un elemento a schermo intero che è host di una shadow root (chiusa, o aperta senza slot predefinito) è trattato come non contenitore: overlay e barra chiusi finché dura, come per `<video>` (741) | sonnet | 6.18 | Test; `browser-check` nei tre browser | ✅ (unito il 2026-12-03; `shadowRootOf()` legge anche le root chiuse con `openOrClosedShadowRoot` (Firefox) e `chrome.dom.openOrClosedShadowRoot` (Chrome, Edge); 338 test, `browser-check` 526/526, Firefox 180/180) |
| 6.20 | Adeguamento deciso con D137/920: gruppo in cui salvare le voci create dal browser (password e passkey). Gruppo predefinito nelle impostazioni del database, salvato nei dati personalizzati del file (radice se manca o se il gruppo non esiste più); scelta del gruppo al salvataggio, col predefinito già selezionato: elenco a discesa nella finestra di conferma della passkey (app) e menu dei gruppi nella barra "Salva" dell'estensione (protocollo, `docs/protocol.md`) | opus | 7.8, 6.6, 4.10 | Test (app, ipc, estensione); e2e con l'app vera; prova dell'orchestratore; memcheck V1/V2 | ✅ unito il 2026-12-04 (`6ea99ef`; gruppo predefinito nelle impostazioni del database, chiave `AEGIS_BROWSER_GROUP` nei dati personalizzati, `get_groups` e campo `group` in `save_login`, menu dei gruppi nella finestra passkey e nella barra "Salva"; e2e punto 13 verde; memcheck 12,0 MB aperta, 1,3 MB in tray; durata 1 h 31 min, prima della regola D140); domande 921–929 chiuse (D142) |

### Fase 7 — Passkey

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 7.1 | Autenticatore WebAuthn nel core: chiavi ES256, registrazione, asserzione; salvataggio negli stessi campi di KeePassXC | opus | 1.4 | Verificato contro una libreria relying-party; passkey leggibili da KeePassXC e viceversa | ✅ (relying party scritta nei test; `keepassxc-cli` 2.8.0 nei due sensi; domande 350–353) |
| 7.2 | Messaggi `ipc` per creazione e uso passkey | sonnet | 7.1, 5.1 | — | ✅ (domande 400–403) |
| 7.3 | Estensione: intercetta `navigator.credentials.create/get`; quando un sito crea una passkey la salva nell'app; se l'utente rifiuta passa all'autenticatore di sistema | opus | 7.2, 6.1 | webauthn.io + siti reali, su Firefox e Chrome | ✅ unito il 2026-12-02 (script nel main world, ponte, background con l'URL di `sender.url`; ripiego sull'autenticatore del browser; 287 test, `browser-check` 320/320, Firefox 108/108); domande 690–699; chiuso il 2026-12-04 con D129: webauthn.io provato con l'app vera (e2e Chrome ed Edge, prova a mano), siti reali non provati |
| 7.4 | App: conferma a ogni creazione/uso (modalità da D25) | sonnet | 7.2, D25 | — | ✅ unito il 2026-12-02 (Hello a ogni creazione e uso, rifiuto = `not_allowed`, creazione salvata prima della risposta; 13 test nuovi); domande 680–684; chiuso il 2026-12-04 come superato: Hello sostituito dalla finestra di conferma di Aegis (D122, D126, step 7.8 provato dall'utente) |
| 7.5 | GUI: elenco passkey, dettaglio, eliminazione | sonnet | 7.1, 4.4 | — | ✅ unito il 2026-11-28; chiuso il 2026-12-04: prova dell'orchestratore col mouse sull'eseguibile vero (copia di `prova-passkey.kdbx`): dettaglio con sito e utente, senza chiave né credential id; "Rimuovi passkey" chiede conferma, Esc annulla, "Rimuovi" la toglie e dopo Ctrl+S il file non ha più passkey (`passkey_count`); domanda 870 |
| 7.6 | Adeguamento deciso con D113/681: con l'app in tray e il db parcheggiato (4.8) una richiesta passkey riapre il db, chiede Hello e tiene il modello 30 s come D96/433; la 692 (db bloccato) si rivede dopo | opus | 7.4, 4.14 | Test; memcheck V2 dopo i 30 s | ✅ unito il 2026-12-03 (`browser_wake()` in `browser.rs`, nessun parcheggio mentre Hello aspetta, 30 s dall'esito; test `browser.rs` 30 → 37); domande 730–731; chiuso il 2026-12-04: e2e Chrome punti 3 e 7 verdi con l'app nella tray; memoria privata campionata ogni secondo: 2,4 MB con la finestra di conferma, 1,6 MB nei 30 s, 0,2–0,3 MB dopo il riparcheggio (V2 ≤ 5 MB); Hello non più usato (D126) |
| 7.7 | Adeguamenti decisi con D122/D124: passkey senza Windows Hello, flag UV acceso; prova end-to-end automatica con l'app vera e Chrome/Edge veri (compilazione, salvataggio, passkey creata e usata, riavvio dell'app senza riavviare il browser, app avviata dopo il browser, tray, webauthn.io) | sonnet | 7.6 | Script e2e verde; test; prova a mano con l'utente | ✅ |
| 7.8 | Adeguamenti decisi con D126: conferma di ogni creazione e uso di una passkey in una piccola finestra dell'app (come il popup di ricerca rapida), con l'elenco quando le passkey del sito sono più di una; Invio conferma, Esc annulla; anche con l'app nella tray | sonnet | 7.7, 4.7 | Test; script e2e esteso (conferma, annullamento, scelta dall'elenco); prova con la tastiera dell'orchestratore; memcheck V1/V2; prova a mano con l'utente | ✅ (unito e chiuso il 2026-12-03: finestra `PasskeyPromptWindow` sempre in primo piano, `not_allowed` all'annullamento, `busy` con una finestra già aperta, chiusa da abort/timeout della pagina e dal blocco; feature di test `e2e-answer` solo in `target/e2e-answer`; e2e Chrome 23/23 con webauthn.io; memcheck 499 voci 15,9 MB aperta, 1,6 MB in tray; provato a mano dall'utente: "funziona"; domande 850–851 chiuse, D127) |
| 7.9 | Adeguamento deciso con D127/851: la finestra di conferma della passkey scade dopo 10 minuti nell'app (il massimo dell'estensione): si chiude e la richiesta riceve `not_allowed`; orologio simulato nei test | sonnet | 7.8 | Test con l'orologio simulato | ✅ (unito il 2026-12-03; `Timer::PasskeyTimeout` servito da `tick`/`next_wakeup`, scadenza = Annulla; 2 test nuovi, `browser.rs` 39 → 41; nessuna domanda) |
| 7.10 | Adeguamento deciso con D130/870: "Rimuovi passkey" toglie anche l'etichetta `Passkey` messa da Aegis alla creazione; il titolo della voce resta com'è | sonnet | 7.5 | Test; prova dell'orchestratore sull'eseguibile vero | ✅ (unito e chiuso il 2026-12-04; `Vault::remove_passkey` toglie anche l'etichetta `Passkey` nella stessa modifica; titolo e altre etichette restano; nessuna domanda) |
### Fase 8 — Distribuzione Windows

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 8.0 | Un solo eseguibile (D115): `aegis.exe` fa anche da ponte native messaging quando lo avvia il browser (argomenti di Chrome/Edge `chrome-extension://…` o di Firefox manifest + id), senza GUI, tray, istanza unica né registro; la crate `nm-host` resta come libreria, tolto `aegis-nm-host.exe`; manifest del native host verso `aegis.exe` (riallineati da soli all'avvio, D96/461) | sonnet | 5.4 | Test che avviano `aegis.exe` in modalità ponte con stdio rediretto (come Chrome via `cmd /c` e come Firefox) contro una pipe vera; memoria privata e avvio del ponte misurati e confrontati con l'`aegis-nm-host.exe` di oggi (181 KB); prova nei tre browser veri dopo l'unione | ✅ unito il 2026-12-03 (`crates/aegis/src/bridge.rs`: riconoscimento esatto degli argomenti dei browser prima di tutto il resto; `nm-host` solo libreria; manifest verso `aegis.exe`, riallineati da soli; 6 test d'integrazione col vero `aegis.exe`; ponte 1,27 MB privati contro 0,41 MB, avvio 10–15 ms contro 17–27 ms); chiuso il 2026-12-04: la prova a mano del 2026-12-03 nei tre browser usava già `aegis.exe` come ponte |
| 8.0a | Adeguamento deciso con D116/760: i manifest del native host puntano al percorso reale dell'eseguibile (`current_exe()`), non al nome fisso `aegis.exe`; riallineati all'avvio se il file è stato rinominato o spostato | sonnet | 8.0 | Test | ✅ (unito il 2026-12-03; `current_exe()` senza prefisso `\\?\`, percorsi non Unicode rifiutati; test con copia rinominata e spostata in una cartella con spazi e caratteri non ASCII; domande 770–771) |
| 8.1 | Pacchetto Windows (forma da D29), registrazione native host e avvio automatico | sonnet | 8.0, D29 | Installazione su macchina pulita; la disinstallazione toglie la registrazione del native host (D96/462); D29 confermata da D115: un solo `.exe` portabile che si registra da solo; rimozione della registrazione da riga di comando (D96/462) | ✅ unito il 2026-12-03 (VERSIONINFO e icona scudo scritte da `build.rs` senza strumenti né crate; `aegis.exe --uninstall [--quiet]`; `tools/package-windows.ps1` → `dist/aegis-<versione>-windows-x64/` con zip e SHA-256; `docs/install-windows.md`; memcheck senza db 8,5 MB aperta, 3,1 MB in tray); domande 790–792; chiuso il 2026-12-04 senza la prova su macchina pulita, per scelta dell'utente (D132) |
| 8.2 | Estensione: icona per la barra del browser disegnata da zero (D101/526); pacchetto per caricamento locale su Chrome/Edge; elenco "Mai per questo sito" con rimozione dal popup (D102/533); firma privata Firefox con l'account dell'utente (da configurare insieme), che riserva l'id `aegis@aegis.local` su AMO prima dell'uso quotidiano (D108/615) | haiku | 6.9 | — | ✅ unito il 2026-12-02 senza la firma Firefox (icona scudo con serratura, `npm run package` per Chrome/Edge, `docs/extension-local-install.md`, elenco "Mai per questo sito" nel popup; 304 test); domande 710–716; chiuso il 2026-12-04: firma privata Firefox (canale `unlisted`, D132) della 0.1.0 con l'account AMO dell'utente, id `aegis@aegis.local` riservato; `extension/dist/signed/aegis-0.1.0-firefox-signed.xpi` (SHA-256 `9556f93d…17d9`); popup vero coperto dai test jsdom (D113/716) |
| 8.3 | Verifica finale V1–V8 con numeri nel Log | sonnet | tutto | — | ✅ (unito il 2026-12-04; `docs/verify-8.3.md`: V1 11,97 MB con 499 voci e 15,91 MB con 5.000; V2 1,2 MB in tray, 2,9 MB senza db; V3, V5, V7, V8 rispettati; V4 avvio 45–67 ms, ricerca ≤ 1,79 ms, popup della demo 40,5–55,9 ms alla prima apertura; V6 con eccezioni; domande 890–892) |
### Fase 9 — macOS (rimandata)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 9.1 | Build della stessa GUI su macOS + misure RAM; definizione del tetto macOS con l'utente | sonnet | 8.3 | Numeri reali | ⬜ |
| 9.2 | `platform` macOS: menu bar, shortcut, avvio al login, Touch ID / Apple Watch, Keychain, auto-type, appunti | opus | 9.1 | — | ⬜ |
| 9.3 | Native messaging e pacchetto macOS (firma, notarizzazione) | sonnet | 9.2 | — | ⬜ |

---

## Domande aperte

Le nuove domande vanno aggiunte qui, numerate da 720 in poi.

| # | Domanda | Opzioni | Raccomandazione |
|---|---------|---------|-----------------|

In corso: nessuno step. 4.19–4.22 e 6.20 chiusi (gate su `6ea99ef`: 1762 test Rust, 350 dell'estensione). Fasi 4–8 complete. **Da riprendere**: Fase 9 (macOS), rimandata ancora (D134). Build Windows su GitHub Actions: `.github/workflows/build-windows.yml` (D134). Ambiente della prova nei browser: chiavi native messaging nel registro dell'utente che puntano a `scratchpad\br\bin\aegis.exe` (D120; si tolgono con `aegis.exe --uninstall`).

---
