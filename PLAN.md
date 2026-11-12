# PLAN — Aegis

Password manager personale su archivio `.kdbx`: app desktop nativa in Rust + estensione per Firefox, Chrome ed Edge.

> **Questo file è il contesto di ripresa.** Chi riprende il lavoro legge nell'ordine: *Stato attuale* → *Decisioni prese* → *Domande aperte* → *Log* → primo step non completato.
> Va aggiornato a ogni step concluso (stato nella tabella + riga nel Log).

## Stato attuale

- **Fase corrente:** Fase 1 in corso.
- **GUI scelta dall'utente (D33): Slint 1.18.1 con renderer software.** La crate GUI si chiama `ui-slint`.
- **KDBX (D36):** copia nostra corretta di `keepass` 0.17.0 in `vendor/keepass`, usata da `crates/core` (`aegis_core::vault`).
- **FERMO su richiesta dell'utente (2026-11-12 sera): nessun subagent in esecuzione, tutto committato.** L'utente rivede le domande aperte e risponde.
- **Fase 1 (core):** chiusi 1.0–1.5, 1.7–1.11. **Resta aperto solo l'1.6**: API degli allegati fatta, in attesa della domanda 122 (allegati tutti in RAM, come oggi, o caricati dal file su richiesta). Se la risposta è "in RAM" lo step si chiude senza altro codice.
- **Alla ripresa:** registrare le risposte (domande 73–114 e 120–134) come decisioni; applicare quelle che richiedono codice (in particolare 114: rifiuto dei campi TOTP nelle funzioni dei campi personalizzati, se confermato; 108: tetto alle icone; 103, 104); poi Fase 2 a partire da 2.1 (`ui-api`, `opus`). C'è un worktree residuo già unito, `.claude/worktrees/agent-a97e4872b2c93f715` (ramo `worktree-agent-a97e4872b2c93f715`): si può rimuovere.
- **Non più necessario:** prototipo a due processi (tre candidati rispettano V2 nello stesso processo). **Escluso:** variante `gpui-fast` (fork di un mese; ribaltabile dall'utente).
- **Uso di memcheck:** `cargo run --release -p memcheck -- run <exe> --label <nome> --header` (protocollo completo, chiude ciò che ha avviato); `... -- attach --name KeePassXC.exe --no-scroll --no-minimize` (sola lettura). I prototipi devono trattare la riduzione a icona (`SC_MINIMIZE`) come "vai in tray e rilascia la UI".
- **In sospeso:** domande 73–114 e 120–134, non bloccanti (la 122 tiene aperto lo step 1.6).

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

- **Orchestratore:** Fable 5.2 (sessione principale). Non scrive codice di feature: scompone, lancia i subagent, revisiona il diff, esegue i gate, aggiorna PLAN.md.
- **Esecutori:** un subagent per step, col modello in tabella (assegnazione approvata, D31).
  - `haiku` — boilerplate, scaffolding, configurazioni
  - `sonnet` — default per implementazione e ricerca
  - `opus` — step dove un errore compromette segreti o integrità del db
- **Regole per ogni step:**
  1. Il subagent riceve: obiettivo, file toccabili, criteri di accettazione, vincoli V1–V8, decisioni pertinenti.
  2. Gate di chiusura: `cargo build --release`, `cargo clippy -- -D warnings`, `cargo test`, più `memcheck` per gli step con UI.
  3. Se `memcheck` sfora V1/V2 lo step non è chiuso.
  4. A step chiuso: stato `✅` in tabella e riga nel Log (data, step, cosa è stato fatto, numeri RAM/tempi, deviazioni).
  5. Un dubbio emerso durante uno step diventa una nuova domanda numerata qui, mai una scelta autonoma.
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
| 1.6 | Allegati, caricati in memoria solo su richiesta | sonnet | 1.4 | RAM a regime invariata con db pieno di allegati | 🔄 API fatta; memoria su richiesta in attesa della domanda 122 |
| 1.7 | TOTP: RFC 6238, `otpauth://`, SHA1/256/512, 6–8 cifre, periodo variabile; stesso formato di KeePassXC | sonnet | 1.4 | Vettori RFC; codici identici a KeePassXC | ✅ |
| 1.8 | Indice di ricerca in memoria con ranking | sonnet | 1.4 | < 5 ms su 5.000 entry | ✅ (due limiti da chiudere con l'1.5) |
| 1.9 | Generatore di password | haiku | — | Test | ✅ |
| 1.10 | Corrispondenza URL → entry per l'estensione (regola da D20) | sonnet | 1.4, D20 | Test su sottodomini, porte, percorsi | ✅ |
| 1.11 | Adeguamenti decisi con D43–D46: collegamento simbolico risolto prima di salvare; TOTP letto come KeePassXC; tetto 4 GiB alla memoria di Argon2; "Generator" a ogni salvataggio; nome della radice come parametro; errore "il file esiste già"; controllo del codice dei key file | sonnet | 1.4 | Test per ogni punto | ✅ |

### Fase 2 — Logica applicativa e contratto GUI (`crates/app`, `ui-api`, `ui-null`)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 2.1 | `ui-api`: stato e azioni per finestra principale, sblocco, editor, popup di ricerca, impostazioni, dialoghi | opus | 0.6, 1.4 | Revisione dell'orchestratore; nessun tipo di framework | ⬜ |
| 2.2 | `app`: macchina a stati (bloccato / sbloccato / in tray), comandi, coda di salvataggio | sonnet | 2.1 | Testato via `ui-null` | ⬜ |
| 2.3 | `ui-null` + test del grafo delle dipendenze (V8) | sonnet | 2.1 | Il test fallisce se una `ui-*` importa `core`/`platform` | ⬜ |
| 2.4 | Impostazioni persistenti: avvio con Windows, avvio a icona, X riduce a icona, minimizza in tray, shortcut, tempi | haiku | 2.2 | — | ⬜ |
| 2.5 | Traduzioni italiano / inglese, cambio lingua dalle impostazioni | haiku | 2.2 | Nessuna stringa visibile fuori dal catalogo | ⬜ |
| 2.6 | Blocco automatico per inattività: configurabile, default 15 min, max 999 (resto da D11) | sonnet | 2.2, D11 | Test con orologio simulato | ⬜ |
| 2.7 | File modificato su disco: ricarica automatica se non ci sono modifiche locali, altrimenti chiede | sonnet | 2.2, 1.2 | Test | ⬜ |

### Fase 3 — Servizi di sistema Windows (`crates/platform`)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 3.1 | Icona nella tray con menu; avvio con Windows | sonnet | 2.2 | — | ⬜ |
| 3.2 | Shortcut globale configurabile (default `Ctrl+Shift+Spazio`) | sonnet | 2.2 | — | ⬜ |
| 3.3 | Auto-type nella finestra che aveva il focus prima del popup | sonnet | 3.2 | Prova su browser, terminale, app native | ⬜ |
| 3.4 | Appunti: copia esclusa dalla cronologia di Windows, cancellazione automatica (tempo da D17) | sonnet | 2.2, D17 | — | ⬜ |
| 3.5 | Custodia della chiave del db legata all'account Windows; avvio già sbloccato senza richieste (D10) | opus | 2.2 | Chiave mai in chiaro su disco; disattivabile; ripiego su master password | ⬜ |
| 3.6 | Windows Hello come conferma, dove richiesto (D11, D25) | opus | 3.5, D11, D25 | — | ⬜ |

### Fase 4 — GUI (`crates/ui-slint`: Slint 1.18.1, renderer software)

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 4.1 | Tema scuro e chiaro, componenti di base, icone | sonnet | 2.1 | memcheck V1 | ⬜ |
| 4.2 | Finestra principale: gruppi / lista / dettagli, tutto navigabile da tastiera | sonnet | 4.1 | memcheck V1 | ⬜ |
| 4.3 | Schermata di sblocco, apertura e creazione db, impostazioni di cifratura | sonnet | 4.1, 1.3 | — | ⬜ |
| 4.4 | Editor entry completo (campi, tag, scadenza, allegati, icone, cronologia) + generatore | sonnet | 4.2 | — | ⬜ |
| 4.5 | TOTP: codice con conto alla rovescia, aggiunta, rimozione | sonnet | 4.4, 1.7 | — | ⬜ |
| 4.6 | Finestra impostazioni e schermata Informazioni con "About Slint" (D34) | sonnet | 4.1, 2.4 | — | ⬜ |
| 4.7 | **Popup di ricerca rapida**. `Invio` non fa nulla. `Ctrl+1` digita username, `Ctrl+Shift+1` lo copia; `Ctrl+2` / `Ctrl+Shift+2` password; `Ctrl+3` / `Ctrl+Shift+3` TOTP. Scorciatoie sempre visibili nel popup | sonnet | 4.1, 3.2, 3.3 | Popup entro il budget V4 | ⬜ |
| 4.8 | Modalità tray a basso consumo: UI rilasciata, memoria restituita | opus | 4.2, 3.1 | memcheck V2 | ⬜ |

### Fase 5 — Ponte app ↔ browser

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 5.1 | Protocollo `ipc`: messaggi, versioni, associazione del browser, cifratura della sessione | opus | 1.10 | `docs/protocol.md` + test | ⬜ |
| 5.2 | Server named pipe nell'app, attivo anche in tray | sonnet | 5.1, 2.2 | memcheck V2 con client connesso | ⬜ |
| 5.3 | `nm-host`: ponte stdio ↔ pipe | sonnet | 5.1 | Eseguibile < 300 KB | ⬜ |
| 5.4 | Registrazione native messaging per Firefox, Chrome, Edge + approvazione del browser nell'app | sonnet | 5.2, 5.3 | — | ⬜ |

### Fase 6 — Estensione (`extension/`) — priorità Firefox, poi Chrome ed Edge

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 6.1 | Scaffolding Manifest V3, build, connessione al native host | haiku | 5.3, D32 | Ping/pong con l'app da Firefox | ⬜ |
| 6.2 | Rilevamento campi username/password: pagine dinamiche, iframe, login in due passaggi | sonnet | 6.1 | Suite di pagine di prova locali | ⬜ |
| 6.3 | Iconcina nel campo + menu a tendina; con una sola corrispondenza compila direttamente | sonnet | 6.2 | UI isolata dalla pagina | ⬜ |
| 6.4 | Compilazione compatibile con React / Vue / Angular | sonnet | 6.3 | Pagine di prova | ⬜ |
| 6.5 | Popup dell'estensione: stato connessione, db bloccato (comportamento da D23), entry del sito | sonnet | 6.1, D23 | — | ⬜ |
| 6.6 | Proposta di salvataggio di nuove credenziali e di aggiornamento della password cambiata | sonnet | 6.4 | — | ⬜ |
| 6.7 | Compilazione del TOTP nei campi del secondo fattore | sonnet | 6.4 | — | ⬜ |
| 6.8 | Revisione di sicurezza: phishing per dominio, iframe di altra origine, permessi minimi | opus | 6.6 | Report + correzioni | ⬜ |
| 6.9 | Verifica completa su Chrome ed Edge | sonnet | 6.8 | Stesse pagine di prova | ⬜ |

### Fase 7 — Passkey

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 7.1 | Autenticatore WebAuthn nel core: chiavi ES256, registrazione, asserzione; salvataggio negli stessi campi di KeePassXC | opus | 1.4 | Verificato contro una libreria relying-party; passkey leggibili da KeePassXC e viceversa | ⬜ |
| 7.2 | Messaggi `ipc` per creazione e uso passkey | sonnet | 7.1, 5.1 | — | ⬜ |
| 7.3 | Estensione: intercetta `navigator.credentials.create/get`; quando un sito crea una passkey la salva nell'app; se l'utente rifiuta passa all'autenticatore di sistema | opus | 7.2, 6.1 | webauthn.io + siti reali, su Firefox e Chrome | ⬜ |
| 7.4 | App: conferma a ogni creazione/uso (modalità da D25) | sonnet | 7.2, D25 | — | ⬜ |
| 7.5 | GUI: elenco passkey, dettaglio, eliminazione | sonnet | 7.1, 4.4 | — | ⬜ |

### Fase 8 — Distribuzione Windows

| ID | Step | Modello | Dipende | Accettazione | Stato |
|----|------|---------|---------|--------------|-------|
| 8.1 | Pacchetto Windows (forma da D29), registrazione native host e avvio automatico | sonnet | 5.4, D29 | Installazione su macchina pulita | ⬜ |
| 8.2 | Estensione: pacchetto per caricamento locale su Chrome/Edge; firma privata Firefox con l'account dell'utente (da configurare insieme) | haiku | 6.9 | — | ⬜ |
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

## Decisioni prese

| # | Tema | Decisione |
|---|------|-----------|
| D1 | Toolkit grafico | **UI unica** per tutti gli OS, tramite framework. Candidati da verificare: GPUI e Slint (più eventuali altri). Scelta su misure reali nella Fase 0. GUI slegata e intercambiabile (V8) |
| D2 | Aspetto | Grafica moderna al livello di KeePassXC, **tema scuro obbligatorio** |
| D3 | Metrica RAM | Colonna "Memoria" di Gestione attività (working set privato). Tetto a finestra aperta = valore di KeePassXC |
| D4 | Picco allo sblocco | Accettato |
| D5 | A icona | Il db resta sbloccato in memoria. Su macOS accettati MB in più, se ne riparla in Fase 9 |
| D6 | Compatibilità | Il file resta pienamente utilizzabile da KeePassXC e app mobili; TOTP e passkey negli stessi campi |
| D7 | File modificato su disco | Ricarica automatica se non ci sono modifiche locali, altrimenti chiede |
| D8 | Formato | Solo KDBX 4; key file supportato |
| D9 | Db aperti | Uno alla volta |
| D10 | Avvio | Il db si sblocca **da solo, senza richieste**, in quanto l'utente ha già fatto l'accesso a Windows |
| D11 | Blocco automatico | Tempo di inattività configurabile: default 15 min, max 999. Blocco anche al blocco schermo di Windows e alla sospensione. Sblocco con Windows Hello, master password come ripiego |
| D12 | Funzioni entry | **Tutte**: campi personalizzati, allegati, tag, scadenza, cronologia, cestino, icone personalizzate, note |
| D13 | Gestione db | Creazione db nuovo, modifica impostazioni di cifratura, cambio master password |
| D14 | Shortcut globale | `Ctrl+Shift+Spazio`, configurabile |
| D15 | Tasti nel popup | `Invio` non fa nulla (sicurezza). `Ctrl+1` / `Ctrl+2` / `Ctrl+3` digitano username / password / TOTP; con `Shift` copiano |
| D16 | Suggerimenti nel popup | Il popup propone in cima le entry che corrispondono alla finestra attiva |
| D17 | Appunti | Svuotati 15 s dopo la copia, tempo configurabile |
| D18 | Browser | Firefox (priorità assoluta), Chrome, Edge |
| D19 | Distribuzione estensione | Firefox: firma privata con l'account dell'utente, da impostare più avanti. Chrome/Edge: caricamento locale |
| D20 | Corrispondenza sito → entry | Stesso dominio registrabile (`login.example.com` combacia con `example.com`); più URL per la stessa entry |
| D21 | "Import" passkey | Quando un sito crea una passkey, l'estensione la intercetta e la salva nell'app |
| D22 | Estensione, extra | Propone salvataggio nuove credenziali, propone aggiornamento password, compila il TOTP |
| D23 | Db bloccato dal browser | Cliccando l'iconcina nel sito, l'estensione fa comparire la richiesta di sblocco dell'app |
| D24 | Conferme per sito | Nessuna: basta l'approvazione una tantum del browser |
| D25 | Ambito passkey | Solo nel browser tramite estensione; provider di sistema di Windows 11 eventualmente in seguito. Conferma con Windows Hello a ogni uso di una passkey |
| D26 | Librerie | Approvate quelle in §2.3, incluso `keepass` per il formato KDBX |
| D27 | Nome | Aegis |
| D28 | Lingua | Italiano e inglese |
| D29 | Pacchetto Windows | Singolo `.exe` portabile che si registra da solo |
| D30 | Git | Repository git, un commit per ogni step chiuso |
| D33 | Framework GUI | **Slint 1.18.1 con renderer software**, scelto dall'utente sul confronto misurato (11,0 MB aperta, 2,8 MB in tray). Renderer fissato esplicitamente nel codice, mai quello predefinito. Conseguenze accettate: niente ombre, albero dei gruppi da costruire, UI scritta nel linguaggio `.slint` |
| D34 | Licenza Slint | Licenza gratuita "royalty-free": l'app deve mostrare "About Slint" in una schermata Informazioni (step 4.6) |
| D35 | Dipendenze extra | `getrandom` approvata come sorgente di casualità |
| D36 | Libreria KDBX | **Opzione C**: copia nostra di `keepass` 0.17.0 nel repository, corretta (azzeramento segreti, allegati, elementi sconosciuti). Dati dell'utente: db con meno di 500 entry, allegati pochi e piccoli (< 1 MB in totale) |
| D37 | Campo `otp` nell'interfaccia | Nascosto dall'elenco dei campi personalizzati: il TOTP si vede e si modifica solo nella sua sezione; nel file resta un campo normale (confermata dall'utente il 2026-11-12) |
| D38 | Custodia per l'avvio già sbloccato (D10) | Su disco, protetta da Windows e legata all'account, va **la chiave derivata che apre solo quel file, non la master password**. Dopo un cambio di master password la custodia decade e la password viene richiesta una volta. Dettagli tecnici allo step 3.5 |
| D39 | Risposte alle domande 37–72 (2026-11-12) | L'utente ha confermato **tutte le raccomandazioni**. Dettaglio nelle righe D40–D46 |
| D40 | Formato e apertura (37, 38, 39, 43, 44, 46, 47, 48) | Campi d'intestazione sconosciuti conservati. Elemento sconosciuto con valore protetto: apertura rifiutata. KDBX 3.x e versioni oltre la 4.1 rifiutati, nessuna conversione. Titolo, username, URL e note mostrati in chiaro anche se marcati protetti. Cestino "attivo" se il file non lo dice. Credenziali cancellate dopo un'apertura fallita. File sotto i 12 byte = "danneggiato" |
| D41 | Unione e ordine nel file (40, 41) | Nessuna funzione di unione ("merge"). Ordine di dati personalizzati, icone personalizzate e oggetti eliminati da rendere stabile allo step 1.5 |
| D42 | Residui in memoria (42) | Accettati i valori non protetti non azzerati; i blocchi interni di Argon2 si valutano allo step 3.5 |
| D43 | Salvataggio (50–57) | File di sola lettura: rifiuto, spiegato nell'interfaccia. File bloccato da altri: l'app riprova qualche volta e poi avvisa (step 2.2). File illeggibile = "modificato su disco", forzabile. Temporanei rimasti: rimossi al salvataggio successivo. Permessi, attributo "nascosto" e data di creazione non ereditati. Collegamento simbolico: risolto prima di salvare (step 1.11). Verifica dopo ogni salvataggio sempre attiva. Accettata la finestra di pochi millisecondi senza blocco del file |
| D44 | TOTP (58, 59) | Steam senza `digits`: 5 caratteri. In lettura si accetta ciò che accetta KeePassXC (cifre fuori da 6–8, `period=0`) (step 1.11) |
| D45 | Db nuovo e cifratura (60–65, 67, 69, 70) | Argon2d predefinito; parametri fissi (10 iterazioni, 64 MiB, parallelismo 4), se ne riparla allo step 4.3. Argon2 0x10 e "nessuna cifratura dei valori protetti" non selezionabili. Tetto alla memoria di Argon2: 4 GiB. Nome del gruppo radice passato dall'app secondo la lingua. "Impostazioni cambiate" aggiornata al cambio di cifratura. Errore dedicato "il file esiste già" (tutto ciò che è codice: step 1.11) |
| D46 | Varie (66, 68, 71, 72) | "Generator" = "Aegis" a ogni salvataggio. L'app salva subito dopo un cambio di master password o di cifratura (step 2.2). Codice di controllo dei key file verificato come fa KeePassXC. `KPXC_RANDOM_SLUG` e `_LAST_MODIFIED` non scritti (codice: step 1.11) |
| D47 | Elenco dei suffissi pubblici (step 1.10) | **Crate `psl`** (opzione A; 2.1.252 al 2026-11-12, MIT/Apache-2.0, elenco compilato nel codice). **Adottata il 2026-11-12** dopo la misura: +745 KB di eseguibile, nessuna memoria privata in più, +13 s a ogni build release; versione fissata `=2.1.252`. Aggiornamento: `cargo update -p psl --precise <versione>`, cambiare il numero in `crates/core/Cargo.toml`, rieseguire i test e la sonda `spikes/psl-weight` |
| D31 | Modelli subagent | Approvata: `sonnet` default, `haiku` boilerplate, `opus` parti critiche |
| D32 | Linguaggio estensione | TypeScript + esbuild |

---

## Domande aperte

Le nuove domande vanno aggiunte qui, numerate da 135 in poi.

| # | Domanda | Raccomandazione | Blocca |
|---|---------|-----------------|--------|
| 73 | Il cestino creato da Aegis si chiama sempre "Recycle Bin" (come KeePassXC in inglese). Tradurlo? | → sì, nome passato dall'app secondo la lingua (come per il gruppo radice) | — |
| 74 | Un testo con caratteri di controllo che un file KeePass non può contenere (es. incollati per errore) viene rifiutato con un errore. Se finissero nel file, KeePassXC non lo aprirebbe più. In alternativa si potrebbero togliere in silenzio. Va bene il rifiuto? | → sì, rifiutare (mai alterare una password senza dirlo) | — |
| 75 | Titolo, username, URL o note fatti **solo** di spazi o a capo vengono salvati vuoti, e letti vuoti anche da file di KeePassXC (limite del lettore XML della libreria; le password non sono toccate). KeePassXC li conserva. Correggere il lettore? | → accettare per ora | — |
| 76 | Spostare un'entry non crea una voce di cronologia ma aggiorna la data di modifica (come KeePassXC). Va bene? | → sì | — |
| 77 | Ripristino dal cestino: l'elemento torna nel gruppo dov'era; se quel gruppo non esiste più o è nel cestino, va nella radice. Va bene? | → sì | — |
| 78 | Eliminare il cestino stesso, o un gruppo che lo contiene, è un'eliminazione definitiva. Va bene? | → sì | — |
| 79 | "Svuota cestino" a cestino disattivato non fa nulla, anche se il gruppo esiste ancora. Va bene? | → sì | — |
| 80 | Ripristinare una versione dalla cronologia: lo stato attuale diventa a sua volta una voce di cronologia e la versione ripristinata resta in elenco (quindi si può annullare). Va bene? | → sì | — |
| 81 | Eliminare voci di cronologia non cambia la data di modifica dell'entry. Va bene? | → sì | — |
| 82 | Ogni voce di cronologia copia anche gli elementi sconosciuti dell'entry (dati di altri programmi che Aegis conserva senza capirli). Va bene? | → sì | — |
| 83 | Un db appena creato ma non ancora scritto su file risulta "con modifiche non salvate". Va bene? | → sì | — |
| 84 | Attivare/disattivare il cestino e cambiare i limiti della cronologia (oggi 10 versioni / 6 MiB se il file non dice altro): oggi si leggono ma non si possono cambiare. Aggiungerlo alle impostazioni del db? | → sì, con lo step 1.5 | — |
| 85 | Estensione: una pagina `https` e una entry salvata con `http://` (o viceversa) oggi non combaciano mai. KeePassXC invece propone la entry `http` su una pagina `https`. Tenere il rifiuto? | → sì | — |
| 86 | Una entry con URL scritto senza `https://` (es. `example.com`) vale come `https`: su una pagina `http://example.com` non viene proposta. Va bene? | → sì | — |
| 87 | Porte diverse (es. `example.com:8443` e `example.com`) non combaciano. Va bene? | → sì | — |
| 88 | Nomi senza dominio (`localhost`, `intranet`) e indirizzi IP combaciano solo se identici. Va bene? | → sì | — |
| 89 | Il percorso dell'URL della entry (es. `example.com/admin`) non esclude mai: serve solo a mettere in cima la entry più precisa. In alternativa si potrebbero nascondere le entry con percorso diverso. Va bene? | → sì | — |
| 90 | I caratteri speciali che KeePassXC accetta negli URL aggiuntivi (`*` come jolly, virgolette per "esattamente questo URL") oggi sono ignorati: quegli URL non combaciano con nulla. Va bene per ora? | → sì, eventualmente più avanti | — |
| 91 | KeePassXC usa anche il sito di una passkey come URL aggiuntivo della entry; Aegis oggi no. Rimandare alla Fase 7 (passkey)? | → sì | 7.1 |
| 92 | Le entry scadute vengono comunque proposte dall'estensione e trovate dalla ricerca. Va bene? | → sì; l'interfaccia le segnalerà come scadute | — |
| 93 | Ricerca: il nome del gruppo radice non fa parte del testo cercato (altrimenti cercare "root" troverebbe tutto). Va bene? | → sì | — |
| 94 | Ricerca: i campi del TOTP non sono cercabili, nemmeno per nome (cercare "otp" non trova le entry che hanno un TOTP). Va bene? | → sì (coerente con D37) | — |
| 95 | Ricerca: i valori dei campi personalizzati **non protetti** sono cercabili. Se un altro programma ha salvato un PIN come campo non protetto, finisce nell'indice in memoria. In alternativa si cercano solo i nomi dei campi. Va bene così? | → sì | — |
| 96 | Ricerca, ordine dei risultati: conta prima "quanto bene" combacia (parola intera > inizio > mezzo), poi "dove" (titolo > username/URL > note). Quindi un username che inizia col testo cercato batte un titolo che lo contiene nel mezzo. Va bene? | → sì; si potrà ritoccare usando il popup vero | 4.7 |
| 97 | Ricerca: le note sono indicizzate per intero, senza limite di lunghezza. Va bene? | → sì (db piccolo) | — |
| 98 | Ricerca senza testo: tutte le entry in ordine alfabetico di titolo. Le entry della finestra attiva in cima (D16) le aggiunge il popup. Va bene? | → sì | — |
| 99 | TOTP: un indirizzo `otpauth://` di tipo diverso da "a tempo" (es. `hotp`, a contatore) viene rifiutato con un errore. KeePassXC lo legge comunque come codice a tempo e mostra un codice sbagliato. Tenere il rifiuto? | → sì | — |
| 100 | TOTP con segreto vuoto o non valido: Aegis dà errore; KeePassXC mostra un codice senza senso. Tenere l'errore? | → sì | — |
| 101 | TOTP Steam senza numero di cifre: avevi deciso 5 caratteri (D44). Verificato ora che KeePassXC 2.8.0 ne mostra 6. Riguarda solo indirizzi scritti a mano (KeePassXC scrive sempre il numero). Restare a 5 o allinearsi a 6? | → restare a 5 (è quello che usa Steam) | — |
| 102 | TOTP: per dare lo stesso codice di KeePassXC, Aegis ora ne copia anche le stranezze di lettura: `SHA-256` scritto col trattino viene letto come SHA-1 e `STEAM` in maiuscolo come codice normale (prima Aegis li capiva "bene", ma mostrava un codice diverso da KeePassXC). Va bene? | → sì, stesso codice di KeePassXC | — |
| 103 | Un db esistente con memoria Argon2 sopra i 4 GiB si apre, ma non si può cambiargli nessun'altra impostazione di cifratura senza abbassare anche la memoria. Accettare il valore alto se è quello già nel file? | → sì | 4.3 |
| 104 | Key file moderni (XML 2.0) malformati in altri modi (dati non esadecimali, versione sconosciuta, chiave di lunghezza sbagliata): KeePassXC li rifiuta o li aggiusta; Aegis calcola comunque una chiave dal testo, quindi un db protetto così da Aegis non si aprirebbe in KeePassXC. Rifiutarli come "key file danneggiato"? | → sì | — |
| 105 | (già implementato con l'1.5: rifiuto, in attesa di conferma) Il nome del db non veniva controllato per i caratteri che un file KeePass non può contenere (il nome del gruppo radice e i testi delle entry sì). Controllarlo allo stesso modo? | → sì | — |
| 106 | Un tag che contiene virgola, punto e virgola o tabulazione (i separatori dei tag nel file) viene rifiutato con un errore. KeePassXC toglie quei caratteri in silenzio ("a,b" diventa "ab"). Tenere il rifiuto? | → sì | — |
| 107 | I tag di una entry vengono salvati in ordine alfabetico, senza doppioni e separati da virgola, come fa KeePassXC (prima la nostra libreria usava il punto e virgola). Un file di un altro programma viene riordinato solo quando si toccano i tag. Va bene? | → sì | — |
| 108 | Icone personalizzate: Aegis accetta solo immagini PNG e le salva così come sono, senza limite di dimensione. KeePassXC le riduce a 128×128. Mettere un tetto (es. 256 KB) e far ridimensionare all'interfaccia? | → sì, tetto di 256 KB; il ridimensionamento si decide con la GUI (step 4.4) | 4.4 |
| 109 | Disattivare il cestino cambia solo l'impostazione: il gruppo del cestino resta dov'è col suo contenuto e torna in uso se lo si riattiva. KeePassXC chiede se eliminarlo o tenerlo. Va bene? | → sì; l'interfaccia potrà proporre di svuotarlo | — |
| 110 | Eliminando un'icona personalizzata, le entry che la usavano tornano all'icona standard della chiave e i gruppi a quella della cartella (come KeePassXC): l'icona standard che avevano prima non si può recuperare. Va bene? | → sì | — |
| 111 | Cambiare l'icona di una entry conta come modifica e crea una voce di cronologia (come KeePassXC). Va bene? | → sì | — |
| 112 | Nome del db, descrizione e username predefinito fatti solo di spazi vengono salvati vuoti (stesso limite della domanda 75). Va bene? | → sì | — |
| 113 | L'elenco di tutti i tag è ordinato senza distinguere maiuscole e coi numeri per valore, ma senza le regole della lingua per le lettere accentate che usa KeePassXC. Va bene? | → sì | — |
| 114 | Il campo `otp` si può aggiungere, rinominare o eliminare anche con le funzioni dei campi personalizzati (il core non lo impedisce; nell'interfaccia resta nascosto, D37). Impedirlo nel core, lasciando solo le funzioni dedicate al TOTP? | → sì: rifiutare con un errore dedicato per `otp`, `TOTP Seed`, `TOTP Settings` e `TimeOtp-*`, lasciando solo le funzioni dedicate al TOTP. KeePassXC invece lo permette. Oggi: permesso | — |
| 120 | Estensione: un sito con un dominio di primo livello che non è nell'elenco dei suffissi (es. uno appena nato) combacia solo se l'indirizzo è identico: i suoi sottodomini non vengono riconosciuti come "stesso sito" finché non aggiorniamo l'elenco. La regola standard li riconoscerebbe comunque. Tenere la scelta prudente? | → sì | — |
| 121 | L'elenco dei suffissi è quello del giorno in cui è uscita la versione di `psl` che usiamo: i suffissi nuovi arrivano solo aggiornando la crate a mano. Controllare e aggiornare a ogni rilascio di Aegis? | → sì | 8.1 |
| 122 | **Allegati in memoria.** Oggi, a db sbloccato, tutti gli allegati stanno in RAM (misurato: la RAM a regime cresce esattamente della loro dimensione totale: +1 MB con 1 MB di allegati, +100 MB con 100 MB; picco 4× in apertura e 6× in salvataggio). Il piano chiedeva di caricarli solo su richiesta. Farlo significa rileggere e decifrare tutto il file a ogni lettura di un allegato e a ogni salvataggio: molto più complesso, e tocca proprio il salvataggio sicuro. Lasciarli in RAM o caricarli su richiesta? | → lasciarli in RAM: coi tuoi dati (< 1 MB di allegati) costa circa 1 MB; se un giorno servisse, si fa come step a parte senza cambiare l'API | 1.6 |
| 123 | Nei nomi degli allegati nuovi sono rifiutati `/`, `\` e i caratteri di controllo (un nome così, usato come nome di file all'esportazione, potrebbe finire fuori dalla cartella scelta). KeePassXC accetta tutto. Quelli già presenti in un file si leggono comunque. Va bene? | → sì | — |
| 124 | Gli allegati di una entry restano nell'ordine in cui sono stati aggiunti; KeePassXC li riscrive in ordine alfabetico. Va bene? | → sì; l'interfaccia può ordinarli a video | — |
| 125 | Aggiungere un allegato con un nome già presente nella entry è un errore; per cambiarne il contenuto c'è "sostituisci". Va bene? | → sì | — |
| 126 | Gli allegati nuovi sono sempre marcati "protetti" (come quelli scritti da KeePassXC nei file di prova). Va bene? | → sì | — |
| 127 | Due allegati identici già presenti in doppia copia in un file di un altro programma restano due copie finché non li si tocca (KeePassXC le unirebbe al salvataggio). Va bene? | → sì | — |
| 128 | Ogni modifica a un allegato crea una voce di cronologia che contiene anche gli allegati di prima: un allegato grande sostituito più volte riempie la cronologia fino al limite (6 MiB), poi le versioni più vecchie vengono eliminate. Va bene? | → sì | — |
| 129 | TOTP: un indirizzo `otpauth://` incollato con spazi o a capo ai lati viene ripulito prima di salvarlo (altrimenti KeePassXC non lo leggerebbe). Un campo già salvato con uno spazio davanti risulta "TOTP non valido", come in KeePassXC. Va bene? | → sì | — |
| 130 | TOTP: Aegis scrive sempre nel formato moderno (campo `otp`). Se una entry aveva il TOTP in un formato vecchio (`TOTP Seed` + `TOTP Settings`, plugin KeeOtp), modificandolo viene convertito; KeePassXC in certi casi lo lascerebbe nel formato vecchio. Chi usa programmi molto vecchi non lo leggerebbe più. Va bene? | → sì | — |
| 131 | TOTP: rimuovere o sostituire il TOTP toglie anche i campi del plugin di KeePass 2 (`TimeOtp-*`). KeePassXC li lascia, e il TOTP "rimosso" può ricomparire da lì. Tenere la scelta di Aegis? | → sì | — |
| 132 | TOTP: un campo TOTP con dentro qualcosa di illeggibile viene segnalato come "TOTP non valido"; KeePassXC lo tratta come "nessun TOTP". Siccome l'interfaccia nasconde quel campo (D37), senza la segnalazione resterebbe invisibile e non correggibile. Va bene? | → sì | — |
| 133 | TOTP dei campi del plugin di KeePass 2 con numeri fuori scala (cifre 0 o oltre 10, periodo 0): errore. Va bene? | → sì | — |
| 134 | TOTP: modificando un indirizzo importato (es. etichetta `Acme:bob`), Aegis conserva etichetta ed emittente originali; KeePassXC li sostituirebbe con titolo e username della entry. Va bene? | → sì | — |

---

## Log

| Data | Step | Esito | Note |
|------|------|-------|------|
| 2026-11-11 | — | Piano creato | Cartella vuota, toolchain presente: rustc/cargo 1.99.1. Nessun repository git. |
| 2026-11-11 | — | Misura di riferimento | KeePassXC sulla macchina dell'utente, finestra aperta, stato di inattività non controllato: working set privato **21,1 MB** (= colonna "Memoria" di Gestione attività), working set totale 66,6 MB, memoria privata allocata 94,6 MB, picco 135,8 MB. La stima iniziale dell'orchestratore ("60–150 MB") valeva per memoria allocata e working set totale, non per la metrica dell'utente. Da rimisurare col protocollo della Fase 0. |
| 2026-11-11 | — | Risposte dell'utente integrate | Vedi *Decisioni prese*. Cambi rispetto alla prima versione del piano: abbandonato Win32 puro a favore di un framework con UI unica; aggiunto V8 (GUI intercambiabile) con crate `ui-api` / `ui-*` / `ui-null`; V1 portato al tetto di KeePassXC; Fase 0 riscritta come ricerca + prototipi + misure delegati a subagent, con decisione finale dell'utente; aggiunti creazione db, cambio cifratura, traduzioni IT/EN, icone personalizzate. Restano 10 domande aperte. Nessun codice scritto. |
| 2026-11-11 | — | Domande chiuse | L'utente ha confermato tutte le raccomandazioni per D11 (parte restante), D16, D17, D20, D23, D25, D26, D29, D30, D32. Nessuna domanda aperta. In attesa del via libera per la Fase 0. |
| 2026-11-11 | 0.1 | ✅ | Repository git (branch `main`), workspace Cargo con 8 crate vuote (`core`, `ipc`, `platform`, `app`, `ui-api`, `ui-null`, `aegis`, `nm-host`), profilo release (opt 3, LTO fat, panic abort, strip), lint di workspace, `.gitignore` che esclude i `.kdbx` fuori da `testdata/`. Build, clippy `-D warnings` e test verdi. Nessuna dipendenza esterna. Nessuna deviazione. |
| 2026-11-11 | 0.3 | ✅ | `tools/memcheck` (unica dipendenza: `windows` 0.62.2). Modalità `run` (avvia, misura avvio, campioni a/b/c/d, chiude solo ciò che ha avviato) e `attach` (sola lettura con `--no-scroll --no-minimize`). Usa solo `PostMessageW`: non tocca mouse, tastiera o focus. Soglie `--max-open-mb` / `--max-tray-mb` con codice d'uscita 1. Working set privato verificato identico al contatore di sistema (2.764.800 byte su entrambi). Provato su `charmap.exe`: 2,5 MB, avvio 587 ms. Limiti: solo Windows 11; le app "pacchettizzate" (es. Blocco note) vanno misurate con `attach`; lo scorrimento simulato può non funzionare su app che non gestiscono `WM_MOUSEWHEEL` sulla finestra principale. Aggiunta non prevista: flag `--settle-secs`. |
| 2026-11-11 | — | Seconda misura KeePassXC | In sola lettura, processo riavviato rispetto alla prima misura: working set privato **2,6 MB**, working set totale 48,0 MB, memoria allocata 92,5 MB, picco 212 MB. Stato della finestra non controllato (probabilmente a icona). Conferma R1: la stessa app oscilla tra 2,6 e 21,1 MB sulla metrica ufficiale a seconda di quanto Windows l'ha ripulita, mentre la memoria allocata resta ~93 MB. Il tetto V1 va quindi fissato rimisurando KeePassXC col protocollo completo allo step 0.5, a finestra aperta. |
| 2026-11-11 | 0.2 | ✅ | `docs/gui-research.md`. Rosa: **Slint 1.18.1**, **GPUI** (via gpui-component / "GPUI Kit" 0.9.1), **iced 0.14 + tiny-skia**. Dati di terzi, nessuno misurato da noi: i renderer GPU sforano quasi tutti (Slint FemtoVG 33–61 MB, iced/egui/Makepad > 120 MB); GPUI 19,0 MB a finestra nascosta e 24,8 sotto carico; Slint col renderer software 14–22 MB. Da Slint 1.18 il renderer Skia predefinito su Windows usa DX12 e supera i 150 MB: il renderer va sempre fissato esplicitamente. Slint non ha un widget albero; GPUI sì. Slint dichiara che la memoria non viene restituita dopo la distruzione della UI. **Rischio GPUI:** non è pubblicato su crates.io dal produttore in versione aggiornata; i pacchetti correnti passano da snapshot comunitari (`gpui-pre`) con versione bloccata — provenienza da verificare nel prototipo. Licenze: Slint GPL-3.0 oppure gratuita con schermata "About" obbligatoria; GPUI Apache-2.0; iced MIT. |
| 2026-11-11 | 0.4 | ✅ | Tre prototipi della stessa schermata (`spikes/SPEC.md`) in `spikes/gui-slint` (3 varianti di renderer), `spikes/gui-iced`, `spikes/gui-gpui`. Tutti compilano, mostrano il layout completo, vanno in tray e tornano (ripristino provato solo via timer, non con clic reale). Smentite della ricerca: Slint **restituisce** quasi tutta la memoria alla distruzione della UI coi renderer CPU; l'eseguibile Slint software è 8,7 MB, non 3,5–4; gpui-component recente **non** è usabile col GPUI ufficiale; `QuitMode::Explicit` non esiste in GPUI 0.2.2. GPUI: usato il pacchetto ufficiale Zed 0.2.2 + gpui-component 0.5.1; `gpui-pre` (snapshot ripubblicato dal manutentore di gpui-component) non provato. |
| 2026-11-11 | 0.5 | ✅ | `docs/gui-spike.md`. Numeri nella sezione *Esito Fase 0*. Slint software e iced rimisurati dall'orchestratore: valori confermati (11,0 / 2,8 MB e 15,1 / 4,3 MB). Screenshot visti dall'orchestratore: resa molto simile tra i tre. KeePassXC non rimisurato col protocollo completo (non più necessario: i candidati CPU stanno sotto i 20 MB). Limite della prova: i prototipi non hanno db, indice di ricerca né server per il browser, che nell'app vera aggiungono qualche MB. |
| 2026-11-11 | 0.6 | ✅ | L'utente ha scelto **Slint con renderer software** (D33). Aperta la domanda 34 sulla licenza Slint, non bloccante fino alla Fase 4. |
| 2026-11-11 | 1.9 | ✅ | `aegis_core::pwgen`: `generate(&Options) -> Result<Password, Error>` e `entropy_bits`. Opzioni: lunghezza, minuscole, maiuscole, cifre, simboli, esclusione caratteri ambigui, almeno un carattere per classe. Estrazione senza distorsione (rejection sampling) e rimescolamento Fisher–Yates; password e buffer azzerati al rilascio. Dipendenze: `getrandom` 0.4.3 (non nell'elenco di D26, segnalata all'utente), `zeroize` 1.9.1. 20 test. Codice rivisto dall'orchestratore. |
| 2026-11-11 | — | Risposte | D34: licenza Slint royalty-free con schermata "About Slint". D35: `getrandom` approvata. Nessuna domanda aperta. |
| 2026-11-11 | 0.7 | ✅ | `docs/kdbx-spike.md`, codice in `spikes/kdbx/`, db di prova in `testdata/` (7 generati con la libreria, 4 con `keepassxc-cli` 2.8.0; password in `testdata/README.md`). Libreria `keepass` 0.17.0 (MIT, rilasciata 2026-10-19, nessun `unsafe`, 73 dipendenze; 4 versioni in 5 settimane → fissare la versione esatta). **Funziona:** apertura con password / key file / entrambi; scrittura KDBX 4.1 accettata da `keepassxc-cli` con allegati identici al byte; salvataggio su qualsiasi `Write` (quindi salvataggio atomico fattibile). **Numeri:** ~2 KiB di RAM per entry (5.000 entry ≈ 10 MiB); i 64 MiB di Argon2 sono un picco restituito subito; apertura 60–150 ms e salvataggio 60–160 ms con parametri KDF leggeri. **Difetti:** non scrive KDBX 4.0 (va forzato 4.1); tutti gli allegati restano in RAM; segreti in chiaro sullo heap e copie residue dopo il rilascio (password dell'entry, master password, allegato); un elemento XML sconosciuto in un gruppo o un campo d'intestazione sconosciuto fa fallire l'apertura; altrove gli elementi sconosciuti vengono scartati in silenzio al salvataggio; eliminando una di due entry che condividono un allegato lo si perde per entrambe (evitabile chiamando `remove_unused_attachments()` subito dopo l'apertura); ordine della cronologia invertito; differenze cosmetiche (separatore dei tag, frazioni di secondo). **Non verificato:** db con Argon2 scritto interamente da KeePassXC; altri client (KeePass 2.x, KeePassDX, interfaccia di KeePassXC); il test sugli elementi sconosciuti è stato fatto su una copia modificata della libreria. Aperta la domanda 36. |
| 2026-11-11 | — | Pausa | L'utente ha chiesto di fermarsi alla fine dello step 0.7. Nessun subagent in esecuzione. Ripresa: domanda 36, poi step 1.1. |
| 2026-11-11 | — | Ripresa | L'utente ha risposto alla domanda 36: opzione C (D36), db < 500 entry, allegati < 1 MB. Aggiunto lo step 1.0 (copia corretta della libreria) prima dell'1.1. |
| 2026-11-11 | 1.0 | ✅ | `vendor/keepass`: copia di `keepass` 0.17.0 (checksum verificato, modifiche elencate in `VENDORED.md`). Corretti: azzeramento dei buffer intermedi (nuovo `src/secure.rs`, compressione riscritta, pulizia dello stack dopo apertura/salvataggio); allegati condivisi; ordine della cronologia; campi d'intestazione ed elementi XML sconosciuti conservati (figli diretti di `KeePassFile`, `Meta`, `Root`, `Group`, `Entry`; negli elementi più interni vengono ancora scartati, elenco in `VENDORED.md`); file 4.0 salvati come 4.1 con `save_upgrades_format()`; campi dell'entry in ordine stabile (`IndexMap`). Tolti `totp`, strumenti CLI, challenge-response, merge: 101 → 60 crate. **Residui di segreti dopo il rilascio (scansione della memoria, debug e release): 0** per password dell'entry, master password, allegato, hash della password, chiave composta (prima: 1 / 0 / 3–4 / 1 / 0). Non eliminati: valori non protetti, blocchi interni di Argon2, percorso KDB. Test: 74 della libreria + 8 regressioni (tutte falliscono sull'originale) + 15 round-trip + 1 igiene; `keepassxc-cli` 2.8.0 accetta tutti i file riscritti. Non verificato: interfaccia di KeePassXC, KeePass 2.x e client mobili. Gate rieseguiti dall'orchestratore. Due db di prova nuovi in `testdata/`. Aperte le domande 37–42, non bloccanti. |
| 2026-11-11 | 1.1 | ✅ | `aegis_core::vault`: `Credentials` (password e/o key file, azzerate al rilascio), `Vault::open` / `open_reader` / `open_path`, `lock()`, viste in sola lettura su gruppi, entry e metadati, impostazioni di cifratura come dati semplici, accesso ai segreti separato (`password()`, `field_secret()` → `SecretString` azzerata al rilascio). Nessun tipo di `keepass`, `chrono` o `uuid` nell'API pubblica. Il db della libreria resta in memoria dietro l'handle, senza secondo modello (db dell'utente < 500 entry). Solo KDBX 4.0/4.1: 3.x e KDB rifiutati con errore specifico prima di derivare la chiave. Errori distinti per credenziali sbagliate, file danneggiato, versione non supportata, I/O. **Residui dopo `lock()` (debug e release): 0** per master password, password dell'entry, key file. 52 test + 1 di igiene; provati AES-KDF, Argon2d/id, AES-256, ChaCha20, Twofish, flussi interni Salsa20/ChaCha20, key file da solo, file 4.0. Aggiunte alla copia di `keepass`: sei accessori in sola lettura (`VENDORED.md` §8). Gate rieseguiti dall'orchestratore. Aperte le domande 43–49, non bloccanti; riformulata la 39. |
| 2026-11-11 | 1.2 | ✅ | `Vault::save_to` (in memoria) e nuovo `VaultFile` (db + percorso + impronta del file): `open`, `save`, `save_as`, `disk_state(Quick/Full)`. Salvataggio atomico: file temporaneo nella stessa cartella, `sync_all`, rilettura byte per byte, verifica riaprendo con le stesse credenziali e confronto col db in memoria, poi `rename` (su Windows `std::fs::rename` sostituisce il file esistente in modo atomico: letto nel sorgente di std 1.99.1 e provato sulla macchina; nessuna chiamata Win32 nel core). Rilevamento modifiche: dimensione + data + SHA-256; il salvataggio rifiuta (`ChangedOnDisk`) se il file è cambiato, salvo forzatura. **Prove di interruzione:** scrittura troncata in circa 60 punti (intestazione, payload, ultimi byte), errori di flush / sync / rilettura / rename, crash simulato con temporanei rimasti: in tutti i casi il file originale resta identico e apribile. Tempi (release): salvataggio 66–221 ms senza verifica, 127–427 ms con verifica (una derivazione della chiave in più). Residui dopo salvataggio e `lock()`: 0. `keepassxc-cli` apre i file salvati (4.0 → 4.1 compreso), output identico. Non provati davvero: cartella resa non scrivibile coi permessi, percorsi Unix, collegamenti simbolici. Tracciamento "modifiche non salvate" rimandato all'1.4. 113 test nel core. Gate rieseguiti dall'orchestratore. Domande 50–57. |
| 2026-11-11 | 1.7 | 🔄 parte pura | Anticipata rispetto al piano perché indipendente dall'1.4: `aegis_core::totp` (`TotpConfig`: `parse` di URI `otpauth://` o segreto base32, `to_uri`, `code_at`, `next_code_at`, `seconds_remaining`). SHA-1/256/512, 6–8 cifre, periodo variabile, variante Steam. URI non modificati restituiti identici byte per byte, parametri sconosciuti conservati. Segreti azzerati al rilascio. 34 test: tutti i vettori RFC 6238 e RFC 4226; sei confronti con `keepassxc-cli` 2.8.0 (stesso codice allo stesso istante, Steam compreso) fissati in un test. Nuova dipendenza: `sha1` 0.11.0 (già approvata in D26), nessun'altra crate aggiunta. Manca: aggancio alle entry. Domande 58–59. |
| 2026-11-11 | — | Risposte e pausa | Domanda 45: "ok" → D37 (interpretazione da confermare). Domanda 49: l'utente non l'ha capita, da rispiegare. L'utente ha chiesto di fermarsi dopo 1.2 e 1.7. |
| 2026-11-12 | — | Ripresa e risposte | D37 confermata. Domanda 49 chiusa: opzione B → D38 (su disco la chiave derivata, non la master password). Avviato lo step 1.3. |
| 2026-11-12 | 1.3 | ✅ | `Vault::create` / `VaultFile::create` (KDBX 4.1, mai sopra un file esistente), cambio credenziali (`set_password`, `remove_password`, `set_key_file`, `remove_key_file`, `set_credentials`; almeno una deve restare; vecchie azzerate subito; `MasterKeyChanged` aggiornato), `set_crypto_settings` con validazione (`CryptoSettings::validate`, `SettingError`; limiti presi dall'interfaccia di KeePassXC 2.8.0), nuovo tipo `KeyFile` con `generate()` (formato XML 2.0, identico byte per byte a un key file scritto da KeePassXC) e `write_new`. Default di un db nuovo come KeePassXC (letti nei sorgenti 2.8.0): AES-256, Argon2d 10 iterazioni / 64 MiB / 4 lane, GZip, ChaCha20 interno; radice "Root", cestino attivo ma non creato. Nessuna modifica a `vendor/keepass`, nessuna dipendenza nuova. **Scoperte:** KeePassXC rifiuta i file scritti da noi con Argon2 0x10 (chiave calcolata diversa: quale delle due parti sbagli non è verificato) e i file senza cifratura dei valori protetti: entrambi rifiutati come impostazione. `keepassxc-cli` 2.8.0 apre db nuovi (password, key file, entrambi), db dopo ogni cambio di credenziali e dopo ogni combinazione cifrario/KDF/compressione. Residui in memoria dopo cambio e `lock()`: 0 (debug e release). Tempi coi default: salvataggio ~170 ms, apertura ~160 ms. 136 test nel core (+23). Non verificato: interfaccia di KeePassXC, KeePass 2.x, client mobili, Argon2 con memorie molto grandi. Diff rivisto e gate rieseguiti dall'orchestratore. Domande 60–72. |
| 2026-11-12 | — | Risposte | L'utente ha confermato tutte le raccomandazioni delle domande 37–72 → D39–D46. Nessuna domanda aperta. Aggiunto lo step 1.11 per gli adeguamenti di codice che ne derivano. |
| 2026-11-12 | 1.4 | ✅ | Nuovi moduli `vault/edit.rs` e `vault/history.rs`. Entry: `create_entry`, `update_entry`, `move_entry`, `delete_entry`, `restore_entry`. Gruppi: `create_group`, `rename_group`, `move_group` (mai dentro sé stesso, radice fissa), `delete_group`, `restore_group`. Cestino creato alla prima eliminazione ("Recycle Bin", icona 43, ricerca e auto-type disattivati), `empty_recycle_bin`; eliminazione definitiva con `DeletedObject` per ogni elemento. Cronologia: stato precedente salvato a ogni modifica reale, limiti `HistoryMaxItems` / `HistoryMaxSize` rispettati, viste delle versioni (`VersionView`), ripristino ed eliminazione di versioni. `has_unsaved_changes` su `Vault` e `VaultFile`. Errori tipizzati (`EditError`); un'operazione fallita non cambia nulla. Comportamenti presi da prove con `keepassxc-cli` 2.8.0 (date, `PreviousParentGroup`, cestino); **limiti di cronologia e casi limite del cestino ricostruiti a memoria, non confrontati col programma**. Copia di `keepass` (`VENDORED.md` §9): tre accessori e due correzioni con test di regressione (genitore delle versioni di cronologia dopo uno spostamento; valori fatti solo di spazi Unicode non ASCII). Difetto non risolto: valori non protetti fatti solo di spazi/a capo letti come vuoti (domanda 75). Interoperabilità nei due sensi con `keepassxc-cli` verificata (db modificato da Aegis letto da KeePassXC e viceversa). Residui in memoria: 0 (debug e release). 206 test nel core (+70). Non verificato: interfaccia di KeePassXC, KeePass 2.x, client mobili. **Nota su D46:** `keepassxc-cli` non sovrascrive "Generator" quando modifica un db (la premessa della domanda 66 valeva forse solo per l'interfaccia grafica); la decisione dell'utente resta valida. Diff rivisto e gate rieseguiti dall'orchestratore. Domande 73–84. |
| 2026-11-12 | 1.8 | 🔄 finito, non unito | Worktree `.claude/worktrees/agent-ac91ee3e11fc08405`. `aegis_core::search`: `SearchIndex::build` / `build_with` / `rebuild` / `search`, `SearchOptions`, `SearchHit` (id, punteggio, campi che combaciano). Sottostringa, senza maiuscole né accenti (tabella a mano: Latin-1 e Latin Extended-A), più parole in AND, cestino escluso per default. Punteggio = somma per termine del massimo di (qualità 100/80/60/30 × peso del campo: titolo 10, username 5, URL 5, tag 4, percorso 4, campo personalizzato 3, note 2). Mai password, valori protetti o campi TOTP nell'indice (test). **Misure del subagent, release, dati sintetici, non rieseguite dall'orchestratore:** 5.000 entry: ricerca peggiore 2,7 ms (V4: < 5 ms), costruzione 5–11 ms, indice 1,2–1,6 MiB; 500 entry: 0,27 ms, circa 0,4–1 ms, 121–164 KiB. 28 test. Nessuna dipendenza nuova. Limiti da sistemare all'unione: `EnableSearching` dei gruppi non rispettato (manca il getter nelle viste); titolo/username/URL/note indicizzati anche se il db li marca protetti. Domande 93–98. |
| 2026-11-12 | 1.10 | 🔄 finito, non unito | Worktree `.claude/worktrees/agent-a94bca75ed2d5a3ab`. `aegis_core::urlmatch`: `SiteUrl::parse` / `match_entry_url` / `best_match`, `match_urls`, `Vault::find_entries_for_url` (ordinate per qualità `SameHostAndPath` > `SameHost` > `SameDomain`, cestino escluso). Regole prudenti: solo http/https, schema e porta devono coincidere, IP e nomi a un'etichetta solo se identici, userinfo e barra rovesciata gestiti come i browser, IDN confrontati in forma punycode, mai panico su input ostile. URL aggiuntivi letti dai campi `KP2A_URL*` come KeePassXC 2.8.0 (`Entry::getAdditionalUrls`). Parser di URL e punycode nostri, nessuna dipendenza. **Suffissi pubblici: elenco provvisorio a mano**, dietro una sola funzione (`registrable_domain`); da sostituire con `psl` (D47). 16 test. Non verificato: confronto con KeePassXC su siti reali. Domande 85–92. |
| 2026-11-12 | — | Difetto del repository | In un checkout nuovo (worktree) `testdata/spike.keyx` esce con fine riga CRLF e un test dell'1.3 fallisce; nell'albero principale passa. Correzione prevista all'unione: `.gitattributes` con `testdata/** -text`. |
| 2026-11-12 | — | Risposta e pausa | Elenco dei suffissi pubblici: opzione A → D47 (`psl`, con misura del peso prima dell'adozione). L'utente ha chiesto di non avviare nuovi subagent, attendere quelli in corso e fermarsi. |
| 2026-11-12 | 1.11 | ✅ | Interrotto a metà dal limite d'uso e ripreso dallo stesso subagent. (1) **Collegamento simbolico**: il salvataggio risolve la catena di link (`resolve_link`, massimo 40 passi) e scrive sul file vero, il link resta un link; provato con symlink di file su Windows. (2) **TOTP letto come KeePassXC 2.8.0** (`Totp.cpp`, `Base32.cpp` e prove): cifre portate a 1–10, periodo a 1–86400, stesse regole su algoritmo, encoder, segreto e parametri ripetuti; **146 indirizzi danno lo stesso codice di `keepassxc-cli`**; in scrittura restano i limiti di prima; tolte quattro varianti non più usate di `totp::Error`. (3) **Tetto Argon2** 4 GiB per le impostazioni nuove; l'apertura non valida mai. (4) **"Generator" = "Aegis" a ogni salvataggio**, ripristinato se il salvataggio fallisce. (5) **`CreateOptions`** (`root_group_name`, default "Root") come quarto argomento di `Vault::create` / `VaultFile::create`; `Error::InvalidText` per nomi non validi. (6) **`Error::AlreadyExists`** per la creazione su un percorso occupato. (7) **Codice di controllo dei key file** verificato come `FileKey::loadXml` (in `vendor/keepass/src/key/mod.rs`, `VENDORED.md` §10, con test di regressione): `Error::CorruptKeyFile` in apertura e in salvataggio; 19 casi confrontati con `keepassxc-cli`. Corretto anche il trattamento degli spazi Unicode nei key file. 234 test nel core (+28). Nessuna dipendenza nuova. Non verificato: link su Unix e giunzioni di Windows, file reale con Argon2 oltre 4 GiB, codici TOTP da 10 cifre su macOS/ARM. Diff rivisto (key file e link) e gate rieseguiti dall'orchestratore. Domande 99–105. |
| 2026-11-12 | — | Pausa | Nessun subagent in esecuzione. 1.8 e 1.10 restano nei worktree, da unire alla ripresa. Aggiunto `/.claude/worktrees/` a `.gitignore`. |
| 2026-11-12 | 1.8, 1.10 | Uniti a `main` | Copiati i moduli `search` e `urlmatch` dai worktree (poi rimossi), adeguata una chiamata alla nuova firma di `Vault::create`. Aggiunto `.gitattributes` (`testdata/** -text`) per il difetto dei fine riga. Gate rieseguiti sul risultato: verdi, 278 test nel core. **Tempi della ricerca rimisurati dall'orchestratore (release, dati sintetici):** 5.000 entry: caso peggiore 2,0 ms, costruzione 5,5–7,7 ms, indice 1,2–1,6 MiB; 500 entry: 0,18 ms, 0,25–1,2 ms, 121–164 KiB. 1.8 chiuso (restano i due limiti affidati all'1.5); 1.10 resta aperto fino all'adozione di `psl`. Avviati 1.5 e l'adozione di `psl`. |
| 2026-11-12 | 1.10 | ✅ | Adottata `psl` 2.1.252 (D47) al posto dell'elenco provvisorio, dietro la stessa funzione `registrable_domain`. Scheda: MIT/Apache-2.0, una sola dipendenza transitiva (`psl-types` 2.0.11), entrambe `no_std` con `forbid(unsafe_code)`, nessun build script, elenco di 10.415 regole già generato nei sorgenti, sezioni ICANN e privata comprese (`github.io`, `blogspot.com` sono suffissi). Mantenuta la regola prudente: suffisso non in elenco → solo host identico (`Suffix::is_known`). L'elenco è in Unicode e noi confrontiamo in punycode: aggiunto `punycode::decode` (RFC 3492), usato solo per cercare il suffisso dei domini internazionali. **Peso (sonda console `spikes/psl-weight`, profilo release del workspace, misure del subagent):** eseguibile +745 KB (151 → 897 KB); working set privato invariato (360–420 KB in entrambe le varianti: l'elenco è codice dell'eseguibile, non memoria allocata); working set totale circa +0,2 MB; 60–100 ns per chiamata (prima 353–505 ns); **compilazione release +13 s** (l'LTO ricompila l'elenco a ogni build). Giudicato accettabile dall'orchestratore rispetto a V1/V2; `nm-host` non dipende da `core` e non ne risente. 20 test in `urlmatch` (+4: `nsw.edu.au`, `*.ck`, `*.kawasaki.jp`, 15 suffissi privati, `.рф`, `.中国`, input ostile). 282 test nel core; clippy e test rieseguiti dall'orchestratore nel worktree. **Non verificato:** memoria dentro l'app vera ridotta a icona (da ricontrollare con memcheck allo step 5.2); host internazionali scritti in forma Unicode non normalizzata (ricadono nel caso prudente). Domande 120–121. |
| 2026-11-12 | 1.5 | ✅ | Nuovi moduli `vault/custom.rs`, `icons.rs`, `dbsettings.rs`. **Campi personalizzati**: aggiunta, valore, rinomina, eliminazione, cambio di protezione; nomi vuoti, duplicati o standard rifiutati; `FieldInfo::is_totp()` per l'interfaccia. **Tag**: `set_tags`, `add_tag`, `remove_tag`, `all_tags`; regole di KeePassXC (ordinati, senza doppioni, separati da virgola). **Scadenza**: `set_expiry`, `is_expired_at(now)` senza orologio interno. **Icone**: standard (0–68) per entry e gruppi; personalizzate solo PNG, riuso se i byte sono identici, eliminazione con ritorno all'icona standard. **Impostazioni del db**: nome, descrizione, username predefinito, cestino attivo, limiti di cronologia (con ritaglio immediato). **Ordine stabile nel file (D41)**: `HashMap` → `IndexMap` nella copia di `keepass` per dati personalizzati, icone, oggetti eliminati e dizionario dell'intestazione (`VENDORED.md` §11); due salvataggi senza modifiche danno lo stesso XML (test). Separatore dei tag in scrittura passato da `;` a `,`. **Ricerca**: i gruppi con ricerca disattivata sono esclusi (`GroupView::searching_enabled`, ereditato) e i campi standard marcati protetti non sono indicizzati: chiusi i due limiti dell'1.8. Comportamenti letti nei sorgenti di KeePassXC 2.8.0 e provati con `keepassxc-cli` nei due sensi (campi, tag, scadenza, note su più righe e da 500 KB, icone, impostazioni). 336 test nel core (+53), 2 regressioni nel vendor; residui dei valori protetti sostituiti o eliminati: 0. Non verificato: interfaccia di KeePassXC, KeePass 2.x, client mobili; ordinamento dei tag rispetto alla lingua del sistema; eliminazione di un'icona usata in cronologia confrontata con KeePassXC. Gate rieseguiti dall'orchestratore; **del diff l'orchestratore ha letto solo la parte dei campi personalizzati**. Domande 106–114. |
| 2026-11-12 | 1.6 | 🔄 API fatta | Nuovo modulo `vault/attachments.rs`: `read_attachment`, `read_history_attachment` (→ `SecretBytes`, azzerato al rilascio), `add_attachment`, `rename_attachment`, `replace_attachment`, `delete_attachment`; l'elenco (nome, dimensione, protezione) non copia i dati. Contenuto identico salvato una volta sola; eliminare un allegato da una entry non lo toglie alle altre né alla cronologia. **Difetto trovato e corretto:** dopo la rimozione di un allegato "in mezzo" (anche solo svuotando la cronologia) la verifica post-salvataggio rifiutava il salvataggio; ora gli identificatori vengono rinumerati prima di salvare (test dedicato). Copia di `keepass` (`VENDORED.md` §12): tre aggiunte. **Memoria su richiesta NON implementata**: il subagent si è fermato con le opzioni, come da mandato (domanda 122). **Misure (release, allocatore che conta i byte + working set privato, test `attachment_memory` `#[ignore]`; non rieseguite dall'orchestratore):** a regime dopo l'apertura 0,07 / 1,07 / 20,08 / 100,11 MB allocati con 0 / 1 / 20 / 100 MB di allegati; picco in apertura 4×, in salvataggio con verifica 6×; dopo `lock()` torna a zero. `keepassxc-cli` 2.8.0 nei due sensi: allegati identici al byte (testo, binario, 100 KiB, vuoto, nome Unicode). Residui in memoria dopo eliminazione, sostituzione e `lock()`: 0. 363 test nel core (+27). Non verificato: interfaccia di KeePassXC, KeePass 2.x, client mobili, allegati oltre 4 GiB. Gate rieseguiti dall'orchestratore; **diff non letto dall'orchestratore**. Domande 122–128. |
| 2026-11-12 | 1.7 | ✅ | Aggancio alle entry, nuovo `vault/otp.rs`. Lettura su `EntryView` e sulle versioni di cronologia: `has_totp`, `totp`, `totp_code_at(now)` (codice, codice successivo, secondi rimanenti; nessun orologio interno). Scrittura su `Vault`: `set_totp`, `set_totp_from_text` (indirizzo `otpauth://` o segreto base32), `remove_totp`. **Formato come KeePassXC 2.8.0** (letto in `Entry.cpp`, `Totp.cpp`): in lettura, nell'ordine, `TOTP Settings` + `TOTP Seed`, poi `otp`, poi i campi `TimeOtp-*` del plugin di KeePass 2, coi formati `otpauth://`, KeeOtp e "passo;cifre"; in scrittura un solo campo `otp` protetto, con etichetta `Titolo:Username` ed emittente come li compone KeePassXC. **Prove con `keepassxc-cli` 2.8.0:** 65 TOTP impostati da Aegis danno lo stesso codice allo stesso istante; 101 forme scritte come le scrive KeePassXC lette da Aegis con lo stesso codice (tranne i rifiuti voluti delle domande 99–100); la entry TOTP di `xc-ref-v40.kdbx` coincide. Corretto un difetto: i campi `TimeOtp-*` non erano riconosciuti come TOTP e il loro segreto non protetto finiva nell'indice di ricerca. Residui del segreto dopo sostituzione, rimozione e `lock()`: 0. 393 test nel core (+30). **Non verificato col programma:** il testo esatto scritto da KeePassXC (`keepassxc-cli` non può impostare un TOTP: confronto fatto col testo calcolato dai sorgenti); interfaccia di KeePassXC, KeePass 2, client mobili. Domanda 114 non applicata (comportamento invariato), con raccomandazione aggiornata. Gate rieseguiti dall'orchestratore; **diff non letto dall'orchestratore**. Domande 129–134. |
| 2026-11-12 | — | Pausa | L'utente ha chiesto di fermarsi dopo l'1.7 per rivedere le domande. Nessun subagent in esecuzione, tutto committato. Fase 1 completa salvo la domanda 122 (1.6). |
