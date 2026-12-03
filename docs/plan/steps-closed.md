# Step chiusi — Aegis

Parte del piano: vedi [`PLAN.md`](../../PLAN.md). Qui le tabelle delle fasi completate per intero (tutti gli step `✅`), tolte da `PLAN.md` per tenerlo corto. Stessa legenda e stesse colonne di `PLAN.md` §4.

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

## Esito Fase 0 (misurato, dettagli in `docs/gui-spike.md`)

| Candidato | RAM aperta | RAM in tray | Avvio | Riapertura | V1 / V2 |
|---|---|---|---|---|---|
| Slint 1.18.1, renderer software | 11,0 MB | 2,8 MB | 39–51 ms | 25–29 ms | sì / sì |
| Slint 1.18.1, Skia su CPU | 13,2 MB | 4,9 MB | 46–76 ms | 23–75 ms | sì / sì (al limite) |
| iced 0.14, tiny-skia | 15,1 MB | 4,2 MB | 67–72 ms | 42–47 ms | sì / sì |
| Slint 1.18.1, FemtoVG (GPU) | 33,0 MB | 17,7 MB | ~210 ms | 113–135 ms | no / no |
| GPUI 0.2.2 ufficiale + gpui-component 0.5.1 | 89–103 MB | 191–205 MB | 229–255 ms | 50–105 ms | no / no |
