# PLAN-MACOS — Aegis su macOS

Analisi del 2026-12-18 sulla versione 0.2.5 (`8320906`). Dettaglia la Fase 9 di [`PLAN.md`](PLAN.md): il 9.1 diventa M0–M1, il 9.2 diventa M2, il 9.3 diventa M3–M4. Safari (M5) è nuovo ed è una **prova** (§3, Q14).

Risposte alle scelte ricevute il 2026-12-18 e riportate qui.

**Stato al 2026-12-20: M0 completato su Windows; sul Mac completati M1, M2.1–M2.4, M2.7, M2.8, M2.12, M2.13, M3.1–M3.3, M4.1, M4.2, M5.1–M5.4, M5.6 e M5.7 (M5.5 non serve). Scritti e provati in parte: M2.5, M2.6, M2.9–M2.11, M3.4, M4.3, M5.8 e M5.9 (in ogni riga c'è scritto cosa manca). Scritti ma da provare su GitHub: M4.4 e M4.5. Da fare: M6.** Il 2026-12-20, provando Safari, l'utente ha chiesto tre cambiamenti che valgono per tutti i browser e anche su Windows: D149, D150, D151 (in "Ripresa"). Segni nelle tabelle: ✅ fatto e provato, 🔶 scritto, prova vera da fare.

**Regola fissa:** sul PC Windows non si installa nulla per macOS: nessun target Rust Apple, SDK, linker o cross-compilatore. Il codice per macOS si compila sul MacBook Pro M2 Max e, per la release, su un runner macOS di GitHub.

**Cosa è stato verificato:** lettura del codice, dei sorgenti di Slint e winit già presenti in locale e della documentazione Apple, MDN e Microsoft. Da M1.1 Aegis si compila e si prova sul Mac (risultati in M1).

## Riprendere dal Mac

1. `xcode-select --install` (Command Line Tools, Q16) e Rust da rustup; su Windows si è usato 1.100.1.
2. `git clone` del repository, poi `git switch macos`.
3. `cargo test --workspace --locked`. Da M1.4 anche `memcheck` compila su macOS.
4. Seguire l'ordine indicato in fondo al §4.

**Ripresa (aggiornato il 2026-12-20)**

- **Fatto il 2026-12-20 in Safari, con l'utente:**
  - M5.7: le pagine 1–11 della prova vanno. Nella 6 la terza coppia di campi sta in una shadow root chiusa e resta senza icona, come deve; nella 7 il menu dice che nelle cornici Aegis non compila (D99/500: l'utente ha scelto di lasciarlo così). Il primo giro della pagina 2 non proponeva nulla perché nome e password erano quelli già salvati (proposta scartata, giusto); con un nome nuovo la barra compare e salva.
  - M5.8 sulla pagina locale: creazione e uso confermati nella finestra di Aegis, annullamento → `NotAllowedError` senza la richiesta di Safari, Aegis bloccato → le passkey di macOS. La passkey è nel file.
  - M5.6: estensione spenta e riaccesa, lo stato si rilegge tornando in Aegis; il popup su un sito non consentito dice dove consentirlo.
  - M2.8: con "Consenti sempre" lo stesso pacchetto riaperto non chiede più nulla; un pacchetto nuovo chiede una volta (Q18).
- **Chiesto dall'utente provando, fatto e provato, per tutti i browser e anche su Windows:**
  - **D149**: "Salva" e "Aggiorna" nella barra scrivono anche il file, se in Aegis non c'erano già altre modifiche in attesa (rivede D60/152 per questo caso). Visto in Safari: l'accesso nuovo è nel `.kdbx` senza salvare in Aegis.
  - **D150**: una voce scelta dal menu di un campo sovrascrive quel campo e quelli dopo (dal nome utente: nome e password; dalla password: solo la password). Via il messaggio "campo già compilato" (rivede D100/511). Visto in Safari dall'utente.
  - **D151**: nei moduli di nuovo account e di cambio password l'icona sta sulla nuova password e sulla conferma, e il menu offre "Usa una password generata da Aegis": richiesta nuova `generate_password` (`docs/protocol.md` §5.6), generatore dell'editor (20 caratteri, tutte le classi). Visto in Safari dall'utente; generazione, invio e salvataggio nel file verdi in Edge e Firefox con l'app vera (`e2e-app.mjs`, punto 15).
- **Da dove ripartire (sera del 2026-12-20, l'utente si è fermato a metà di M5.9):**
  - **Stato della macchina:** `/Applications/Aegis.app` è il pacchetto con il componente di Safari e la registrazione automatica (sotto), aperto sui dati veri dell'utente (`Passwords.kdbx`: lo sblocca solo l'utente). Il pacchetto di prima è nel Cestino ("Aegis prima della registrazione automatica"). `dist/` è vuota. Safari è approvato nell'Aegis vero (`browsers.bin`), e con il pacchetto di prima l'utente ha compilato su un sito vero: "funziona alla grande". I manifest di Firefox, Chrome ed Edge puntano ad Applicazioni, corretti da Aegis stesso.
  - **Trovato in M5.9:** spostato Aegis in Applicazioni, Safari non vedeva più l'estensione: né aprire Aegis da lì né `lsregister -f` registravano il componente, `pluginkit -a` sì (prima lo faceva `sign.sh`, che nascondeva il problema). Chiedere all'utente di chiudere e riaprire Safari non serviva: era solo prudenza, e all'utente non è piaciuto. **Corretto:** Aegis, quando parte da una cartella "Applications" e contiene il componente, lo registra da sé in background (`mac/safariext.rs`, `register`). Provato: tolta la registrazione, aperto Aegis da Applicazioni, componente registrato in circa 250 ms.
  - **Primo passo, con l'utente:** senza chiudere Safari, Impostazioni › Estensioni deve mostrare Aegis; dire se è rimasta spuntata (per un momento è stata senza registrazione) e compilare su un sito vero. Se Safari non la mostra finché resta aperto, la correzione non basta e va cercata un'altra strada. Il Portachiavi può aver chiesto una volta per il pacchetto nuovo. Se va, togliere dalla guida (`docs/safari-local-install.md`, "When something is wrong") e dal testo `SafariUnknown` l'invito a riaprire Safari.
  - **Poi il resto di M5.9:** un altro browser con l'estensione insieme a Safari (chiedere all'utente se ce l'ha nel profilo di tutti i giorni), poi il riavvio completo del Mac per ultimo, perché chiude anche la sessione di Claude. Facoltativo: M5.8 su webauthn.io (registra un utente finto su un sito esterno, lo fa l'utente se vuole). Poi M6, quando tutto il resto è chiuso (M4.4–M4.5 richiedono i segreti di GitHub, A6).
  - La prova sta in `target/safari-trial` (fuori da git): `serve.py 8765` dà le pagine su `http://localhost:8765`, `prova.kdbx` è il database finto (password in `testdata/README.md`: lo sblocca Claude, l'utente non la conosce), `data/` le impostazioni con Safari già approvato. Aegis si avvia da `dist/Aegis.app` con `--data-dir target/safari-trial/data --browser-pipe "$HOME/Library/Application Support/Aegis/nm.sock"`, a percorsi interi e col vero Aegis chiuso. Alla fine si chiude, e `nm.sock` sparisce. Dopo ogni pacchetto nuovo il Portachiavi chiede una volta.
  - `dist/Aegis.app` ha dentro il componente di Safari, firmato col certificato personale: per il DMG pubblico si rifà con `tools/package-macos.sh` senza `--safari`. Dopo `--safari` il numero di build del componente si alza con `target/safari-trial/sign.sh <n>` (ultimo usato: 13), che firma di nuovo e aspetta che Safari lo registri; `diag.py` mette nel pacchetto le note di prova (`notes.log`), da non lasciare in un pacchetto vero.
- **Corretti il 2026-12-19, dopo le prove dell'utente:**
  - **Permesso della digitazione visto subito (M2.6).** `CGPreflightPostEventAccess` tiene la prima risposta finché il programma resta aperto (visto anche nel codice di SkyLight): per questo serviva un riavvio. L'invio dei tasti invece non tiene niente, decide macOS ogni volta. Ora si usa `AXIsProcessTrustedWithOptions` con `kAXTrustedCheckOptionTargetBundleIdentifier` (nuovo in 27.3), che vale per il programma in cui si scrive e che Apple dice di non tenere in memoria. **Da provare con l'utente:** permesso tolto e ridato con Aegis aperto; permesso solo per alcune app.
  - **Password della voce sbagliata, difetto grave trovato provando.** Dopo il primo `⌘1` il riquadro successivo ignorava il testo cercato, e `⌘2` scriveva la password della prima voce dell'elenco. Slint tiene i tasti premuti in un posto solo per tutte le finestre e li dimentica quando una finestra perde il focus; il riquadro si chiudeva prima, e `⌘` restava premuto per sempre. Ora ogni finestra, prima di chiudersi, dice che non è più attiva (`put_away` in `shell.rs`), con un test che prima falliva. Provato dal vivo sul pacchetto firmato: tre ricerche di fila in TextEdit, tre valori giusti. **Su Windows la versione di Slint è la stessa: controllare sul PC se succede con `Ctrl+1` seguito da una seconda ricerca.**
  - **Niente Dock quando è ridotto a icona (M2.13).**
- Branch `macos` pushato su GitHub fino a `65c5f46` (2026-12-20); la registrazione automatica del componente di Safari è solo in locale. Ultima verifica, 2026-12-20: `cargo test --workspace --locked` 1890 passati, 0 falliti, 9 ignorati; test dell'estensione 427 su 427; clippy del workspace senza avvisi per macOS e per Windows; `e2e-app.mjs` con l'app vera, punti 1, 2 e 15, verde in Edge 159 e Firefox 162.
- **Cosa aspetta l'utente:** M5.9 (Aegis da Applicazioni, riavvio del Mac, Safari con un altro browser), A10 (prove che può fare solo lui), A6 (copia di riserva del certificato), A1–A4, M2.11 (avvio al login dopo un vero riavvio), M3.4 e M5.8 (Chrome e webauthn.io, se li vuole), M4.4–M4.5 (push e segreti di GitHub). Il resto si può fare senza di lui.
- **Compilato per Windows dal Mac, senza avvisi; test Windows ancora da eseguire sul PC**, obbligatori prima dell'unione a `master`. Da provare a mano anche D149, D150 e D151 in Chrome, Edge o Firefox su Windows (stessa estensione, stessa app). Da guardare per primi: le regole comuni tolte da `win/filepicker.rs` e `win/urlopen.rs` (ora in `filedialog.rs` e `webaddress.rs`), i test `browser_pipe.rs`, `nm-host/tests/pipe.rs` e `aegis/tests/bridge.rs` riordinati per i due sistemi, `ApplicationEvents` vuoto, `Event::QuitRequested`, `services.rs`/`main.rs`/`relay.rs`, la custodia della chiave (`uninstall.rs`).
- **Prove nei browser** (`extension/browser-check`): vanno fatte col Mac in uso. Se lo schermo si blocca per inattività Aegis si blocca con lui e i punti successivi falliscono: lo script ora lo dice. Durante la prova compaiono da sole le finestre di conferma delle passkey: avvisare prima.
- **Piccolo difetto visto, non corretto:** le emoji nei nomi utente non si vedono negli elenchi di Aegis (resta uno spazio vuoto). Nel database e nella digitazione ci sono.
- **Cambia anche su Windows:** gli avvisi trovati all'avvio (scorciatoia occupata, font) si vedono ora anche nella schermata di sblocco.
- **Come si prova l'app sul Mac**, senza toccare la vera `~/Library/Application Support/Aegis`:
  - un bundle di prova `AegisDev.app` (nella cartella temporanea della sessione, si rifà in un minuto): `Contents/MacOS/aegis` è `target/debug/aegis` o `target/release/aegis`, l'`Info.plist` ha `CFBundleIdentifier` `io.github.lucabertani.aegis.dev`, `CFBundleExecutable` `aegis`, `LSUIElement` true; firma con `codesign --force --sign - AegisDev.app` dopo ogni copia del binario. L'identificativo `.dev` è quello concesso al controllo dell'app da parte di Claude;
  - avvio con `open -g -n AegisDev.app --args --data-dir <cartella di prova>`, più `--env MallocLargeCache=0` per misurare come il pacchetto vero; per l'istanza unica e il canale dei browser, che con `--data-dir` sono spenti, `open -n --env HOME=<cartella di prova> AegisDev.app` (percorso corto: il socket ha al massimo 103 byte);
  - database solo copie di `testdata/` (password in `testdata/README.md`) o creati apposta nella cartella di prova; mai il `Passwords.kdbx` reale;
  - i processi lanciati dalla shell di Claude non hanno Accessibilità né registrazione dello schermo: clic e tasti passano dal controllo dell'app, l'icona della barra dei menu si vede solo col controllo a schermo intero;
  - KeePassXC (`/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli`) per rileggere i file salvati;
  - l'evento "quit" del Dock si manda con `NSRunningApplication.terminate()` (non serve il permesso di Automazione); la riapertura con `open -g AegisDev.app` senza `-n`.

**Cosa si trova già pronto**

| Cosa | Dove |
|---|---|
| Servizi di sistema con nomi neutri | `crates/platform/src/os.rs`: `aegis` usa solo questi |
| Servizi per un sistema senza implementazione | `crates/platform/src/portable.rs`: rispondono "non disponibile". Il modulo macOS li sostituisce uno alla volta |
| Cartella dati e registrazione dei browser per cartella | In `portable.rs` e `nativehost.rs`, già con i percorsi macOS |
| Indirizzo del socket | `channel_path` in `crates/ipc/src/pipe.rs`: `~/Library/Application Support/Aegis/nm.sock`, al massimo 103 byte |
| Differenze fra i due sistemi | Tipo `System` in `aegis-ui-api`: passato come parametro, così i test di Windows coprono anche macOS |
| Testi, simboli dei tasti, tasti del popup | `crates/app/src/text`, `crates/app/src/quick.rs`, `crates/ui-slint/src/keys.rs` |
| Font delle icone | `crates/ui-slint/fonts`: 20 KB, con licenza e script per rigenerarlo. Si vede con `cargo run -p aegis-ui-slint --example gallery -- --system macos` |

**Cosa aspettarsi alla prima build (M1.1)**

- Falliranno i test di `crates/app/tests` che confrontano testi o tasti di Windows: `custody`, `hello`, `notices`, `park`, `quick_search`, `secrets`, `settings`, `shortcut`, `tray`. Vanno resi neutri.
- `portable.rs` rifiuta anche la protezione della memoria: la finestra può aprirsi, ma tenere un database aperto richiede M1.2.
- Il font dei testi è cercato come "System Font" e poi ".SF NS", nomi letti nei sorgenti e mai provati.

**Da decidere o confermare**

| # | Domanda | Serve per |
|---|---|---|
| A1 | Quale servizio sincronizza la cartella del database (Q19)? | M1.2, M2.7 |
| A2 | I messaggi di errore dello sblocco nominano solo Touch ID, non Apple Watch né la password del Mac: va bene? | M2.9 |
| A3 | Nel menu delle voci "Elimina" mostra `⌦`, che sui portatili è `Fn+⌫`. Aggiungere anche `⌘⌫`? | M1.2 |
| A4 | Testi macOS e icone: rileggerli nell'app e nella galleria | M1.2 |
| A6 | ✅ **Fatto il 2026-12-19:** il certificato self-signed "Aegis Code Signing" è nel Portachiavi di login, fidato per la firma del codice, valido fino al 2046. **Manca la copia di riserva** fuori dal repository, protetta da una password scritta dall'utente: senza, un altro Mac o GitHub (M4.4) non possono firmare come questo | M4.2, M2.6, M2.8, M2.11 |
| A7 | ✅ **Fatto il 2026-12-19:** libreria standard Rust per Windows installata. Dal Mac: `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc`. Compila e non dà avvisi; non sostituisce i test sul PC Windows | Controllo dei rami Windows dal Mac |
| A8 | ✅ **Deciso il 2026-12-19, solo per macOS:** **V1 55 MB** aperta con 5.000 voci (misurati 47,0), **V2 30 MB** nella barra dei menu con 5.000 voci (misurati 23,7). Su Windows i tetti non cambiano | M1.4, M6.1 |
| A9 | ✅ **Deciso il 2026-12-19:** nessun salvataggio automatico delle voci, il salvataggio è sempre un gesto dell'utente; le impostazioni si salvano da sole a ogni modifica, com'è già. Quindi all'uscita dalla sessione, al riavvio e allo spegnimento le modifiche alle voci non salvate si perdono, come su Windows | M2.10 |
| A10 | **Prove dell'utente, 2026-12-19** (il 2026-12-20 anche "Consenti sempre" del Portachiavi, M2.8): blocco schermo ok (Aegis si blocca), Appunti ok (la password sparisce dopo 15 secondi). Touch ID chiedeva solo la password: su questo Mac non c'è nessuna impronta registrata e macOS non trova un Apple Watch utilizzabile. **Restano:** dito o orologio dopo averli attivati in Impostazioni di Sistema, annullamento, stop e cambio utente, un testo copiato dopo la password che resta negli Appunti, avvio al login col pacchetto firmato, digitazione automatica (il permesso lo dà l'utente), apertura del DMG come scaricato | M2.5, M2.6, M2.9, M2.10, M2.11, M4.3 |
| A11 | ✅ **Via libera il 2026-12-19:** pacchetti npm dell'estensione installati (`npm ci --ignore-scripts`), 391 test verdi sul Mac. Chrome non è installato: si provano Edge e Firefox, con profili temporanei | M3.4 |
| A5 | La cache dei blocchi grandi di macOS tiene nell'impronta la memoria liberata (M1.4). **Fatte tutte e due, il 2026-12-18 col tuo "procedi con tutto"** (si possono togliere): un allocatore che dà i blocchi di Rust da 256 KiB in su a `mmap`/`munmap` (vale sempre) e `MallocLargeCache=0` nell'`Info.plist` (M4.1: vale per le librerie di sistema, se Aegis parte dal Finder, dal Dock o al login) | M1.4, M4.1 |

## 1. Situazione di partenza

**Già pronto**

- `core`, `ipc`, `app`, `ui-api` non usano API di Windows. Il core ha già i rami `cfg(unix)` per permessi `0600` e sync della cartella (`crates/core/src/vault/atomic.rs:158`), mai eseguiti finora.
- I servizi di sistema passano da trait definiti nella crate `platform`; l'implementazione Windows sta in `crates/platform/src/win`.
- Il `Cargo.lock` attuale contiene già le dipendenze di Slint e winit per `aarch64-apple-darwin` (controllato offline con `cargo tree`).
- Il riconoscimento dell'avvio da browser (`crates/aegis/src/bridge.rs`) accetta già gli argomenti senza `--parent-window`, che è solo di Windows.
- Nell'estensione la porta verso l'app è un'interfaccia sostituibile (`NativePort` in `extension/src/native.ts`): Safari può averne una propria senza toccare il protocollo.

**Da cambiare** (fotografia della 0.2.5). M0 ha risolto le righe su `aegis`, `Cargo.toml`, manifest dei browser, icone e font, tasti, posizione della finestra e testi. Restano il socket con il suo ponte, la finestra proprietaria, il menu di winit e i test solo Windows.

| Dove | Problema su macOS |
|---|---|
| `crates/aegis/src/main.rs:55` | Fuori da Windows il programma stampa un messaggio ed esce |
| `services.rs`, `browser.rs`, `nativehost.rs`, `startup.rs`, `uninstall.rs` in `crates/aegis/src` | Usano i tipi `Windows*` per nome |
| `crates/aegis/Cargo.toml` | La crate `windows` nei dev-dependencies non è limitata a Windows |
| `crates/ipc/src/pipe.rs`, `crates/nm-host/src/lib.rs:169` | Solo named pipe; altrove il ponte risponde sempre "app non disponibile" |
| `crates/platform/src/nativehost.rs` | Presuppone il registro; Chrome ed Edge condividono un manifest. Su macOS conta la posizione del file e ne serve uno per browser |
| `crates/ui-slint/src/icons.rs:22`, `crates/ui-slint/ui/skin.slint:62` | Icone da "Segoe Fluent Icons" e testo in "Segoe UI": su macOS non ci sono, le icone non si vedrebbero |
| `crates/ui-slint/src/shell/popup.rs:410` | Il popup legge i tasti da winit (`Ctrl` fisico), il resto della GUI da Slint, che su macOS scambia `Ctrl` e `⌘` |
| `crates/ui-slint/src/settings.rs:270` | Per lo stesso scambio, la scorciatoia globale registrata avrebbe i modificatori invertiti |
| `crates/ui-slint/src/shell.rs:2875` | La finestra proprietaria dei dialoghi è presa solo come `Win32` |
| `crates/ui-slint/src/placement.rs:17` | Barra delle applicazioni (48 px in basso) e bordo invisibile sono costanti di Windows |
| `crates/app/src/text`, `crates/ui-slint/src/views.rs:666` | "Windows", "Windows Hello", "tasto Windows" e "Ctrl+B" scritti nei testi |
| Menu predefinito di winit | Contiene "Quit" (`⌘Q`) che chiama `terminate:`: il programma uscirebbe senza passare dalla chiusura di Aegis e dalle modifiche non salvate |
| Test `hygiene`, `passkey_hygiene`, `attachment_memory`, `bridge`, `browser_pipe`, `hotkey`, `uninstall`, `pipe` (nm-host) e `tools/memcheck` | Solo Windows: su macOS non controllerebbero nulla |

## 2. Contrasti con decisioni già prese: accettati

| # | Decisione precedente | Eccezione accettata per macOS |
|---|---|---|
| C1 | **D29/D115**: un solo eseguibile | Un secondo eseguibile dentro `Aegis.app`, **solo per Safari** e solo nella versione personale (Q14). Nel DMG pubblico l'eseguibile resta uno |
| C2 | **D66**: `platform` usa solo la crate `windows` | Solo su macOS si usano `objc2`, `objc2-app-kit`, `objc2-foundation`, `block2`, `dispatch2` e `libc` (già nel lock tramite Slint), più `objc2-local-authentication`, `objc2-service-management`, `objc2-security`. Da M1.2 anche `ui-slint` usa `objc2-app-kit`, senza `unsafe`: numero della finestra e area utile |
| C3 | **V1/V2**: 21,1 MB aperta, 5 MB in tray | Limiti più larghi: su Retina una finestra 1200×800 occupa da sola circa 15 MB per ogni buffer (stima). Il numero si fissa dopo le misure (M1.4) |
| C4 | **D76/246**: chiave in memoria cifrata dal sistema durante il blocco | Chiave casuale di processo in pagine `mlock`, più Hardened Runtime che ostacola i debugger. Protezione più debole contro una copia della memoria |

## 3. Decisioni e dubbi rimasti

**Deciso**

| # | Scelta |
|---|---|
| Q1 | Si compila e si prova sul MacBook Pro M2 Max |
| Q2 | Solo l'ultimo macOS e l'ultimo Safari. Versione minima proposta: macOS 27.3 |
| Q3 | Solo Apple Silicon |
| Q4 | Nessun abbonamento Apple a pagamento |
| Q5 | DMG con firma gratuita, quindi **non notarizzato** |
| Q6 | Icona nel Dock solo con la finestra aperta, altrimenti barra dei menu. Precisato dall'utente il 2026-12-19: una finestra ridotta a icona **non** conta come aperta, quindi niente Dock (M2.13) |
| Q7 | Popup: `⌘1/2/3` digita, `⌥⌘1/2/3` copia |
| Q8 | Scorciatoia globale iniziale `⌃⇧Spazio` |
| Q9 | Font "Fluent UI System Icons" (MIT) ridotto e incluso, solo su macOS |
| Q10 | Chiave casuale nel Portachiavi di login che cifra il file della custodia |
| Q11 | Touch ID o Apple Watch, con la password del Mac come ripiego |
| Q12 | Avvio al login con `SMAppService` |
| Q13 | Niente Xcode; il componente per Safari in Rust. Unica eccezione: creare il certificato di Q14 |

**Cosa comporta la firma gratuita**

- Si usa un certificato creato sul Mac (*self-signed*), sempre lo stesso: così i permessi dovrebbero restare validi da una build all'altra. Chiave privata e copia di riserva stanno fuori dal repository.
- L'app compilata sul Mac si apre normalmente. Chi scarica il DMG deve autorizzarla una volta da Impostazioni di Sistema → Privacy e sicurezza → "Apri comunque", con la password.

**Deciso con la seconda serie di risposte** (chieste come D1–D5, rinominate per non confonderle con `docs/plan/decisions.md`)

| # | Scelta |
|---|---|
| Q14 | Estensione Safari: **prova** con un certificato gratuito "Apple Development", dopo M4. Solo sul Mac dell'utente, mai nel DMG |
| Q15 | Digitazione automatica col permesso "System & App Protection Override" di macOS 27.3, chiesto solo al primo uso |
| Q16 | Command Line Tools di Apple sul Mac: sì |
| Q17 | DMG preparato **sia sul Mac**, per provarlo, **sia su GitHub**, per la release |
| Q18 | Va bene se dopo un aggiornamento il Portachiavi chiede una volta la password del Mac |
| Q19 | Stesso database su Windows e Mac, in una cartella sincronizzata. **Il servizio è ancora da sapere**, serve per M1.2 e M2.7. Aegis non unisce le modifiche: se il file è cambiato altrove chiede se sovrascrivere o ricaricare |
| Q20 | Identificativo dell'app: `io.github.lucabertani.aegis`. Non si cambia più: i permessi sono legati a questo nome |
| Q21 | Lavoro sul branch `macos`, unito a `master` con i test Windows verdi |

**Cosa ne segue**

- **Eccezione a Q13.** Non ho trovato un modo documentato di creare il certificato di Q14 senza Xcode completo. Si installa solo quando si arriva a M5.1; creato il certificato, la firma si fa da riga di comando. Il certificato dura circa un anno, poi va rinnovato.
- **Una sola chiave per i DMG.** Mac e GitHub firmano con lo stesso certificato proprio, altrimenti passando da un DMG all'altro macOS richiede di nuovo i permessi. Su GitHub la chiave sta nei segreti del repository.
- **Due versioni, la stessa firma (deciso dopo M5.1, 2026-12-19).** Aegis resta firmato "Aegis Code Signing" anche nella versione personale; solo il componente per Safari, dentro `Contents/PlugIns`, è firmato "Apple Development". Safari lo accetta (provato), e macOS riconosce Aegis come prima: permessi e Portachiavi restano. `tools/dmg-macos.sh` rifiuta un pacchetto con il componente, perché la sua firma contiene i dati personali di chi l'ha fatta.

## 4. Step

**Dove:** `W` = si sviluppa e si verifica su questo PC · `M` = MacBook Pro M2 Max · `GH` = runner macOS di GitHub. Per ogni step vale `AGENTS.md`: test, prova reale, resoconto di ciò che non è stato verificato. I test Windows restano sempre verdi.

### M0 — Preparazione, tutta su Windows — **completato**

Controlli finali su Windows: 1858 test superati, 0 falliti, 8 ignorati (prima di M0 erano 1829, 0, 8); clippy senza avvisi. Galleria identica pixel per pixel in 8 viste. Nell'app di release, con un database di prova: sblocco, menu delle voci, impostazioni, registrazione e rimozione dei browser in una chiave di prova, pipe servita. `aegis` si compila anche con i servizi di `portable.rs` e l'interfaccia con le sue righe per macOS, sempre su Windows. Nulla di tutto questo è stato provato su un Mac.

| ID | Step | Dipende | Dove | Accettazione |
|---|---|---|---|---|
| ✅ M0.1 | `platform` esporta nomi neutri (tray, hotkey, appunti…) e `aegis` usa quelli; i `cfg(windows)` dell'eseguibile si riducono al minimo | — | W | Nessun tipo `Windows*` in `crates/aegis/src` |
| ✅ M0.2 | Dipendenze per sistema nei `Cargo.toml`, compreso il dev-dependency `windows` di `aegis` | C2 | W | Test V8 verde; dipendenze Windows invariate. Le crate `objc2` si aggiungono in M1.2 |
| ✅ M0.3 | Testi per sistema operativo in `Texts`, italiano e inglese; simboli `⌃⌥⇧⌘`; via i "Ctrl+…" fissi da `views.rs` | Q7, Q11 | W | Test sui due sistemi; nessun "Windows" nei testi macOS |
| ✅ M0.4 | Un solo punto che traduce i modificatori per GUI, popup e registrazione della scorciatoia | Q7, Q8 | W | Test col sistema passato come parametro |
| ✅ M0.5 | Font e icone per sistema; area utile dello schermo al posto delle costanti della barra | Q9 | W | Galleria Windows identica; le 69 icone standard hanno un simbolo. L'area utile su macOS è per ora una stima (38 punti in alto, 80 in basso): quella vera arriva in M1.2 |
| ✅ M0.6 | Registrazione nei browser senza registro: un manifest per browser nella sua cartella | — | W | Test su cartelle temporanee con i percorsi del §5 |
| ✅ M0.7 | Indirizzo del canale per sistema (pipe o socket), anche in `--browser-pipe`; resi neutri i test con percorsi Windows | — | W | Test verdi; lunghezza del percorso del socket controllata |

### M1 — Compila, parte, si misura — **completato**

Controlli sul Mac (macOS 27.3, Rust 1.100.1): `cargo test --workspace --exclude memcheck --locked` 1702 superati, 0 falliti, 8 ignorati in 59 binari; clippy senza avvisi. Prova nell'app di debug, in un bundle provvisorio firmato ad hoc e con `--data-dir` di prova: creato un `.kdbx`, aggiunta una voce, salvato, bloccato, rifiutata una password sbagliata, riaperto con la voce; `keepassxc-cli` legge lo stesso file. Finestra: posizione salvata in punti e riletta uguale, riportata dentro lo schermo se esce, ingrandita esattamente sull'area utile; nasce già al suo posto, senza spostarsi dopo. Non provati: la cartella dati vera (`~/Library/Application Support/Aegis`, solo test), un secondo monitor, il Dock visibile.

| ID | Step | Dipende | Dove | Accettazione |
|---|---|---|---|---|
| ✅ M1.1 | Rust e Command Line Tools sul Mac; prima build, clippy e test | M0.1, M0.2, Q16 | M | Primo elenco completo degli errori, poi build verde. Nessun errore di compilazione; 27 test falliti, tutti testi o tasti di Windows nei 9 file attesi, ora scelti per sistema (`per_system`). Clippy: 3 avvisi in `crates/aegis` sui servizi di `portable.rs`, corretti |
| ✅ M1.2 | Modulo macOS in `platform`: cartella dati, lingua, fuso orario e azzeramento veri; gli altri servizi rispondono "non disponibile". Finestra proprietaria AppKit. Area utile da `NSScreen.visibleFrame` al posto della stima di `placement.rs` | M0.5, M1.1 | M | La finestra si apre, crea, apre e salva un `.kdbx` di prova. In `platform/src/mac`: lingua (`NSLocale`), fuso orario (`localtime_r`), protezione in memoria come C4 (CommonCrypto); azzeramento comune in `wipe.rs`. Finestra proprietaria: il numero di finestra di AppKit, non un puntatore. Coordinate del desktop in punti su macOS; la stima resta solo come ripiego |
| ✅ M1.3 | Test di igiene della memoria e degli allegati portati su macOS | M1.2 | M | Stessi controlli di Windows, nessun segreto residuo. Scansione delle regioni Mach senza la shared region di dyld (equivalente delle DLL); `memory_scan.rs` prova che lo scanner trova i segreti presenti. Verde in debug e release. `attachment_memory` misura l'impronta fisica |
| ✅ M1.4 | `memcheck` su macOS con l'impronta fisica (la "Memoria" di Monitoraggio Attività); misure con 499 e 5.000 voci su Retina | M1.2, C3, A5 | M | Numeri ripetibili; tetti V1/V2 decisi da te e scritti nel piano. Misure e proposta nella tabella qui sotto |

**Misure di M1.4** (2026-12-18, `memcheck` di release su macOS 27.3, MacBook Pro M2 Max, Retina a scala 2, finestra di 960×620 punti, database `testdata/*-aes.kdbx` sbloccati a mano e misurati con `attach`; MB = MiB):

| Caso | Allocatore di sistema | Allocatore nuovo | Allocatore nuovo e `MallocLargeCache=0` |
|---|---|---|---|
| Senza database, a riposo (2 avvii) | 58,0 | 49,1–49,2 | 38,2–38,4 |
| 499 voci aperte | 72,8 | — | 42,7 |
| 5.000 voci aperte | 72,2 | — | 46,4 |
| 5.000 voci, gruppo di 167 voci scorso | — | — | 47,0 |
| 499 / 5.000 voci, finestra nel Dock | 73,1 / 72,5 | — | 42,4 / 46,4 (solo la variabile) |

- Dove va la memoria (`footprint`, senza database): circa 9,3 MB l'immagine della finestra disegnata da Slint, 9,3 MB la sua copia in CoreAnimation, 7 MB di heap viva, il resto librerie e dati del sistema. Le due immagini crescono col quadrato della scala e con la finestra.
- Senza i due rimedi di A5 si aggiungono i blocchi liberati: a ogni fotogramma softbuffer consegna la sua immagine al sistema e ne alloca una nuova da 9,3 MB, e CoreGraphics ne libera un'altra.
- "Nel Dock" non è la tray: la finestra resta, l'interfaccia non viene rilasciata. Nella barra dei menu (M2.2, finestra rilasciata, release con le due misure di A5): **19,7 MB** senza database, **23,7 MB** con 5.000 voci. Di questi 11–14 MB sono blocchi piccoli di malloc (fino a 5,7 MB recuperabili dal sistema), il resto librerie di sistema. Non è confrontabile con gli 0,8 MB di Windows: lì è il working set privato dopo che Windows lo ha ridotto, qui l'impronta conta anche la memoria compressa.
- Scorrimento e riduzione a icona sono fatti a mano: `memcheck` su macOS non manda input senza il permesso di Accessibilità.
- Avvio 233–384 ms (Windows 58–126 ms); eseguibile 16,8 MB.
- **Deciso (A8): V1 macOS 55 MB** aperta con 5.000 voci nella finestra di partenza (misurati 47,0); **V2 macOS 30 MB** nella barra dei menu con 5.000 voci (misurati 23,7).

### M2 — Servizi di sistema

| ID | Step | Dipende | Dove | Accettazione |
|---|---|---|---|---|
| ✅ M2.1 | Base AppKit: esecuzione sul thread principale senza attese bloccanti; delegato per `⌘Q` e riapertura; politica del Dock | M1.2, Q6 | M | `⌘Q` con modifiche non salvate si comporta come la chiusura su Windows; nessun blocco in uscita. Prima: "Quit" chiudeva subito e la modifica andava persa (winit non risponde ad `applicationShouldTerminate:`). Ora le due risposte sono aggiunte al delegato di winit (`mac/application.rs`); il lavoro per AppKit va alla coda principale senza attese (`mac/mainthread.rs`). Provato su `AegisDev.app`: Quit dal menu e l'evento "quit" del Dock con modifiche → domanda; "Cancel" resta, "Save and quit" salva (KeePassXC lo rilegge) ed esce, "Discard and quit" esce in 23 ms e lascia il file com'era; senza modifiche esce in 21 ms; nella build di release "Save and quit" va dal clic all'uscita in meno di 0,25 s, 25 ms dopo la scrittura del file. Dock: con la finestra chiusa nella tray l'app esce dal Dock (`UIElement`), riaperta dal Finder torna con la finestra e un solo processo; `LSUIElement` nell'`Info.plist`, così all'avvio nella tray non compare. Non provati: uscita, riavvio e spegnimento del Mac (lasciati passare, come su Windows) e il clic sull'icona del Dock, che passa per la stessa risposta della riapertura |
| ✅ M2.2 | Icona nella barra dei menu e suo menu | M2.1 | M | Stesse voci della tray, tema chiaro e scuro. `mac/tray.rs`: immagine *template* (macOS la colora per il tema chiaro e scuro), scudo pieno con il database aperto e solo il contorno altrimenti (`icon::menu_bar_alpha`); un clic apre il menu. Resta anche con la finestra aperta. Provato sulla build di release: "Open Aegis", "Lock" (disattivato col database chiuso) e "Quit"; Lock chiude il database e l'icona passa al contorno; con la finestra chiusa nella tray l'app esce dal Dock e "Open Aegis" la riporta davanti; Quit con modifiche fa la domanda. Visto solo col tema scuro: il tema non è stato cambiato perché è un'impostazione di sistema |
| ✅ M2.3 | Scorciatoia globale e memoria dell'app in primo piano. Registrare `⌥` con una lettera probabilmente non funziona: il tasto arriva già trasformato (`⌥K` dà `˚`) | M0.4, M2.1, Q8 | M | Scorciatoia funzionante; se occupata, viene segnalato. `mac/hotkey.rs`: `RegisterEventHotKey` esclusiva; `⌥` con una lettera funziona. Se un altro programma la tiene in esclusiva la registrazione fallisce e compare l'avviso; se l'altro non l'ha chiesta esclusiva, la pressione arriva solo ad Aegis. Trovato e corretto **per tutti e due i sistemi**: l'avviso all'avvio non si vedeva mai (la schermata di sblocco non aveva la barra degli avvisi e lo sblocco lo cancellava) |
| ✅ M2.4 | Popup sopra le altre app, anche a schermo intero e su altri Spaces; il focus torna all'app di prima | M2.3 | M | Prova reale in tre app; tempo misurato contro V4. Provato su Calcolatrice, TextEdit e Dizionario, e su TextEdit a schermo intero: popup sopra, `Esc` o scorciatoia lo chiudono e si torna a scrivere nell'app di prima. macOS mostra sopra un'app a schermo intero solo i pannelli, che winit non crea: Aegis esce dal Dock finché il popup è aperto, solo se la sua finestra non è già in vista. **V4: circa 40 ms di mediana, prima pressione fino a circa 54** (release; stima per differenza, 48–72 ms misurati meno i 9–24 dello strumento). Le voci si suggeriscono dal nome dell'app, perché il titolo della finestra richiede un permesso. Non provati: secondo schermo, altro Space non a schermo intero, finestra delle passkey (M3.4) |
| 🔶 M2.5 | Appunti: contenuto segreto marcato, escluso dagli Appunti condivisi con altri dispositivi, pulizia solo del proprio contenuto | M1.2 | M | Un testo copiato dopo non viene cancellato. `mac/clipboard.rs`: segreti solo su questo Mac (`CurrentHostOnly`) e con i marchi `org.nspasteboard`; pulizia solo se gli Appunti non sono cambiati dopo. Test su Appunti privati verdi. Provato dall'utente: la password sparisce dopo 15 secondi. Manca, sugli Appunti veri, il testo copiato dopo che deve restare (A10) |
| 🔶 M2.6 | Digitazione automatica col permesso di macOS 27.3: controllo specifico per l'invio dei tasti, richiesta al primo uso, guida alla voce giusta delle impostazioni | M2.3, M4.2, Q15 | M | Accenti ed emoji corretti; permesso negato, o concesso solo per altre app, spiegato e nulla dato per digitato. `mac/autotype.rs`: eventi con il testo Unicode, verso il programma che era davanti alla scorciatoia; le regole (tasti rilasciati, programma davanti, controllo a ogni carattere) sono in `typing.rs`, comuni con Windows. Il permesso si controlla con `AXIsProcessTrustedWithOptions`, per il programma in cui si scrive (dettagli in "Ripresa"). Provato il 2026-12-19 senza permesso: non si digita nulla. `CGRequestPostEventAccess` non si usa: non mette Aegis nell'elenco delle Impostazioni, dove va aggiunto con **+**. Al suo posto, su richiesta dell'utente, una finestra di Aegis che resta aperta, spiega il +, e con un pulsante apre quella pagina (`x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Accessibility`, provato su 27.3). **Col permesso dato funziona:** in TextEdit nome utente e password con accenti, `€`, simboli ed emoji escono identici (2026-12-19), e il permesso vale ancora dopo nuove build firmate (M4.2). Mancano la prova del permesso tolto e ridato con Aegis aperto, e quella quando il permesso vale solo per altre app |
| ✅ M2.7 | Finestre per i file, apertura degli indirizzi, messaggi di errore | M2.1 | M | Dialoghi legati alla finestra, filtri corretti. Fogli della finestra con la lista dei tipi; i file degli altri tipi e i pacchetti restano in grigio; estensione aggiunta al nome; con un foglio aperto "Quit" non fa nulla. Errore d'avvio in un `NSAlert` davanti a tutto. Regole sui tipi, sui nomi e sugli indirizzi ora comuni ai due sistemi (`filedialog.rs`, `webaddress.rs`). Non provati: apertura di un indirizzo nel browser, sovrascrittura di un file esistente |
| ✅ M2.8 | Custodia della chiave nel Portachiavi | M4.2, Q10 | M | Avvio sbloccato; file inutile su un altro account; comportamento dopo un aggiornamento misurato (Q18). `mac/keyprotect.rs`: chiave casuale nel Portachiavi di login, AES-256-CBC e poi HMAC-SHA-256; protegge il file della custodia e l'elenco dei browser approvati. Un'istanza con `--data-dir` ha una chiave sua; `--uninstall` toglie la chiave. Provato: avvio sbloccato dopo un riavvio dell'app. **Misurato: dopo un aggiornamento macOS chiede il permesso anche se il certificato è lo stesso**, come previsto da Q18; senza aggiornamento non chiede. **Provato il 2026-12-20:** risposto "Consenti sempre", lo stesso pacchetto chiuso e riaperto non chiede più (nessuna richiesta del Portachiavi, finestra subito); un file su un altro account non si è potuto provare, sul Mac non c'è un secondo account |
| 🔶 M2.9 | Sblocco con Touch ID e protezione della chiave in memoria | M2.1, Q11, C4 | M | Provati conferma, annullamento e sensore assente. `mac/touchid.rs`: `LAContext` con Touch ID, Apple Watch o password del Mac; protezione in memoria fatta in M1.2. Provato: dopo il blocco compare "Unlock with Touch ID", la richiesta di macOS appare e sparisce se il programma finisce. **Mancano le prove che può fare solo l'utente**: dito, annullamento, password (A10). Il sensore assente è coperto solo dai test: con la password del Mac impostata lo sblocco resta offerto (Q11) |
| 🔶 M2.10 | Blocco schermo, stop e cambio utente | M2.1 | M | Il db si blocca in ogni caso. `mac/session.rs`: blocco dello schermo, cambio utente e stop. Test con avvisi finti verdi. Provato dall'utente: il blocco dello schermo blocca Aegis. **Mancano** stop e cambio utente (A10) |
| 🔶 M2.11 | Avvio al login | M4.2, Q12 | M | Riavvio reale con la firma gratuita; disattivazione dalle Impostazioni di Sistema riconosciuta. Se `SMAppService` la rifiuta, si torna a chiedere (Q12). `mac/autostart.rs`: il programma stesso come elemento login; se l'utente lo spegne nelle Impostazioni di Sistema, per Aegis è spento e il messaggio dice dove riaccenderlo. Test con un macOS finto verdi. **Manca la prova vera** (A10): accenderlo col pacchetto firmato, uscire e rientrare, spegnerlo dalle Impostazioni di Sistema |
| ✅ M2.12 | Istanza unica | M2.1 | M | Il secondo avvio mostra la finestra; dopo un arresto anomalo si riparte. `mac/instance.rs`: file bloccato più socket nella cartella dati. Provati: secondo avvio con la finestra aperta e chiusa nella barra dei menu (davanti in 50–100 ms), cinque avvii insieme, copia con `--data-dir` che parte comunque, ripartenza dopo `kill -9` |
| ✅ M2.13 | Ridotto a icona, Aegis sparisce dal Dock: né la sua icona né la finestra ridotta, resta solo l'icona nella barra dei menu | M2.1, M2.2, Q6 | M | Provato sul pacchetto firmato: pulsante giallo, `⌘M` e pulsante rosso che riduce a icona lasciano Aegis fuori dal Dock; riaperto, torna con la voce selezionata. Un messaggio di macOS che winit non riferisce: `-[NSWindow miniaturize:]` ora chiede prima ad Aegis (`mac/application.rs`), quindi la finestra non passa mai dal Dock. Prima l'impostazione "Riduci nella barra dei menu" sul Mac non faceva nulla: lì è stata tolta, perché vale sempre. `⌘M` aggiunto (il menu di Slint non lo ha). Windows non cambia |

### M3 — Chrome, Firefox, Edge

| ID | Step | Dipende | Dove | Accettazione |
|---|---|---|---|---|
| ✅ M3.1 | Server su socket Unix: cartella `0700`, controllo dell'utente di chi si collega, pulizia del socket rimasto | M0.7, M1.1 | M | Stessi test della pipe Windows; altro utente rifiutato. `mac/browserlink.rs`: un solo thread con `poll`, socket `0600`, utente del client chiesto a macOS (`getpeereid`). Gli stessi 5 test della pipe girano sui due sistemi. Il rifiuto di un altro utente è provato facendo credere al server di essere un altro utente: sul Mac non c'è un secondo account. Un socket rimasto da un arresto anomalo viene sostituito, un file che non è un socket no |
| ✅ M3.2 | Ponte `aegis` sul socket | M3.1 | M | I test del ponte girano verdi su macOS. `nm-host/src/socket.rs`; i test del ponte, compresi quelli con l'eseguibile vero avviato come fanno Chrome e Firefox, sono ora comuni ai due sistemi. Provato con l'app vera: app spenta → `app_unavailable`, app accesa → risponde lei |
| ✅ M3.3 | Registrazione e `--uninstall`; nessuna registrazione se l'app gira da una copia temporanea di macOS (*app translocation*), con invito a spostarla in Applicazioni | M0.6, M4.1 | M | Manifest corretti, rimossi da `--uninstall`. Manifest di Firefox, Chrome ed Edge scritti, corretti se il programma si sposta e tolti da `--uninstall` (`tests/registration_macos.rs`). Copia temporanea: nessun manifest e avviso "spostalo nella cartella Applicazioni", provato con una cartella `AppTranslocation` simulata; quella vera richiede un file scaricato (M4.5) |
| 🔶 M3.4 | Prova nei tre browser | M3.2, M3.3, M2.8 | M | Associazione, compilazione, salvataggio, TOTP, passkey. `extension/browser-check` gira ora anche sul Mac. **Edge 159 con l'app vera: tutto verde** (`e2e-app.mjs`, più 266 controlli di `check.mjs`). **Firefox 162 con l'app vera: tutto verde** in due giri (il primo interrotto ai punti 7 e 11 dal blocco schermo, che blocca anche Aegis; ripetuti, verdi), più 183 controlli dell'estensione; il punto 13, scelta del gruppo nella barra, lì non si può leggere. Non provati: webauthn.io (registra un utente su un sito esterno), Chrome (non installato). L'associazione si conserva solo con la custodia: per questo dipende da M2.8 |

### M4 — Pacchetto

| ID | Step | Dipende | Dove | Accettazione |
|---|---|---|---|---|
| ✅ M4.1 | Script che crea `Aegis.app`: `Info.plist` (con `LSEnvironment` `MallocLargeCache=0`, A5), versione da `Cargo.toml`, icona dallo scudo | M1.2, Q20, A5 | M | Si avvia dal Finder; la variabile arriva al processo. `tools/package-macos.sh` → `dist/Aegis.app` (16 MB), firma ad hoc con Hardened Runtime fino a M4.2. Icona: lo scudo su una piastrella nella griglia di Apple, disegnata da `icon.rs`; macOS la mostra come icona standard. Avviato con `open` (LaunchServices, come il Finder) e `--data-dir` di prova: la variabile arriva, la finestra si apre. Non provato il doppio clic nel Finder, che userebbe la cartella dati vera |
| ✅ M4.2 | Firma gratuita con certificato proprio e Hardened Runtime; stessa identità per sviluppo, DMG locale e release. Nel pacchetto va anche la licenza MIT del font delle icone | M4.1, Q5 | M | `codesign --verify` pulito; permessi conservati tra due build. `tools/package-macos.sh` firma con "Aegis Code Signing" e si ferma se il certificato manca (`--ad-hoc` per farne a meno). macOS riconosce il programma da identificativo e certificato, non dalla build. Che il permesso di scrivere nelle altre app resti tra due build si prova con M2.6; il Portachiavi invece chiede di nuovo (M2.8) |
| 🔶 M4.3 | Script che prepara il DMG sul Mac: firmato, non notarizzato | M4.2, Q5 | M | Scaricato dal browser si apre dopo "Apri comunque", una volta sola. `tools/dmg-macos.sh`, dopo `tools/package-macos.sh`: `dist/aegis-macos-arm64.dmg` (8 MB) con Aegis, il collegamento ad Applicazioni e la licenza; riapre l'immagine e la confronta col pacchetto. Rifiuta un pacchetto assente, alterato, di un'altra versione o senza il certificato. **Manca la prova vera** (A10): aprirlo come se fosse scaricato e installarlo in Applicazioni |
| 🔶 M4.4 | Workflow `build-macos.yml`, avviato a mano come quello Windows: stessi script, stessa chiave presa dai segreti | M4.3, Q17 | GH, M | Il DMG di GitHub, installato sopra quello locale, conserva i permessi. Scritto, **mai eseguito**. Macchina `xcode-27` con Xcode 27.3 scelto a mano: Aegis usa due costanti dell'SDK 27.3. Servono due segreti, `MACOS_CERTIFICATE_P12` e `MACOS_CERTIFICATE_PASSWORD` (il certificato esportato in A6), e il push |
| 🔶 M4.5 | Release; README e guida di installazione per macOS, con la prima apertura spiegata | M4.4 | GH, M | DMG provato sul Mac prima di pubblicarlo, accanto allo zip Windows. Scritta la guida `docs/install-macos.md`; da confrontare con una vera prima apertura (A10). Il README si cambia con la release, quando il collegamento al DMG esiste |

### M5 — Estensione Safari (prova)

Resta fuori dal DMG pubblico. Si comincia da M5.1: se fallisce, gli altri passi non si fanno e in Safari si usano popup, digitazione automatica e copia.

| ID | Step | Dipende | Dove | Accettazione |
|---|---|---|---|---|
| ✅ M5.1 | **Prototipo usa e getta**: certificato gratuito, componente Rust senza progetto Xcode, estensione ancora attiva dopo il riavvio di Safari, canale del §6 | M3.1, M4.3, Q14, Q13 | M | Trasporto scelto con i numeri; se una parte fallisce, Safari si abbandona. **Riuscito il 2026-12-19, si va avanti:** certificato, componente e trasporto a posto; chiuso e riaperto Safari, l'estensione è ripartita da sola in un secondo. Numeri e regole nel §6, "Misurato". Resta da guardare, alla prima occasione, un riavvio completo del Mac |
| ✅ M5.2 | Quarto bersaglio `safari` nella build dell'estensione: manifest, tipi, nome e versione del browser | M5.1 | W | Build e test Node verdi; Chrome, Edge e Firefox invariati. Negli altri tre cambia solo la tabella dei nomi dei browser; il codice di Safari non ci entra |
| ✅ M5.3 | Porta Safari: una `NativePort` sopra i messaggi di Safari | M5.1, M5.2 | W | Test con un Safari finto: ordine, eventi, riconnessione. `extension/src/safari.ts`: invii uno alla volta, una ricezione sempre aperta, al massimo 140 messaggi ogni 5,5 secondi, un segnale ogni 45 secondi solo mentre c'è un collegamento. 11 test |
| ✅ M5.4 | Componente nativo: inoltra i frame senza interpretarli, non conserva chiavi | M5.1, C1 | M | Limite di 1 MiB rispettato; richieste contemporanee in ordine. Le regole dello scambio sono in `crates/nm-host/src/exchange.rs` (10 test), la parte di macOS in `platform/src/mac/safari.rs`, il programma in `crates/safari`. Chiude da solo un collegamento che nessuno ascolta da 15 secondi, perché Safari spegne l'estensione senza avvisare. **Provato dall'utente il 2026-12-19** con un database finto e una pagina locale: Safari approvato, "funziona"; il salvataggio dalla pagina è arrivato con la correzione di M5.7. Al primo tentativo no: la classe che risponde a Safari era registrata dentro un `debug_assert`, che nella versione pubblicata non c'è |
| ➖ M5.5 | ~~Secondo socket nell'App Group, accessibile dal componente in sandbox~~ **Non serve:** il componente usa il socket che Aegis apre già per gli altri browser. La sandbox gli apre solo quello, con una regola scritta nei suoi permessi (`temporary-exception.sbpl`); l'eccezione per i file da sola non basta | M5.4, M4.2 | M | Safari e Chrome collegati insieme (da provare) |
| ✅ M5.6 | Nell'app: stato dell'estensione e pulsante che apre le impostazioni di Safari; nel popup: come consentire i siti | M5.5 | M | Percorso completo da utente nuovo. Scritto: in Impostazioni, "Browser autorizzati", la riga "Estensione per Safari" con lo stato e il pulsante, solo se il componente è nel pacchetto; lo stato si rilegge quando si torna in Aegis. SafariServices si carica alla prima domanda, mai all'avvio. Nel popup, una pagina che Safari non mostra dice dove consentirla. **Visto dal vivo il 2026-12-19** nel pacchetto firmato: "Attiva" con Safari approvato sopra, e il pulsante porta davanti le impostazioni di Safari; memoria da 40 a 41 MB. **Provato dall'utente il 2026-12-20:** estensione spenta e riaccesa, lo stato cambia tornando in Aegis; il popup su un sito non consentito dice dove consentirlo |
| ✅ M5.7 | Compatibilità delle pagine: overlay, barra "Salva", finestre modali, schermo intero, shadow root | M5.3, M5.5 | M | Pagine di `browser-check` senza regressioni di sicurezza. Barra "Salva" corretta: in certe schede Safari perde i messaggi del background verso la pagina, quindi la pagina apre una porta e chiede da sé (`extension/src/page-link.ts`). Visto dal vivo su una pagina di prova: barra dopo l'accesso, e da "bloccato" a "Salva" allo sblocco. **Confermato dall'utente il 2026-12-19:** accesso nuovo salvato dalla barra e compilazione; la voce è nel database, riletta con KeePassXC. **Provate dall'utente il 2026-12-20 le pagine 1–11** (modulo semplice, nuovo account, cambio password, due passi, codice, shadow root aperte e chiusa, cornice, finestre modali, modale in un componente, schermo intero): tutto come previsto (dettagli in "Ripresa"). Durante la prova: D149, D150, D151 |
| 🔶 M5.8 | Passkey, con ripiego su quelle di sistema | M5.7 | M | Creazione e uso su webauthn.io; rifiuto e ripiego. **Provato dall'utente il 2026-12-20 sulla pagina locale:** creazione e uso confermati nella finestra di Aegis, la passkey nel file; annullamento → `NotAllowedError`, senza la richiesta di Safari; Aegis bloccato → le passkey di macOS. Manca webauthn.io, che registra un utente su un sito esterno: lo fa l'utente se vuole |
| 🔶 M5.9 | Componente incluso nella build personale di `Aegis.app`; guida all'attivazione e al rinnovo del certificato | M5.6 | M | Attivo dopo il riavvio di Safari e dopo una nuova build, senza "Allow unsigned extensions". Fatto: `tools/package-macos.sh --safari` e la guida [`docs/safari-local-install.md`](docs/safari-local-install.md). **2026-12-20, da Applicazioni con il vero Aegis:** manifest dei browser corretti da Aegis, Safari approvato e compilazione su un sito vero; il componente non si registrava da solo, ora lo registra Aegis (dettagli in "Ripresa"). Mancano: Safari che lo mostra senza riavvio (con l'utente), un altro browser insieme, il riavvio completo del Mac. Il certificato gratuito scade il 15 dicembre 2027 |

### M6 — Chiusura

| ID | Step | Dipende | Dove | Accettazione |
|---|---|---|---|---|
| M6.1 | Verifica finale V1–V8 sui due sistemi e revisione di sicurezza di socket, Portachiavi e Safari | tutto | W, M | Documento come `docs/verify-8.3.md` |
| M6.2 | Allineamento di `PLAN.md`, decisioni e `docs/protocol.md` | M6.1 | W | Nessun riferimento superato |

**Ordine:** M0 su questo PC; poi sul Mac M1, M4.1 e M4.2, perché permessi e Portachiavi dipendono dalla firma; quindi M2 e M3, M4.3–M4.5, la prova M5.1 e, se riesce, il resto di M5; infine M6. Il lavoro di M0 è sul branch `macos` di GitHub; anche quello sul Mac, pushato il 2026-12-19; l'unione a `master` (Q21) è ancora da fare. Al massimo 2 step in parallelo e 30 minuti per subagent (D93, D140).

## 5. Corrispondenza dei servizi

| Windows | macOS |
|---|---|
| `tray` | `NSStatusItem` |
| `hotkey` | `RegisterEventHotKey`, che non dovrebbe richiedere permessi |
| `autotype` | `CGEvent` con testo Unicode; permesso controllato con `AXIsProcessTrustedWithOptions`, spiegato da una finestra di Aegis (Q15) |
| `clipboard` | `NSPasteboard`, `changeCount` e tipo `org.nspasteboard.ConcealedType` |
| `keyprotect` (DPAPI) | Portachiavi (Q10) |
| `hello` | `LAContext` |
| `memprotect` | `mlock` e chiave di processo (C4); `malloc_zone_pressure_relief` per restituire memoria |
| `session` | Notifiche di `NSWorkspace` e `com.apple.screenIsLocked` (non documentata) |
| `filepicker`, `msgbox`, `urlopen` | `NSOpenPanel`/`NSSavePanel`, `NSAlert`, `NSWorkspace` |
| `autostart` | `SMAppService` |
| `instance`, `pipe` | File di lock e socket Unix |
| `sysinfo` | `~/Library/Application Support/Aegis`, lingue preferite di sistema |

**Differenza strutturale:** su Windows tray, scorciatoia e notifiche di sessione hanno un proprio thread con la sua coda di messaggi. AppKit vuole quasi tutto sul thread principale, già occupato da Slint. Per questo M2.1 viene prima degli altri.

**Manifest dei browser**, sempre `com.aegis.nm.json` dentro `~/Library/Application Support/`:

- Firefox: `Mozilla/NativeMessagingHosts/`
- Chrome: `Google/Chrome/NativeMessagingHosts/`
- Edge: `Microsoft Edge/NativeMessagingHosts/`

## 6. Come funziona Safari

```
pagina ─ content script ─ background ──sendNativeMessage──► AegisSafari.appex (sandbox) ──nm.sock──► aegis
```

- Safari ignora il nome dell'host e consegna i messaggi solo al componente nativo dentro l'app. Il manifest di native messaging non serve.
- Ogni messaggio dal JavaScript ha una sola risposta. Aegis però invia anche eventi spontanei (db bloccato o sbloccato) e tiene aperte richieste lunghe: la conferma di una passkey può durare fino a 10 minuti.
- Due trasporti da confrontare in M5.1:
  - **richiesta in attesa (scelta)**: il JavaScript chiede "novità?" e il componente risponde quando arriva un frame; usa solo il meccanismo documentato;
  - **invio dall'app** con `SFSafariApplication.dispatchMessage`: più immediato, ma la consegna è meno certa.
- Cifratura e associazione restano tra estensione e app. Il componente nativo vede in chiaro solo la chiave durante la prima associazione, come già accade oggi nel ponte.
- L'utente deve attivare l'estensione nelle impostazioni di Safari e consentire i siti. Ogni profilo di Safari può richiedere la propria associazione.

**Misurato in M5.1** (2026-12-19, Safari 27.3 su macOS 27.3; il prototipo è in `target/safari-probe`, fuori da git):

- **Certificato gratuito e niente Xcode: funziona.** L'estensione firmata "Apple Development" si attiva con un clic, senza "Consenti estensioni non firmate" e senza profilo di provisioning. Resta attiva dopo ogni nuova build e riparte da sola.
- **Come si fa il componente in Rust:** eseguibile senza `main`, con `_NSExtensionMain` come punto d'ingresso; la classe che risponde va registrata prima (`__mod_init_func`), perché macOS la cerca per nome. I blocchi di risposta passati a Safari devono dichiarare i loro tipi (`RcBlock::with_encoding`), altrimenti il programma cade. Il gruppo comincia con l'identificativo del team.
- **Velocità:** 1 ms a messaggio, andata e ritorno fino all'app. 50 insieme: ognuno riceve la sua risposta. 1 MiB circa 20 ms per verso; passano anche 4 MiB.
- **`tabs.sendMessage` si perde in certe schede** (visto durante M5.7): la promessa si risolve con `undefined`, anche senza `frameId` e dopo `tabs.get`/`tabs.query`; nelle stesse schede arrivano le risposte a `runtime.sendMessage` e i messaggi su una porta aperta dalla pagina. `storage.onChanged` non arriva. Da che cosa dipenda la scheda non si sa.
- **Limite: 150 messaggi ogni 5 secondi.** Oltre, Safari rifiuta (`SFErrorDomain 3`) finché i più vecchi non hanno 5 secondi. La porta Safari (M5.3) deve contarli e metterli in fila.
- **Trasporto scelto: la richiesta in attesa.** Un evento arriva in 0,2 ms di mediana (massimo 14), contro i 74 (massimo 89) dell'invio dall'app; 60 su 60 e in ordine con tutti e due.
- **Safari spegne lo script dopo 120 secondi** se sulla porta di `connectNative` non passa nulla, anche con richieste aperte. L'invio dall'app non lo risveglia: 8 avvisi su 8 persi, e Safari non segnala errori. **Rimedio provato:** un messaggio da niente sulla porta ogni 45 secondi lo tiene acceso, e una richiesta aperta 660 secondi ha avuto la sua risposta (la conferma di una passkey può durarne 600).
- **Le richieste di uno script spento restano aperte nel componente:** un evento dato a quelle si perde. Serve una conferma, o la lettura dello stato a ogni avvio dello script.
- **`port.postMessage` non va usato per i dati:** 400 messaggi insieme, 142 risposte e fuori ordine.

| API usata dall'estensione | Da Safari |
|---|---|
| Content script con `world: MAIN` (passkey) | 18 |
| `match_about_blank` | 18.4 |
| `storage.session` | 16.4 |
| `commands` con tasti modificabili | 26 |
| `dom.openOrClosedShadowRoot` | 26 |

## 7. Rischi

1. **Permesso per la digitazione.** È cambiato con macOS 27.3, uscito a metà dicembre 2026. Secondo alcuni sviluppatori il vecchio controllo dice "concesso" anche quando i tasti vengono scartati: va provato con cura. Letto il 2026-12-19 nelle note di Apple (le due in fondo): il permesso sta in Impostazioni di Sistema > Privacy e sicurezza > "System & App Protection Override"; l'utente sceglie le singole app oppure tutte, con "Ask First" o "At Any Time"; i permessi dati prima di 27.3 restano. **Non dicono** quale controllo vale per chi invia tasti, né se i tasti rifiutati danno un errore: si misura in M2.6. Il vecchio collegamento diretto alle Impostazioni (`Privacy_AllFiles`) non funziona più.
2. **Firma gratuita.** Portachiavi e avvio al login non hanno conferme chiare con un certificato proprio: si provano presto, subito dopo M4.2.
3. **Memoria su Retina.** Il limite macOS sarà più alto di V1; il valore arriva da M1.4.
4. **Focus del popup.** winit crea finestre normali, non pannelli "non attivanti": il ritorno all'app precedente va provato presto.
5. **Resa del testo.** La correzione del contrasto (D144) è tarata guardando Windows: su macOS va riguardata.
6. **Safari.** I dubbi iniziali sono sciolti da M5.1 (§6, "Misurato"). Restano: il certificato gratuito va rifatto ogni anno; la regola della sandbox che apre il socket di Aegis non è fra quelle che Apple documenta, quindi un nuovo macOS potrebbe toglierla (allora si torna all'App Group di M5.5); la pagina deve essere consentita dall'utente in Safari.

## 8. Fuori da questo piano

iOS e iPadOS, Mac App Store, notarizzazione, Mac Intel, aggiornamento automatico, apertura dei `.kdbx` con doppio clic.

## Fonti

- Permessi in macOS 27.3: [nota per gli utenti](https://support.apple.com/en-us/149699) e [note per sviluppatori](https://developer.apple.com/documentation/macos-release-notes/macos-27_3-release-notes) di Apple
- App non notarizzate: [guida Apple](https://support.apple.com/guide/mac-help/open-a-mac-app-from-an-unidentified-developer-mh40616/mac)
- Safari con certificato gratuito: [ricerca del progetto arcfari](https://github.com/kfriars/arcfari/blob/research/signing/docs/research/signing.md) (non Apple)
- Apple: [messaggi tra app e JavaScript](https://developer.apple.com/documentation/safariservices/messaging-between-the-app-and-javascript-in-a-safari-web-extension), [impacchettare](https://developer.apple.com/documentation/safariservices/packaging-a-web-extension-for-safari), [provare](https://developer.apple.com/documentation/safariservices/running-your-safari-web-extension) e [distribuire](https://developer.apple.com/documentation/safariservices/distributing-your-safari-web-extension) l'estensione, [App Group](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.application-groups)
- Versioni di Safari per API: [MDN browser-compat-data](https://github.com/mdn/browser-compat-data/tree/main/webextensions)
- Native messaging: [Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging), [Edge](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging), [Firefox](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests)
- Tasti, menu e delegato: sorgenti di `i-slint-core` e `i-slint-backend-winit` 1.18.1 e `winit` 0.30.13
