# Revisione di sicurezza dell'estensione (step 6.8)

Data: 2026-11-29. Base: `main` a `de8b815` (estensione degli step 6.1–6.7 e 5.7, `nm-host`, protocollo v1). Revisione del codice, senza un browser vero: ciò che solo un browser può confermare è in §6. Nessun database reale aperto o toccato.

Ambito (riga 6.8 di `PLAN.md`): phishing per dominio, iframe di altra origine, permessi minimi; isolamento della UI disegnata nella pagina; messaggi tra content script, background e popup; ciò che la pagina può sapere; oracolo di `check_password`; password in memoria del background; contenuto di `storage`; CSP e `web_accessible_resources`; manifest del native host.

Decisioni tenute presenti: D20, D23, D24, D50, D94 (403, 411), D95, D98–D105, D107, R4.

## 1. Superficie

```text
pagina (mondo della pagina)
  │  eventi DOM (solo isTrusted contano), valori dei campi
  ▼
content script (mondo isolato, ogni frame http/https e i loro about:blank)
  │  runtime.sendMessage {kind: "aegis.*"}  — mai un URL
  ▼
background ── gateway.ts / proposals.ts / popup-service.ts
  │  URL = sender.url del frame 0 (o tab.url con activeTab per il popup)
  ▼
native messaging (stdio) ── nm-host (inoltra byte, nessuna chiave) ── named pipe (ACL utente) ── app
                                                                     l'app ricontrolla D20 per ogni voce
```

## 2. Riepilogo

| # | Severità | Tema | Stato |
|---|---|---|---|
| S1 | Media | Overlay (icona, menu, barra) reso trasparente dalla pagina e cliccato senza che l'utente lo veda | **Corretto** (`src/ui/guard.ts`, 11 test nuovi); nel 6.13 rinforzato dal top layer, guard invariato salvo il `<dialog>` modale (§10) |
| S2 | Media (residuo) | Esca disegnata **sopra** l'overlay con `pointer-events: none`, o top layer (`<dialog>` modale, popover) | **In parte corretto nel 6.13** (D111/631: host nel top layer; 630: dentro il dialog modale). **6.14** (D112/666): il guard richiede l'host nel top layer e l'host è ri-mostrato subito (§11). Resta il fullscreen: domanda **662** (step 6.15) |
| S3 | Media | Compilazione immediata con una sola voce anche su un sottodominio (qualità `domain`) o su `http` | **Corretto nel 6.10** (D108/610: menu con l'host in Punycode) |
| S4 | Bassa | `aegis.ping` servito a qualsiasi contesto dell'estensione, content script compresi | **Corretto** (solo pagine dell'estensione, test) |
| S5 | Bassa | Chiave di associazione in `storage.local`, leggibile dai content script | **Corretto nel 6.10** (D108/614: IndexedDB dell'estensione, migrazione) |
| S6 | Bassa | `save_login` salva l'URL intero della pagina (query, frammento, credenziali nell'URL) | **Corretto nel 6.10** (D108/613: `schema://host[:porta]/percorso`, tagliato dall'app) |
| S7 | Bassa | Username del primo passo e barra di salvataggio passano da un sito all'altro nella stessa scheda | **Corretto nel 6.10** (D108/612: legati all'host) |
| S8 | Bassa | Id Firefox `aegis@aegis.local` non riservato su AMO | Proposto: domanda **615** |
| S9 | Info | `check_password` come oracolo | Accettato, documentato (§3.9) |
| S10 | Info | Password nella memoria del background (JS non azzera le stringhe) | Accettato (§3.10) |
| S11 | Info | Ciò che la pagina può sapere: estensione presente, esito della proposta | Accettato (§3.11) |
| S12 | Info | `not_associated` non autenticato fa rifare l'associazione | Accettato, confine R4 (§3.12) |
| S13 | Info | CSP delle pagine dell'estensione: quella predefinita di MV3 | Proposto per il 6.9 (§3.13) |
| S14 | Info | Pagine in prerender (Chrome) con `frameId` ≠ 0 | Da verificare (§6) |
| S15 | Info | Id Chrome/Edge da una `key` pubblica; manifest del native host nella cartella dati | Accettato, confine R4 (§3.15) |

Nessun problema trovato nelle regole di corrispondenza (D20/D50), nel trattamento degli iframe di altra origine, nei controlli del mittente del gateway e del popup, nei permessi. I controlli che reggono sono in §4.

## 3. Dettaglio

### S1 — Clickjacking dell'overlay reso trasparente (Media, corretto)

**Descrizione.** Icona, menu e barra stanno in un host figlio di `<html>` con shadow root chiusa e `:host { all: initial !important }`: la pagina non può leggerli né cambiarne lo stile (nella cascata, una dichiarazione `!important` dentro la shadow root vince su quella della pagina, attributo `style` compreso). Può però renderli trasparenti **da fuori**: `opacity`, `filter: opacity()` o `mask-image` su `<html>` valgono per tutto il sottoalbero, e la pagina può anche spostare l'host dentro un elemento suo (`div.appendChild(host)`) e rendere trasparente quello. L'overlay resta cliccabile.

**Scenario.** È l'attacco "DOM-based extension clickjacking" reso pubblico nel 2025 contro molti password manager. Su una pagina che combacia con una voce (un sottodominio con contenuti di terzi, un sottodominio abbandonato e ripreso, un XSS: vedi S3), la pagina mette `html { opacity: 0 }` e disegna un finto pulsante ("Accetta i cookie") esattamente sopra l'icona del campo, che si sposta dove vuole. Un clic dell'utente: con una sola voce si compila subito (D99) e la pagina legge username e password. Lo stesso per una voce del menu, per l'Invio col menu aperto e per "Salva" nella barra.

**Correzione applicata.** `src/ui/guard.ts`, `drawnForUser(host)`: prima di agire su un clic o un tasto, l'overlay controlla che l'host sia ancora figlio di `<html>` e che né l'host né un antenato abbiano `opacity` < 1, un `filter` con `opacity()` < 1 o una `mask-image`. Se il controllo fallisce l'evento non fa nulla (e un host spostato torna sotto `<html>`). Applicato a: clic sull'icona, clic su una voce, Invio nel menu (`overlay.ts`), pulsanti della barra (`bar.ts`). Gli altri filtri (`grayscale`, `invert`, usati da siti e da estensioni del tema scuro) non bloccano nulla. Test: `test/clickjacking.test.ts` (icona invisibile, menu reso invisibile dopo l'apertura, host spostato in un contenitore trasparente, barra trasparente, filtri innocui) e `test/isolation.test.ts` (host tolto dalla pagina: il primo clic lo rimette, il secondo apre il menu).

**Effetto visibile.** Nessuno sulle pagine normali. Su una pagina che anima l'opacità di `<html>` (dissolvenza all'apertura) un clic durante l'animazione non fa nulla; il successivo sì.

### S2 — Esca sopra l'overlay (Media, residuo; domanda 611)

**Descrizione.** Il controllo di S1 non vede un elemento della pagina disegnato **sopra** l'overlay con `pointer-events: none`: l'utente vede l'esca, il clic l'attraversa e arriva all'icona o alla voce. Lo stesso vale per il top layer (`<dialog>` aperto con `showModal()`, popover), che sta sopra anche a `z-index: 2147483647`; lì però il clic non arriva all'overlay, quindi è solo un problema di visibilità (D99/504). `elementFromPoint` non aiuta: ignora gli elementi con `pointer-events: none`.

**Scenario.** Come S1, con l'esca opaca sopra al menu invece della pagina trasparente: l'utente crede di cliccare "Continua" e sceglie una voce.

**Proposta.** Domanda 611. **Stato dopo il 6.13:** vedi §10 (poi §11 per il 6.14, §12 per il 6.15 e §13 per il 6.16: il ping-pong dei popover è chiuso).

### S3 — Compilazione immediata su un sottodominio o su `http` (Media; domanda 610)

**Descrizione.** Con D20 una voce `example.com` combacia con ogni host dello stesso dominio registrabile (`qualunque.example.com`), e con D99 una sola voce si compila al primo clic sull'icona, senza menu. Il nome del sito non compare da nessuna parte prima della compilazione. Su `http` (voce salvata `http`, D50) la pagina può essere riscritta da chi sta sulla rete.

**Scenario.** `example.com` ospita contenuti degli utenti su `u123.example.com` (o un sottodominio punta a un servizio dismesso e qualcuno lo riprende). Quel sottodominio non è nella Public Suffix List: per D20 combacia. La pagina dell'attaccante mostra un modulo di login; l'utente clicca l'icona (o un'esca, S1/S2) e la password di `example.com` è compilata lì. Su una rete ostile, la pagina `http://` di un sito salvato in `http` è dell'attaccante per intero.

**Proposta.** Domanda 610. (Che l'app ricontrolli l'URL non basta: il sottodominio *combacia* per regola.)

**Correzione (step 6.10, D108/610).** Il gateway passa al content script il campo `match` di `get_logins` per ogni voce e il sito della pagina (`host` = `URL.host` di `sender.url`, quindi in Punycode e con la porta; `secure` = `https`), letto dal background e mai dalla pagina. Una sola voce si compila al primo clic (o con Alt+Freccia giù) solo se `match` è `host` o `path` e la pagina è `https`; altrimenti si apre il menu con la voce e, sopra, "Compilare su `host`?". Vale anche per il campo del codice TOTP con una sola voce. Una qualità sconosciuta conta come `domain`. Non cambiano: la voce ricordata del primo passo (domanda 621) e la scelta dal popup, che mostra già l'host. Test: `test/ui.test.ts`, `test/totp.test.ts`, `test/gateway.test.ts` (D108/610).

### S4 — `aegis.ping` senza controllo del mittente (Bassa, corretto)

**Descrizione.** Il ramo `aegis.ping` di `background.ts` rispondeva a qualsiasi contesto dell'estensione, content script di qualunque pagina compresi (le pagine web non possono mandarlo, le altre estensioni passano da `onMessageExternal`, che non è ascoltato). Un renderer compromesso poteva sapere se il db è bloccato e far partire una connessione (e, senza associazione, la finestra di approvazione nell'app) senza alcuna azione dell'utente.

**Correzione applicata.** Solo le pagine dell'estensione fuori da una scheda: stessa regola del popup, ora in `fromExtensionPage()` (`popup-service.ts`), usata da entrambi. Test in `test/clickjacking.test.ts`.

### S5 — Chiave di associazione in `storage.local` (Bassa; domanda 614)

**Descrizione.** `storage.local` contiene `pairing = {id, key}` in chiaro (base64), come scritto in `docs/protocol.md` §4.1. In Chrome, Edge e Firefox `storage.local` è accessibile anche ai content script (a differenza di `storage.session`), quindi al processo di ogni pagina.

**Scenario.** Una falla del renderer su un sito qualsiasi (non serve che sia un sito salvato) legge la chiave tramite l'API `storage` del content script. Da remoto non basta: la chiave serve a parlare con la pipe locale, quindi l'attaccante deve avere anche un processo sulla macchina (confine R4). Rende però possibile un attacco in due tempi.

**Proposta.** Domanda 614.

**Correzione (step 6.10, D108/614).** La chiave sta nell'IndexedDB dell'origine dell'estensione (`src/pairing-store.ts`, `docs/protocol.md` §4.1), che un content script non apre: il suo `indexedDB` è quello dell'origine della pagina. Migrazione da `storage.local` al primo caricamento: scrittura in una transazione che non sovrascrive un record valido, rimozione da `storage.local` solo dopo la conferma; con IndexedDB fuori uso o scrittura fallita si usa la copia vecchia e si riprova. Il bundle del content script non contiene né `storage.local` né `indexedDB` (test). Test: `test/pairing-store.test.ts` (11). Da provare nei tre browser (§6).

### S6 — URL intero nella voce salvata (Bassa; domanda 613)

**Descrizione.** La barra "Salva" manda a `save_login` l'URL del frame (`sender.url`) così com'è e l'app lo scrive nel campo URL della voce. Può contenere query e frammento (`?token=…`, `#access_token=…`, `?session=…`) e, raramente, credenziali (`https://utente:pw@host/`).

**Scenario.** Un login con un token monouso nell'URL: il token finisce nel db, visibile nell'app, copiato con la voce, sincronizzato col file. Nessuna fuga verso terzi (il db è cifrato), ma è un dato che non serve: per D50 il percorso serve solo a ordinare.

**Proposta.** Domanda 613.

**Correzione (step 6.10, D108/613).** `browser_save_login` (`crates/app/src/browser.rs`, `stored_url`) scrive nella voce solo `schema://host[:porta]/percorso`, qualunque URL mandi il client (credenziali prima di `@`, query e frammento tolti; `\` letto come `/`; percorso vuoto = `/`); il titolo predefinito è l'host. L'estensione manda già l'URL tagliato (`savedUrl` in `src/proposals.ts`); `get_logins` e `check_password` usano ancora l'URL della pagina. Test: `a_saved_url_keeps_scheme_host_port_and_path_only` e `a_saved_login_keeps_no_query_fragment_or_credentials_of_the_page_url` (Rust), `test/capture.test.ts`.

### S7 — Dati del primo passo e barra tra siti diversi (Bassa; domanda 612)

**Descrizione.** `proposals.ts` tiene per **scheda** (non per sito) lo username del primo passo (`captureStep`, 10 minuti) e la proposta in attesa. Se nella stessa scheda si passa da `a.example` a `b.example`, il secondo passo di `b` usa lo username digitato su `a`; e la barra di `a` (host, username, titoli delle voci da aggiornare) può essere disegnata dal content script di una pagina di un altro sito dopo la navigazione (scelta voluta per i login che reindirizzano). La pagina non legge la barra (shadow root chiusa); un renderer compromesso di `b` sì. La voce ricordata del gateway, invece, è già al sicuro: torna solo se è tra le voci del sito nuovo.

**Proposta.** Domanda 612.

**Correzione (step 6.10, D108/612).** In `src/proposals.ts` lo username del primo passo è legato a `URL.host` (host e porta) e serve solo a un secondo passo dello stesso host. La barra disegnata da una pagina di un altro host non riceve username né titoli: "Salvare…? Un accesso a `host`." o "La password di `host` è cambiata."; il salvataggio va sempre all'URL del login. Un aggiornamento con più voci tra cui scegliere non è disegnato su un altro host (resta in attesa: domanda 620). Test: `test/capture.test.ts` (D108/612).

### S8 — Id Firefox non riservato (Bassa; domanda 615)

**Descrizione.** Il manifest del native host per Firefox ammette `aegis@aegis.local` (D94/411). AMO non verifica chi usa un id `nome@dominio`: chiunque può pubblicare (anche non in elenco) un'estensione firmata con quell'id finché Aegis non lo occupa.

**Scenario.** Un'estensione malevola con quell'id, installata dall'utente, può avviare `nm-host` e chiedere l'associazione. Serve comunque l'approvazione nell'app (codice di conferma); il nome mostrato lo sceglie l'estensione, quindi può dire "Firefox".

**Proposta.** Domanda 615.

### S9 — `check_password` come oracolo (Info, accettato)

Chi ha la sessione può provare password una per una su una voce del sito. Non dà più di `get_credentials`, che la stessa sessione può già chiedere (`docs/protocol.md` §5.4). Dalla pagina: il content script manda `aegis.capture` solo dopo un invio fatto dall'utente (`isTrusted`), quindi una pagina può far confrontare **una** password per clic dell'utente (cambiando il valore del campo in un proprio ascoltatore in cattura su `window`, che gira prima del nostro) e dedurre l'esito da barra sì / barra no (S11). Una prova per clic, solo per le voci che combaciano con quel sito, che riceve la password vera a ogni compilazione: nessun guadagno reale. Un limite di frequenza nell'estensione non fermerebbe chi ha la chiave di sessione, l'unico per cui l'oracolo valga qualcosa; nell'app sarebbe un cambio del protocollo senza beneficio. **Nessun limite**; il confronto è in tempo costante (`secrets_equal`).

### S10 — Password nella memoria del background (Info, accettato)

La password inviata resta in `Pending.password` (una per scheda, al massimo 16) fino alla risposta, alla chiusura della scheda o a 2 minuti (D102/532), mai in `storage` né rimandata al content script (test `capture.test.ts`). Le stringhe JavaScript non si possono azzerare: `password = null` toglie il riferimento, la memoria la libera il garbage collector quando vuole. Lo stesso vale per la risposta di `get_credentials`, che attraversa il background verso il content script. Limite del linguaggio, uguale per ogni estensione; in Chrome il service worker viene terminato dopo circa 30 s di inattività, il che accorcia la vita reale.

### S11 — Ciò che la pagina può sapere (Info, accettato)

- **Che l'estensione c'è:** l'host è un elemento figlio di `<html>` senza attributi, con un tag casuale `x-` + 12 cifre esadecimali e una shadow root chiusa (un `attachShadow` della pagina su di esso fallisce). Compare solo se la pagina ha campi di login. Niente `web_accessible_resources`, quindi nessuna risorsa `chrome-extension://` da sondare.
- **Quante voci:** col menu aperto, il hit-testing (`elementsFromPoint`) dice dove c'è l'overlay e quindi l'altezza del menu.
- **L'esito della proposta:** comparsa dell'host della barra dopo un invio = "nuovo username o password diversa"; nessuna barra = "password uguale a quella salvata" (S9).
- **Nessun segreto nel DOM:** titoli e username solo dentro la shadow root chiusa, dopo il clic; password e codici solo nel valore del campo compilato; l'evento `input` non porta `data`; un solo `keydown`/`keyup` "Unidentified" per campo (D100/510). Nessuna variabile globale, `postMessage` o evento personalizzato (test `isolation.test.ts`).
- **Tempi:** nessuna richiesta all'app senza un'azione dell'utente (clic, tasto, invio di un modulo); l'icona compare dal rilevamento dei campi, non dal contenuto del db.

### S12 — `not_associated` non autenticato (Info, accettato)

Le buste `error` prima di `opened` non sono autenticate. Un processo locale che si spaccia per l'app o per `nm-host` può rispondere `not_associated`: l'estensione cancella l'associazione e ne chiede una nuova, durante la quale la chiave viaggia in chiaro sulla pipe (domanda 340, D94). Serve un processo dello stesso utente (R4) e l'utente vede una finestra di approvazione che non ha chiesto. Nessuna correzione.

### S13 — CSP (Info, proposto per il 6.9)

Nessuna `content_security_policy` nel manifest: vale quella predefinita di MV3 (niente script remoti, inline o `eval`). Il popup non ha script inline e costruisce il DOM solo con `textContent`. Una CSP esplicita più stretta (`default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`) non aggiunge protezioni concrete oggi e un valore rifiutato da un browser bloccherebbe l'estensione intera: da aggiungere solo insieme alla prova nei tre browser veri (step 6.9). Il test `test/manifest.test.ts` fallisce se qualcuno allenta la CSP o aggiunge `web_accessible_resources` / `externally_connectable` senza una nuova revisione.

### S15 — Id Chrome/Edge e manifest del native host (Info, accettato)

La `key` di `chrome.json`/`edge.json` è pubblica: chiunque carichi in modalità sviluppatore un'estensione non impacchettata con la stessa `key` ottiene lo stesso id e quindi l'accesso al native host. Richiede un'azione locale sul profilo del browser (R4); un'estensione degli store ha l'id che le assegna lo store (D105/553). `allowed_origins` contiene solo `chrome-extension://ljjmblabdfpibdlpgpkpekhpckaceede/` e `allowed_extensions` solo `aegis@aegis.local`, senza caratteri jolly (`crates/platform/src/nativehost.rs`); i manifest stanno nella cartella dati dell'utente e le chiavi in `HKCU`, modificabili da un processo dello stesso utente (R4). La chiave privata non è nel repository (verificato: nessun file `.pem` né `PRIVATE KEY` fuori dal codice delle passkey).

## 4. Controlli che reggono

**Corrispondenza URL → voce (D20, D50).** La decide l'app (`Vault::find_entries_for_url`, `crates/core/src/urlmatch/`) e la ricontrolla per ogni voce in `get_credentials`, `get_totp`, `check_password`, `update_password` (`url_mismatch`, `crates/app/src/browser.rs` `browser_entry`). L'estensione non decide nulla: riceve solo voci già filtrate e controlla che la risposta sia per la voce chiesta.

| Caso | Comportamento |
|---|---|
| Lookalike (`examp1e.com`, `example.com.evil.com`, `example.co`) | Domini registrabili diversi: nessuna corrispondenza |
| IDN / punycode (`exаmple.com` con la "а" cirillica) | Il browser dà l'host in `xn--…`; l'app confronta in Punycode senza mappature Unicode: resta diverso. Popup e barra mostrano `URL.host`/`hostname`, quindi in Punycode: un sito sosia non si traveste da quello vero |
| Userinfo (`https://example.com@evil.com/`) | Host `evil.com` sia per il browser sia per l'app |
| Sottodomini | Stesso dominio registrabile secondo la PSL (`a.github.io` ≠ `b.github.io`); vedi S3 |
| Porte | Devono coincidere; `http` → `https` solo tra le porte predefinite |
| `http` su pagina `https` (D50) | Voce `http` proposta su `https`; voce `https` mai su `http` |
| IP, `localhost`, nomi a un'etichetta | Solo se identici; forme IPv4 strane rifiutate |
| `data:`, `blob:`, `file:`, `about:`, `javascript:` | Content script non iniettato (match solo `http`/`https`), oppure frame `about:blank`/`srcdoc` con `sender.url` non `http(s)`: `isServedUrl` → `blocked`. Popup su una pagina così: solo lo stato |
| Redirect durante la compilazione | Una navigazione tra documenti distrugge il content script: la risposta del background non arriva a nessuno. Una navigazione nello stesso documento resta nella stessa origine. Il popup che sceglie una voce dopo che la scheda è cambiata: il content script nuovo chiede col proprio `sender.url` e l'app risponde `url_mismatch`. La voce ricordata del primo passo torna solo se è tra quelle del sito nuovo; il TOTP passa dagli stessi controlli |

**Iframe di altra origine (D99/500, D102/537, D94/403).** Il content script gira in ogni frame (D98/490) ma il gateway serve solo `frameId === 0` con URL `http(s)`: `aegis.logins`, `aegis.credentials`, `aegis.totp`, `aegis.capture`, `aegis.capture-step`, `aegis.pending`, `aegis.answer` da un sotto-frame ricevono `blocked` senza contattare l'app. La cattura parte solo nel frame principale. Una pagina `evil` che incornicia il sito vero non ottiene nulla, e nemmeno un iframe `evil` dentro il sito vero. Il frame principale non legge i frame di altra origine (non può) né quelli della stessa origine (D98/490).

**Messaggi.** `runtime.onMessage` riceve solo dai contesti di questa estensione (le pagine web non hanno `runtime.sendMessage` verso di essa e le altre estensioni arrivano a `onMessageExternal`, non ascoltato). Gateway: `sender.id`, `frameId`, `tab.id`, `sender.url`; nessun URL letto dal messaggio (test "a page that lies about itself"). Popup: senza scheda e con URL dell'estensione; l'URL della scheda lo legge il background. Content script: accetta solo dall'estensione, risponde solo ai comandi previsti. Ogni messaggio è letto da un parser stretto (tipi, UUID delle voci, lunghezze ≤ 16 KiB): un campo in più è ignorato, un valore sbagliato annulla il messaggio.

**Isolamento della UI.** Shadow root chiusa, tag casuale, nessun attributo sull'host (dal 6.13 il solo `popover="manual"`, domanda 661), foglio di stile costruito (non soggetto alla CSP della pagina), `all: initial !important`, ogni azione solo con `isTrusted` (gli eventi della pagina, `click()` e `dispatchEvent` non aprono né guidano nulla: test `isolation.test.ts`), e ora il controllo di S1. Il setter nativo di `value` e i prototipi usati dal content script sono quelli del mondo isolato (Chrome) o visti attraverso Xray (Firefox): la pagina non può intercettarli.

**Storage.** `storage.local`: solo `pairing` (S5); dal 6.10 vuoto, la chiave sta nell'IndexedDB dell'estensione. `storage.session`: `remembered` (id scheda → id voce e scadenza, al massimo 32) e `unavailableShown` (un booleano); niente username, URL o password. Le password non finiscono mai in `storage` (test).

**Permessi.** `activeTab`, `nativeMessaging`, `storage`; nessun `host_permissions`, `tabs`, `scripting`, `webRequest`, `cookies`. `commands` senza tasto predefinito (D101/521). I content script su `http://*/*` e `https://*/*` con `all_frames` e `match_about_blank` servono al rilevamento (D98) e fanno comparire l'avviso "leggere e modificare i dati di tutti i siti": inevitabile per un password manager. Domanda 529 (`activeTab` basta?): l'opzione A (`tabs`) darebbe all'estensione l'URL di tutte le schede, sempre, cioè la cronologia di navigazione; resta da preferire solo se la prova mostra che serve. L'opzione B (URL dal content script) va contro §1 del protocollo e il gateway, che non si fidano dell'URL della pagina: sconsigliata. `tabs.onUpdated` dà `status` anche senza `tabs`.

**Native host.** `nm-host` non ha chiavi e inoltra byte, con i limiti dei frame controllati prima di allocare; pipe con ACL dell'utente; manifest con id esatti (S15).

## 5. Domande 610–615

| # | Domanda | Opzioni | Raccomandazione |
|---|---|---|---|
| 610 | (S3) Compilare al primo clic una sola voce che combacia solo per dominio (sottodominio diverso) o su una pagina `http`? Oggi sì (D99) | A) com'è; B) in quei due casi niente compilazione immediata: si apre il menu con la voce e, sopra, l'host della pagina (in Punycode); con host identico su `https` resta la compilazione immediata; C) come B, e il menu mostra sempre l'host della pagina | **B**: costa un clic solo nei casi a rischio. Serve il campo `match` di `get_logins`, già nel protocollo, fino al content script (oggi il gateway lo toglie) |
| 611 | (S2) Esca della pagina sopra l'overlay (`pointer-events: none`) e top layer | A) accettare il residuo e documentarlo; B) host nel top layer (Popover API, `popover="manual"`, riportato in cima quando la pagina apre un suo dialog/popover): sopra a tutto, risolve anche D99/504; C) in Chrome ed Edge, prima di agire, `IntersectionObserver` v2 (`trackVisibility`) per sapere se l'overlay è coperto; Firefox resta con il controllo di S1 | **B + C da provare nel 6.9**, insieme a D99/504, nei browser veri; fino ad allora A |
| 612 | (S7) Username del primo passo e barra di salvataggio quando nella stessa scheda si cambia sito | A) com'è (per scheda); B) username del primo passo usato solo sullo stesso host; la barra resta disegnabile anche su un altro sito (login che reindirizzano) ma senza username né titoli, solo "Salva il login di `host`?"; C) tutto solo sullo stesso host | **B**: chiude la fuga verso un sito diverso senza rompere i login che reindirizzano |
| 613 | (S6) Che URL scrivere in una voce salvata dalla barra | A) com'è (URL intero); B) `schema://host[:porta]/percorso`, senza query, frammento e credenziali; C) solo l'origine | **B**, fatto nell'app (`browser_save_login`), così vale per ogni client: il percorso resta per l'ordinamento (D50) |
| 614 | (S5) Dove tenere la chiave di associazione | A) com'è (`storage.local`, R4); B) in IndexedDB dell'estensione, che solo il background e le pagine dell'estensione vedono, con migrazione da `storage.local`; C) B, cifrata con una chiave WebCrypto non estraibile tenuta nello stesso IndexedDB | **B** (C non aggiunge nulla contro chi legge già l'IndexedDB). Va aggiornato `docs/protocol.md` §4.1. Da provare nei tre browser |
| 615 | (S8) L'id Firefox `aegis@aegis.local` | A) com'è fino alla pubblicazione (D94/411); B) riservarlo ora firmando su AMO una versione non in elenco (distribuzione propria), prima dell'uso quotidiano in Firefox; C) passare a un id con un dominio dell'utente | **B** prima di usare l'estensione ogni giorno; nessun cambio nel codice |

## 6. Da verificare in un browser vero (step 6.9 e prova del 6.1)

- Il controllo di S1 coi valori calcolati veri: `opacity`, `filter` (`none`), `mask-image` (`none`) su `<html>` in Firefox, Chrome, Edge; nessun falso allarme con un'estensione del tema scuro attiva (filtro `invert` su `<html>`) e su pagine con animazioni d'apertura.
- Un sito che sposta o toglie l'host: l'icona torna al cambio successivo dei campi, il menu col tasto.
- `sender.url` contiene il frammento? (S6: dal 6.10 non incide più, l'app lo toglie comunque).
- `storage.session` dal content script nei tre browser (deve risultare inaccessibile). Dopo il 6.10 (S5): la migrazione della chiave da `storage.local` all'IndexedDB con un'associazione già fatta (nessuna nuova approvazione, `storage.local` vuoto dopo); IndexedDB nel service worker (Chrome, Edge) e nell'event page (Firefox); che "Cancella dati di navigazione" e la navigazione anonima non tolgano né tocchino la chiave.
- Dopo il 6.10 (S3): il menu con "Compilare su `host`?" su un sottodominio e su una pagina `http`, e il testo dell'host IDN in Punycode.
- Pagine in prerender (Chrome): il content script può avere `frameId` ≠ 0 fino all'attivazione (S14), e il gateway risponde `blocked`; controllare che dopo l'attivazione il frame principale sia servito.
- Domanda 529: `tab.url` con `activeTab` dal popup e dal comando da tastiera.
- `<dialog>` modale e popover della pagina sopra il menu (D99/504, domanda 611).
- Un'estensione non impacchettata con la stessa `key` riceve lo stesso id (S15, atteso).

## 7. Modifiche di questo step

- `extension/src/ui/guard.ts` (nuovo): `drawnForUser`.
- `extension/src/ui/overlay.ts`, `extension/src/ui/bar.ts`: azioni solo se l'overlay è davvero disegnato; host rimesso sotto `<html>` se la pagina lo sposta.
- `extension/src/popup-service.ts`, `extension/src/background.ts`: `fromExtensionPage`, usato dal popup e da `aegis.ping`.
- Test: `extension/test/clickjacking.test.ts`, `extension/test/manifest.test.ts` (nuovi), `extension/test/isolation.test.ts` (host tolto dalla pagina).
- Nessuna modifica a Rust, al protocollo, ai permessi o al manifest.

## 8. Step 6.10 (D108)

Corretti S3 (610), S7 (612), S6 (613), S5 (614): dettagli sotto ciascun punto in §3. File: `extension/src/bridge.ts`, `gateway.ts`, `ui/controller.ts`, `ui/overlay.ts`, `ui/strings.ts`, `ui/bar.ts`, `proposals.ts`, `pairing-store.ts` (nuovo), `native.ts`, `background.ts`; `crates/app/src/browser.rs`; `docs/protocol.md` §4.1 e §5. Test nuovi o estesi: `extension/test/pairing-store.test.ts` e `fake-idb.ts` (nuovi), `ui.test.ts`, `totp.test.ts`, `gateway.test.ts`, `capture.test.ts`; `crates/app/src/browser.rs` e `crates/app/tests/browser.rs`. Permessi e manifest invariati.

## 9. Esito della verifica in Chrome ed Edge (step 6.9)

Il controllo di S1 sui valori calcolati veri, storage.session dal content script e il <dialog> modale (D99/504, domanda 611) sono stati provati in Chrome 158 ed Edge 158: vedi docs/browser-check-6.9.md (esiti, misure di Popover API e IntersectionObserver v2, domande 630-633, parti non provabili).

## 10. Step 6.13: top layer e `<dialog>` modali (D111/630-631)

Dettagli, misure ed esiti in `docs/browser-check-6.9.md` §7 (Chrome 158, Edge 158, Firefox 161).

**Cosa è cambiato.** L'host dell'overlay e quello della barra sono un `popover="manual"` mostrato con `showPopover()` (`src/ui/layer.ts`) e tornano in cima a ogni `toggle` di apertura di un elemento della pagina. Se la pagina ha un `<dialog>` modale aperto, l'host sta DENTRO il più recente (un host fuori è inerte anche nel top layer) e torna sotto `<html>` alla chiusura. `guard.ts`: genitore valido = `<html>` oppure quel `<dialog>` modale aperto scelto dall'overlay, e solo quello; gli altri controlli (trasparenza su ogni antenato, dialog compreso) sono invariati. IntersectionObserver v2 non adottato (632).

**S1 (corretto, rinforzato).** Il guard resta l'unica difesa per l'host spostato dalla pagina in un suo elemento (che esce dal top layer) e per un dialog modale reso trasparente dalla pagina (provato nei tre browser). In Chrome ed Edge `opacity`/`filter`/`mask` su `<html>` non raggiungono più il top layer: il guard li blocca comunque (prudente, nessun cambio di comportamento). In Firefox un `filter` su `<html>` vale anche per il top layer (misurato): `filter: opacity()` resta bloccato dal guard; gli altri filtri (`brightness(0)` e simili) restano come prima del 6.13, ma colpiscono allo stesso modo le esche della pagina (domanda 660).

**S2 (in parte corretto).** Corretto contro le pagine che si limitano a disegnare: esca con `pointer-events: none` o elemento opaco a `z-index` massimo sopra l'icona o il menu, popover della pagina aperto dopo il nostro, `<dialog>` modale (prima: icona inerte). Provato nei tre browser (colore dipinto, `elementFromPoint`, clic veri). Residui, tutti con una pagina che agisce apposta:
- la pagina chiama `hidePopover()` sul nostro host, ne annulla il `beforetoggle` o gli toglie l'attributo: l'host torna come prima del 6.13 (sotto un'esca possibile) fino alla prossima azione dell'overlay; con la compilazione immediata (una sola voce, `https`, stesso host) basta un clic: domanda **666** (raccomandato: il guard richiede `:popover-open` dove c'è la Popover API);
- la pagina ri-mostra il suo popover a ogni nostro `toggle` (si alternano), o usa `requestFullscreen()`, che entra nel top layer senza `toggle`: domanda **662**;
- popover e dialog dentro shadow root della pagina non sono visti: domanda **663** (per i dialog è un limite di funzione, non di sicurezza: l'host resta inerte come prima).

**Effetti visibili.** La pagina vede `popover="manual"` sull'host e i suoi `toggle` (661). Le icone dei campi fuori dal dialog modale aperto, o coperti da un popover della pagina, ora sono disegnate sopra (664). La barra di salvataggio ha lo stesso trattamento (665).

**Test.** `extension/test/top-layer.test.ts` (17, con `test/top-layer-stub.ts` al posto del top layer che jsdom non ha); prove nei browser veri in `extension/browser-check/checks-613.mjs` (Chrome, Edge, Firefox), `firefox-check.mjs`, `firefox-lab.mjs`.


## 11. Step 6.14: guard sul top layer, dialog nelle shadow root, icone nel modale (D112/663, 664, 666)

Dettagli ed esiti in `docs/browser-check-6.9.md` §8.

**S2 (residui del 6.13 chiusi in parte).** Una pagina che nasconde il nostro popover, ne annulla il `beforetoggle` o gli toglie/cambia l'attributo non ottiene più un clic sotto un'esca: il guard agisce solo con l'host `:popover-open` dove c'è la Popover API, e l'host è ri-mostrato subito (anche in Firefox, dove togliere l'attributo non manda `toggle`: si osserva l'attributo). Una pagina che lo chiude sempre rende l'overlay inutilizzabile solo su sé stessa (al più 10 ri-mostrate al secondo, domanda 670). Resta il fullscreen (662, step 6.15).

**663.** Un `<dialog>` modale in una shadow root aperta che contiene i campi prende l'host (e la barra); il guard percorre gli antenati nel flat tree. Restano fuori: le shadow root chiuse e i dialog di shadow root che non contengono campi rilevati (domanda 673).

**664.** Con un dialog modale aperto le icone dei campi inerti fuori dal dialog non sono disegnate e non agiscono.

**Test.** `extension/test/top-layer-614.test.ts` (15); `extension/browser-check/checks-614.mjs` (Chrome, Edge, Firefox).


## 12. Step 6.15: fullscreen e ping-pong dei popover (D112/662)

Dettagli, misure ed esiti in `docs/browser-check-6.9.md` §9.

**Cosa è cambiato.** `layer.ts`: a `fullscreenchange` o `webkitfullscreenchange` di ingresso l'host è ri-mostrato (torna sopra l'elemento a schermo intero); i raise sono limitati a 10 al secondo, come le ri-mostrate della 670, così il ping-pong con la pagina si ferma (prima: decine di migliaia di giri al secondo, scheda che in Chrome ed Edge non rispondeva più agli input).

**S2, fullscreen (non sfruttabile per i clic, misurato).** Fuori dall'elemento a schermo intero tutto è inerte nei tre browser, anche il top layer: un'esca a schermo intero con `pointer-events: none` non porta il clic all'overlay, né prima né dopo il 6.15. Con `<html>` a schermo intero l'host è dentro e funziona come prima. Effetto visibile del 6.15: le icone sono disegnate sopra l'elemento a schermo intero ma non agiscono (domanda 701).

**S2, ping-pong di popover (residuo, misurato).** Dopo 10 giri la pagina resta sopra; un suo popover-esca con `pointer-events: none` fa arrivare il clic all'icona (menu aperto, voci chieste al background) nei tre browser. Il guard non lo vede (l'host è `:popover-open`). Rifiutare i clic in quello stato non è stato implementato: domanda **700** (raccomandato: il guard rifiuta finché un raise è stato negato dal limite). Limite dei raise: domanda 702.

**Test.** `extension/test/top-layer-615.test.ts` (8); `extension/browser-check/checks-615.mjs` (Chrome, Edge, Firefox).

## 13. Step 6.16: clic rifiutati mentre la pagina è sopra l'host (D113/700)

Dettagli, misure ed esiti in `docs/browser-check-6.9.md` §10.

**S2, ping-pong di popover: chiuso.** Quando il limite dei raise (10 al secondo) ne nega uno, l'host è "coperto" (`layer.ts`, `covered`) finché uno show non riesce. `guard.ts` (`mayAct`) rifiuta allora clic e tasti che agiscono (icona, voci, Invio nel menu, pulsanti della barra di salvataggio, D112/665) e ri-mostra l'host una volta (`raiseForUser`), fuori dal limite ma contato in esso. Misurato in Chrome, Edge e Firefox: il clic attraverso il popover-esca non apre il menu né chiede nulla al background; se la pagina smette, il clic successivo funziona; se continua, ogni clic resta rifiutato e il ciclo si ferma dopo al più 10 giri per clic. Residui: il primo clic dopo che la pagina ha tolto l'esca da sé è rifiutato (domanda 720); su una pagina che continua il ping-pong l'overlay non si può usare (721, voluto); Esc e frecce non passano dal guard (722); la finestra tra l'apertura di un popover della pagina e il suo `toggle` (asincrono) resta come nell'opzione C della 700, non sfruttabile per un'esca che l'utente deve vedere prima del clic.

**Test.** `extension/test/top-layer-616.test.ts` (8); `extension/browser-check/checks-615.mjs` scenario (b1)/(b2) (Chrome, Edge, Firefox).


## 14. Step 6.17: fullscreen, l'host dentro l'elemento (D113/701)

Dettagli e misure in `docs/browser-check-6.9.md` §11.

**S2, fullscreen.** Fuori dall'elemento a schermo intero tutto è inerte (misurato in 6.15); ora l'host va dentro l'elemento a schermo intero e disegna solo le icone dei suoi campi, quindi non ci sono più icone disegnate sopra un video o un'esca che non agiscono. Il guard (`drawnForUser`) accetta l'elemento a schermo intero come genitore solo se è quello restituito da `fullscreenTarget` (la pagina non può far accettare un elemento qualsiasi). Un elemento che non può contenere l'host (`<video>`): host chiuso, nessuna icona. Il ping-pong di fullscreen resta limitato (l'ingresso conta come un raise). Residuo: una shadow root chiusa non si vede (742).

**Riempimento dal popup (671).** Con un dialog modale aperto o a schermo intero, senza campo a fuoco, il riempimento non prende più il primo gruppo della pagina (inerte, magari invisibile) ma quello dentro il dialog / l'elemento; se non c'è, non riempie.

**Test.** `extension/test/top-layer-617.test.ts` (16) e `top-layer-615.test.ts`; `extension/browser-check/checks-617.mjs` (Chrome, Edge, Firefox).
