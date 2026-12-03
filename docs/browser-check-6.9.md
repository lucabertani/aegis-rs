# Verifica in Chrome ed Edge (step 6.9)

Data: 2026-11-30. Base: `main` a `310c1ea`. Estensione compilata da `extension/` (`npm run build`, `dist/chrome` e `dist/edge`, stessa sorgente di Firefox). Nessun codice dell'estensione è stato cambiato: le prove non hanno mostrato difetti da correggere (la decisione sul menu nei `<dialog>` modali è in §5, domanda 630).

## 1. Ambiente

| | Chrome | Edge |
|---|---|---|
| Versione | 158.0.8127.89 | 158.0.4370.45 |
| Eseguibile | `C:\Program Files\Google\Chrome\Application\chrome.exe` | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` |
| Come si carica l'estensione | `Extensions.loadUnpacked` via DevTools con `--enable-unsafe-extension-debugging` (da Chrome 137 il Chrome "branded" ignora `--load-extension`) | `--load-extension` (funziona) |
| Id dell'estensione | `ljjmblabdfpibdlpgpkpekhpckaceede` | uguale (S15 confermato: la `key` del manifest dà l'id fisso) |

Sistema: Windows 11, Node 26.12. Modalità `--headless=new` (le estensioni funzionano). Profilo temporaneo (`--user-data-dir` in `%TEMP%\aegis-<browser>-*`), cancellato alla fine; i processi avviati vengono chiusi con `taskkill /T`. Pagine servite da un server locale su `http://localhost:<porta>` (le pagine di `extension/test/pages/` più `extension/browser-check/pages/`). Nessuna dipendenza npm nuova: solo `WebSocket` globale di Node e `node:zlib` (per leggere un pixel da uno screenshot PNG). Il registro di Windows non è toccato e `aegis` non è stato avviato.

## 2. Come rifare le prove

```text
cd extension
npm run build
npm run browser-check               # tutto, in Chrome ed Edge (o: node browser-check/check.mjs chrome)
npm run browser-check:top-layer     # Popover API e IntersectionObserver v2 (D108/611); --json out.json salva i dati
AEGIS_CHECK_HEADFUL=1 npm run browser-check     # con la finestra visibile
```

Escono con codice 1 se una verifica fallisce. Non fanno parte di `npm test` (servono i browser). File:

- `browser-check/lib.mjs`: server, avvio del browser con profilo temporaneo, client CDP.
- `browser-check/page.mjs`: una scheda pilotata (navigazione, eventi veri del mouse e della tastiera con `Input.dispatch*`, valutazione nella pagina e nel mondo isolato dell'estensione, lettura dell'overlay con shadow root chiusa tramite `DOM.getDocument` con `pierce`, colore di un pixel).
- `browser-check/parity.mjs`: conta le icone attese eseguendo lo stesso rilevatore in jsdom.
- `browser-check/check.mjs`: le prove per pagina e funzione (§3).
- `browser-check/top-layer.mjs` e `browser-check/pages/lab.html`: le prove di D108/611 (§4).
- `browser-check/pages/modal.html`: login dentro un `<dialog>` modale.

Per le prove "con l'app" la risposta del background è sostituita DENTRO il mondo del content script (`chrome.runtime.sendMessage` ridefinito con risposte finte nello stesso formato di `bridge.ts`): il content script, l'overlay, gli eventi e il browser sono veri, l'app e il background no. Le prove "real background" non sostituiscono nulla.

## 3. Esito per pagina e funzione (Chrome e Edge: identici, 91 verifiche ciascuno, tutte superate)

| Funzione | Pagine / prova | Esito |
|---|---|---|
| Caricamento | service worker attivo, content script nel mondo isolato, id fisso; l'host dell'overlay ha shadow root `closed` e la pagina vede solo un elemento `x-<12 hex>` senza attributi né figli (dal 6.13 con il solo attributo `popover="manual"`, §7) | ok |
| Rilevamento campi | tutte le 26 pagine di `test/pages/`: numero di icone uguale a quello del rilevatore in jsdom (login classico, React/Vue/Angular/vanilla, OTP, shadow DOM aperte, SPA senza `<form>`, due passi, distrattori, registrazione e cambio password = 0); form aggiunto dopo il caricamento e modale rivelato da una classe ricevono le icone | ok |
| Sotto-frame | `iframe-same-origin`: il documento dell'iframe ha il suo overlay; il background risponde `blocked` a `aegis.logins` dal sotto-frame e non `blocked` dal frame principale (D99/500) | ok |
| Icona e menu (background vero, senza app) | clic vero sull'icona apre il menu "Could not reach Aegis" (nessun native host registrato: stato `error`, non `app_unavailable`, che richiede il native host registrato (dallo step 8.0 è `aegis.exe` stesso) con l'app spenta); Esc chiude; Alt+Freccia giù apre | ok |
| Menu con voci (finto) | due voci elencate, nessuna password nel testo; clic sulla voce compila; tastiera (Alt+Giù, Giù, Invio) sceglie la seconda | ok |
| Compilazione React, Vue, Angular, vanilla | il modello della pagina riceve utente e password e il pulsante si abilita (le pagine imitano i framework: non c'è la libreria vera) | ok |
| Una sola voce su pagina `http` (D108/610) | il menu si apre con "Fill on host?" e non compila subito | ok |
| TOTP | `otp-single` (campo) e `otp-boxes` (sei caselle) ricevono `123456` | ok |
| Barra di salvataggio, app finta | `spa-login`: dopo l'accesso con cambio di vista la barra compare con utente e host, mai la password; "Save" invia `answer=accept`; `aegis.capture` porta form, utente e password una sola volta | ok |
| Barra di salvataggio, background vero | `classic-form` inviato (POST): sulla pagina nuova il background spinge `show-proposal` e la barra dice che Aegis non è raggiungibile, senza password | ok |
| Due passi | `two-step-spa`: al primo passo si chiede solo lo username con `remember=true`; al secondo l'icona passa al campo password | ok |
| Guardie S1 sui valori calcolati veri | `opacity` su `<html>`, `filter: opacity()`, `mask-image`, host spostato dalla pagina in un `div` con `opacity`: il clic vero sull'icona non fa nulla, l'host torna sotto `<html>`, e dopo aver tolto lo stile lo stesso clic funziona. Nessun falso allarme con `filter: invert(1) hue-rotate(180deg)` su `<html>` (tema scuro), con un filtro sul solo `<body>`, con una animazione di opacità finita. Su `<html>` normale: `opacity` 1, `filter` `none`, `mask-image` `none`, `-webkit-mask-image` `none` (§6 della revisione 6.8) | ok |
| `storage` | `storage.session` NON accessibile dal content script; `storage.local` vuoto (la chiave sta in IndexedDB, 6.10); IndexedDB usabile nel service worker (nessun database finché non c'è un'associazione) | ok |
| Popup | `popup.html` si apre e mostra lo stato "non raggiungibile", nessun errore in console | ok |
| `<dialog>` modale (D99/504) | login dentro `showModal()`: l'icona NON è visibile né cliccabile (vedi §5, 630) | difetto noto, informativo; **corretto nel 6.13** (§7) |

Non è stato necessario correggere codice.

## 4. D108/611: Popover API e IntersectionObserver v2 (misurato)

Pagina `browser-check/pages/lab.html`: un host come quello dell'overlay (shadow root chiusa, stesse regole `all: initial !important; position: fixed; z-index: massimo; pointer-events: none`) con un `.menu` rosso che prende i clic. Le tre varianti: "none" (com'è oggi), "host" (`popover="manual"` + `showPopover()` sull'host) e "menu" (sul `.menu` dentro la shadow root). Per ogni scenario: verdetto di `IntersectionObserver` v2 (`trackVisibility: true`, `delay: 100`), colore REALE dipinto al centro del menu (screenshot di un pixel) e clic vero. Chrome 158 ed Edge 158 hanno dato gli stessi risultati. Le API (`showPopover`, `:popover-open`, `IntersectionObserverEntry.isVisible`) esistono anche nel mondo isolato del content script e vi funzionano.

**Popover API**

- Funziona sia sull'host sia sul `.menu` nella shadow root chiusa. Attenzione: gli stili del `popover` dello user agent (`margin: auto; inset: 0; border; padding`) spostano il menu al centro dello schermo (misurato: da (450,250) a (625,435)): vanno azzerati (`margin: 0; inset: auto; padding: 0`).
- Nel top layer l'overlay NON è più coperto da `div` della pagina con `z-index` massimo, né da un decoy con `pointer-events: none`, né subisce `opacity`, `filter: opacity()`, `mask-image`, `transform` messi su `<html>` (colore dipinto = quello del menu, clic ricevuto). Quindi S1 su `<html>` e S2 sono neutralizzati, in Chrome ed Edge.
- NON copre il caso in cui la pagina sposta l'host dentro un suo `div` con `opacity` (il menu resta sbiadito): il controllo `parentNode` di `guard.ts` resta necessario.
- `<dialog>` modale della pagina (D99/504): aperto DOPO l'overlay lo copre; ri-mostrare il popover (`hidePopover()` + `showPopover()`) lo riporta SOPRA visivamente, ma NON riceve clic: l'host è inerte (`elementFromPoint` dà il `dialog`). Con `popover` o senza, la sola soluzione misurata che funziona è mettere l'host DENTRO il `<dialog>` aperto (`dialog.appendChild(host)`): clic ricevuto e `isVisible` vero.
- `popover="auto"` della pagina aperto dopo l'overlay copre il menu anche se il nostro è `manual`; un ascoltatore `toggle` in cattura sul documento che ri-mostra il nostro popover lo riporta sopra e cliccabile (misurato).

**IntersectionObserver v2** (variante "none", cioè senza top layer): `isVisible` passa da vero a falso in circa 60 ms in ognuno di questi casi, tutti rilevati: `div` sopra opaco, `div` sopra con `pointer-events: none` (il decoy di S2, che S1 non vede), `div` sopra con `opacity: .02` o trasparente (ruba i clic), `opacity`/`filter`/`mask-image`/`transform` su `<html>`, host spostato in un `div` con `opacity`, `<dialog>` modale o popover della pagina sopra. Falsi positivi misurati: `filter: invert(1) hue-rotate(180deg)` su `<html>` (estensioni del tema scuro, che S1 invece lascia passare) e `transform: rotate(2deg)` danno `isVisible = false` pur con il menu leggibile e cliccabile. Con l'overlay nel top layer `isVisible` resta vero in quasi tutti i casi (anche dove prima era falso) e diventa falso solo quando l'host è spostato in un `div` con `opacity` o coperto da un `<dialog>`/popover della pagina: in pratica, con il top layer, v2 non aggiunge nulla a quello che già danno `guard.ts` e il top layer. La verifica è asincrona (la notifica arriva dopo ~60 ms dalla modifica, dopo aver tracciato l'elemento): serve un'osservazione già attiva prima del clic.

Dati completi: `npm run browser-check:top-layer -- --json out.json`.

## 5. Domande aperte

| # | Domanda | Opzioni | Raccomandazione |
|---|---|---|---|
| 630 (D111: B, fatto nel 6.13) | (D99/504) Oggi un login dentro un `<dialog>` aperto con `showModal()` non mostra l'icona né apre il menu (misurato in Chrome ed Edge: l'host sta sotto il top layer ed è inerte). Come risolvere? | A) accettare e documentare; B) se la pagina ha un `<dialog>` modale aperto, mettere l'host dentro quel dialog e riportarlo sotto `<html>` alla chiusura (con `guard.ts` adattato: genitore valido = `<html>` o il dialog aperto), ascoltando l'apertura/chiusura del dialog; C) solo Popover API: NON basta (misurato, resta inerte) | **B**: è l'unica tecnica che ha funzionato; a parte, da provare su siti veri |
| 631 (D111: B, fatto nel 6.13) | (D108/611, S1/S2) Mettere l'host nel top layer con `popover="manual"` (azzerando gli stili UA) e ri-mostrarlo a ogni `toggle` di un popover della pagina | A) no, si resta con `guard.ts`; B) sì: chiude in Chrome ed Edge la `opacity`/`filter`/`mask` su `<html>` e i decoy `pointer-events: none` (S2); `guard.ts` resta per l'host spostato; Firefox: la Popover API c'è dalla 125 (minimo 128), da provare; C) solo il menu (non l'icona) nel top layer | **B**, dopo la prova in Firefox, insieme a 630-B |
| 632 | (D108/611) `IntersectionObserver` v2 come difesa | A) non adottarlo; B) come difesa unica: troppi falsi positivi (tema scuro, `transform`); C) in più a `guard.ts` (rifiuta il clic se `isVisible` è falso e S1 passa): con il top layer (631-B) non aggiunge nulla e riporterebbe i falsi allarmi | **A** (adottando 631-B; se 631 resta A, rivalutare C solo per i decoy `pointer-events: none`) |
| 633 | La parte con l'app vera (native messaging) in Chrome ed Edge richiede la registrazione del native host nel registro di Windows (D96/461): non fatta, `app_unavailable` con host registrato e il giro completo non provati | A) la fai tu a mano con una cartella dati di prova, seguendo l'elenco in §6; B) uno script nostro che registra e poi toglie la chiave (da progettare, tocca il registro) | **A**: coerente con D96 |

## 6. Cosa non è stato possibile provare, e perché

- **App e native messaging veri** (registro di Windows non toccato): con host registrato e app accesa: sblocco, elenco reale di voci, compilazione con password vere, TOTP vero, salvataggio e aggiornamento reali, `app_unavailable` ad app spenta, sblocco dal menu, `aegis.locked`/`unlocked` in diretta, migrazione della chiave da `storage.local` a IndexedDB con un'associazione già fatta (6.10), "Cancella dati di navigazione" e navigazione anonima che non tolgano né tocchino la chiave. Da fare a mano (633).
- **Pagine `https`** e la compilazione immediata con una sola voce (D99): `localhost` è `http`, quindi qui si è provato solo il ramo del menu con l'host (610); il ramo `https` ha i test jsdom.
- **Comando da tastiera** `aegis-open-menu` e **popup con `activeTab`** (`tab.url`, domanda 529): non si possono simulare con il protocollo DevTools; il popup si è aperto solo come pagina (§3).
- **Prerender** di Chrome (S14), **`sender.url` col frammento**, estensioni di tema scuro vere: solo il filtro CSS equivalente.
- **Finestra visibile** (headful), **più monitor/zoom**, **pagine con CSP rigide** e **siti veri**: non provati.
- **IntersectionObserver v2 dentro iframe di altra origine** (l'overlay è comunque solo nel frame principale per il compilare): non misurato.
- **Firefox**: fuori ambito di questo step; provato nel 6.13 (§7).

## 7. Step 6.13: top layer e `<dialog>` modali (D111/630-631), anche in Firefox

Data: 2026-11-30. Codice: `extension/src/ui/layer.ts` (nuovo), `ui/overlay.ts`, `ui/bar.ts`, `ui/guard.ts`. Domande nuove: 660-666 (§7.5).

### 7.1 Firefox: ambiente e automazione

| | Firefox |
|---|---|
| Versione | 161.0 (`C:\Program Files\Mozilla Firefox\firefox.exe`) |
| Automazione | WebDriver BiDi (`--remote-debugging-port 0`, indirizzo letto da stderr) col `WebSocket` di Node: `browser-check/bidi.mjs` |
| Come si carica l'estensione | comando BiDi `webExtension.install` (estensione temporanea da `dist/firefox`), id `aegis@aegis.local` |
| Profilo | temporaneo (`%TEMP%\aegis-firefox-*`, `user.js` con le preferenze per i test), `--no-remote --new-instance --headless`; cancellato alla fine, processo chiuso con `browser.close` e `taskkill /T` |

Nessuna dipendenza npm nuova, registro di Windows non toccato, `aegis` non avviato, profilo reale dell'utente non usato. Due limiti di BiDi rispetto a CDP: non si valuta codice nel mondo del content script, quindi in Firefox niente risposte finte del background (si prova che icona e menu sono disegnati, sopra e cliccabili, col menu "Impossibile contattare Aegis" del background vero; la compilazione resta provata in Chrome ed Edge); le shadow root chiuse si leggono chiedendo a BiDi di serializzarle (`includeShadowTree: "all"`). Il profilo prende la lingua di sistema: i testi sono in italiano.

```text
cd extension
npm run build
npm run browser-check:firefox-lab   # prova preliminare: Popover API e top layer (pagina e content script)
npm run browser-check:firefox       # l'estensione vera in Firefox
npm run browser-check               # Chrome ed Edge (ora con le prove del 6.13)
```

### 7.2 Prova preliminare in Firefox (`browser-check/firefox-lab.mjs`)

Stesso laboratorio del 6.9 (`pages/lab.html`, con la logica spostata in `pages/lab-core.js`), eseguito due volte: nel mondo della pagina e nel mondo del content script di un'estensione-sonda temporanea (la sandbox Xray, dove vive l'overlay vero; comandi passati con un evento DOM). Per ogni caso: colore DIPINTO al menu (screenshot di un pixel), `elementFromPoint`, clic vero.

Uguale a Chrome ed Edge, nei due mondi:

- `showPopover`, `:popover-open`, `ToggleEvent` esistono e funzionano sull'host e sul `.menu` nella shadow root chiusa; `adoptedStyleSheets` funziona anche dalla sandbox.
- Stili UA del popover sul `.menu`: lo spostano al centro (da (450,250) a (625,435)), come in Chrome. Sull'host non serve altro: `all: initial !important` li annulla già (host misurato a (0,0), 0×0, nei tre browser).
- Nel top layer un `div` opaco a `z-index` massimo e l'esca con `pointer-events: none` (S2) non coprono più il menu; `opacity` e `mask-image` su `<html>` non lo raggiungono; clic ricevuto.
- Host spostato dalla pagina in un `div` con `opacity`: esce dal top layer (popover chiuso) ed è sbiadito: il controllo `parentNode` di `guard.ts` resta necessario.
- `<dialog>` modale aperto dopo: copre e rende inerte l'overlay; ri-mostrare il popover lo porta sopra ma resta inerte; dentro il dialog aperto funziona.
- `popover="auto"` della pagina aperto dopo: copre; con l'ascoltatore `toggle` in cattura che ri-mostra il nostro torna sopra e cliccabile.

**Diverso da Chrome ed Edge:** in Firefox un `filter` su `<html>` vale ANCHE per il top layer: `filter: opacity(.5)` sbiadisce il menu nel top layer, `brightness(0)` lo rende nero, `invert(1) hue-rotate(180deg)` ne cambia i colori (in Chrome il top layer non ne è toccato: misurato con `opacity()`, `brightness(0)`, `blur(8px)`, `invert`; righe aggiunte a `top-layer.mjs`). Non serve un ripiego: `guard.ts` controlla `filter: opacity()` su ogni antenato in ogni browser, quindi in Firefox quel caso resta bloccato come prima del 6.13, e gli altri filtri restano come prima del 6.13 (domanda 660). Il resto della soluzione vale anche in Firefox, quindi è stata applicata a tutti e tre.

### 7.3 Cosa è cambiato

- `ui/layer.ts` (`HostLayer`), usato dall'host dell'overlay (icona e menu) e da quello della barra di salvataggio (domanda 665):
  - l'host ha `popover="manual"` ed è mostrato con `showPopover()` ogni volta che l'overlay si disegna; gli stili UA del popover sono già annullati da `:host { all: initial !important; position: fixed; top: 0; left: 0; ... }` (posizione invariata, misurata);
  - ascoltatore `toggle` in cattura sul documento: quando un elemento che non è nostro passa a "open", l'host viene nascosto e mostrato di nuovo (torna in cima); i `toggle` dei nostri host (overlay e barra) sono ignorati, così non si rincorrono;
  - `MutationObserver` sull'attributo `open` dei `<dialog>` (e su `childList`, per un dialog rimosso con l'host dentro): se la pagina ha un `<dialog>` modale aperto (`:modal`), l'host va DENTRO il più recente e torna sotto `<html>` quando si chiude (o nel dialog modale precedente, se ce n'è ancora uno aperto); i dialog già aperti all'avvio sono presi in ordine d'albero. Un `<dialog>` aperto con `show()` (non modale) non sposta nulla. Un host che la pagina sposta altrove non viene inseguito (lo rimette a posto la prossima azione, come prima);
  - senza Popover API o senza `:modal` tutto resta come prima del 6.13; se la pagina annulla il `beforetoggle` o nasconde il nostro popover, l'host è disegnato come prima del 6.13 e decide `guard.ts` (domanda 666).
- `ui/guard.ts`: `drawnForUser(host, modal)`: genitore valido = `<html>` oppure il `<dialog>` modale aperto che l'overlay stesso ha scelto (`HostLayer.modal`), e solo quello; tutti i controlli di trasparenza (`opacity`, `filter: opacity()`, `mask-image`) restano su ogni antenato, dialog compreso. Nuovo `isOpenModal`.
- `ui/overlay.ts`, `ui/bar.ts`: rimettono l'host al suo posto con `HostLayer.attach()` invece di `<html>.appendChild`; il guard riceve il dialog scelto.
- La pagina vede ora sull'host l'attributo `popover="manual"` e i suoi eventi `toggle` (domanda 661).
- Script: `browser-check/bidi.mjs`, `firefox-lab.mjs`, `firefox-check.mjs`, `checks-613.mjs` (prove del 6.13 condivise da Chrome/Edge e Firefox), `pages/lab-core.js`; `page.mjs` trova l'host anche dentro un dialog; `lib.mjs` serve i `.js` come JavaScript; in `package.json` gli script `browser-check:firefox` e `browser-check:firefox-lab`.

### 7.4 Esiti prima/dopo

Le stesse prove (quelle del 6.9 più le nuove del 6.13) sul codice di `dd124e1` (prima) e del 6.13 (dopo):

| Browser | Prima del 6.13 | Dopo |
|---|---|---|
| Chrome 158.0.8127.89 | 98 ok, 18 fallite | **118 ok, 0 fallite** |
| Edge 158.0.4370.45 | 98 ok, 18 fallite | **118 ok, 0 fallite** |
| Firefox 161.0 | 57 ok, 16 fallite | **77 ok, 0 fallite** |

(Prima ci sono meno verifiche: dove il menu non si apre, quelle che lo usano non partono.)

Fallite prima e superate dopo, nei tre browser salvo dove detto: host con solo `popover="manual"` e nel top layer (anche la barra, in Firefox); esca `pointer-events: none` sopra l'icona (prima si vedeva l'esca: colore misurato); elemento opaco a `z-index` massimo sopra l'icona (prima prendeva il clic e il menu non si apriva); popover della pagina aperto sopra il menu (prima lo copriva; in Chrome/Edge la voce cliccata ora compila); login dentro un `<dialog>` modale, semplice e centrato con `transform: translate(-50%,-50%)`: host dentro il dialog e nel top layer, icona sul campo, clic che apre il menu e, in Chrome/Edge, voce scelta che compila i campi del dialog (prima icona inerte, nessun menu); chiuso il dialog l'host torna sotto `<html>`; host spostato dalla pagina dal dialog in un suo `div` trasparente: clic ignorato e host rimesso nel dialog. La riga del 6.9 "icona di un campo in un dialog modale cliccabile" (prima informativa) ora è una verifica e passa.

Superate prima e dopo: le guardie S1 (`opacity`, `filter: opacity()`, `mask-image` su `<html>`, host spostato in un `div` trasparente, ora provate anche in Firefox) e, con un `<dialog>` modale reso trasparente dalla pagina (`opacity: .05`), "il clic sull'icona dentro non fa nulla" (prima perché l'icona era inerte, ora per il guard); il controllo "tolto lo stile, lo stesso clic apre il menu" falliva prima e passa ora. In Firefox, col menu aperto dentro il dialog, Esc chiude il nostro menu e il dialog della pagina resta aperto.

Test jsdom: 226 prima, 243 dopo (17 nuovi in `test/top-layer.test.ts`; `test/top-layer-stub.ts` imita Popover API, `showModal()`, `:modal`, `:popover-open` e l'ordine del top layer, che jsdom non ha).

### 7.5 Domande aperte (660-666)

| # | Domanda | Opzioni | Raccomandazione |
|---|---|---|---|
| 660 | (Firefox) Un `filter` su `<html>` vale anche per il top layer in Firefox (misurato: `opacity()`, `brightness(0)`, `invert`), non in Chrome/Edge. `filter: opacity()` resta bloccato dal guard; `brightness(0)`, `contrast(0)`, `blur()` rendono l'overlay illeggibile ma cliccabile, come prima del 6.13 in tutti i browser, ma in Firefox colpiscono allo stesso modo anche ogni esca della pagina (top layer compreso) | A) accettare il residuo in Firefox e documentarlo; B) nel guard bloccare anche `brightness`/`contrast` sotto una soglia e `blur` sopra una soglia su un antenato; C) bloccare ogni `filter` tranne un elenco (`invert`, `hue-rotate`, `grayscale`, `sepia`, `saturate`) | **A**: senza differenza tra overlay ed esca non c'è clickjacking; B/C rischiano falsi allarmi con i temi scuri |
| 661 | L'host porta ora `popover="manual"` (prima nessun attributo) e la pagina vede i suoi eventi `toggle` | A) accettare (S11: la pagina sa già che c'è un elemento dell'estensione); B) togliere l'attributo dopo `showPopover()` (non si può: toglierlo chiude il popover) | **A** |
| 662 | (S2 residuo) Una pagina può tornare sopra di noi: ri-mostrando il suo popover a ogni nostro `toggle` (si alternano senza fine), oppure col Fullscreen API (`requestFullscreen()` mette un suo elemento nel top layer senza `toggle`, dopo un gesto dell'utente) con un'esca `pointer-events: none` | A) accettare e documentare; B) ascoltare anche `fullscreenchange` e ri-mostrare l'host (da misurare: l'host fuori dall'elemento a schermo intero potrebbe non essere disegnato); C) B + rifiutare il clic se poco prima un elemento della pagina è entrato nel top layer | **B**, da misurare nei tre browser in uno step a parte; C solo se B non basta |
| 663 | Popover e `<dialog>` dentro shadow root della pagina (componenti web): il `MutationObserver` sul documento non vede il loro `open` e il loro `toggle` (non `composed`) non arriva al documento: un login in un dialog modale dentro una shadow root resta come prima del 6.13 (inerte) | A) accettare per ora; B) osservare anche le shadow root aperte che il rilevatore già attraversa; C) a ogni sincronizzazione dei campi cercare il `<dialog>` modale aperto tra gli antenati "composti" dei campi | **C**, da provare su siti veri |
| 664 | Con l'host nel top layer, le icone dei campi FUORI dal dialog modale aperto (inerti, sotto lo sfondo del dialog) sono disegnate sopra il dialog; così pure le icone sopra un popover della pagina (es. un menu a tendina che copre il campo). Prima del 6.13 restavano sotto | A) accettare; B) con un dialog modale aperto mostrare solo le icone dei campi dentro di esso; C) B + nascondere l'icona di un campo coperto da un popover della pagina | **B** (i campi fuori sono inerti: l'icona non serve e confonde); C dopo le prove su siti veri |
| 665 | La barra di salvataggio ha avuto lo stesso trattamento dell'overlay (top layer, dentro il dialog modale): D111 parla dell'"host" | A) tenerlo anche per la barra; B) solo icona e menu | **A**: la barra ha gli stessi rischi (S1/S2 su "Salva") e sarebbe inerte sotto un dialog modale |
| 666 | (S2, importante) La pagina può chiamare `hidePopover()` sul nostro host (lo vede nel DOM), annullarne il `beforetoggle` o togliergli l'attributo: l'host torna disegnato come prima del 6.13 (`z-index` massimo, fuori dal top layer) e l'esca `pointer-events: none` di S2 funziona di nuovo. Oggi lo rimettiamo in cima solo alla prossima azione (menu aperto, icone ridisegnate): un clic sull'icona con una sola voce `https` dello stesso host (compilazione immediata, D99/610) può passare sotto l'esca, e la pagina può nascondere di nuovo il menu appena aperto | A) lasciare com'è (S2 chiuso solo contro le pagine che non toccano il nostro popover); B) nel guard, dove c'è la Popover API, agire solo se l'host è `:popover-open` (altrimenti rimetterlo in cima e ignorare quel clic); C) B + ri-mostrare subito l'host a un nostro `toggle` "closed" non chiesto da noi | **B + C**: chiude S2 anche contro una pagina attiva; una pagina che annulla sempre il nostro popover rende l'overlay inutilizzabile solo su sé stessa |


## 8. Step 6.14: guard sul top layer, dialog nelle shadow root, icone nel modale (D112/663, 664, 666)

Data: 2026-12-02. Codice: `extension/src/ui/layer.ts`, `ui/guard.ts`, `ui/overlay.ts` (commento in `ui/bar.ts`). Prove: `browser-check/checks-614.mjs` (Chrome, Edge, Firefox), pagine `browser-check/pages/shadow-modal.html` e `modal-two.html`; jsdom: `test/top-layer-614.test.ts`.

### 8.1 Cosa è cambiato

- **666** `guard.ts`: dove c'è la Popover API l'overlay e la barra agiscono solo se l'host è `:popover-open`; altrimenti l'evento è ignorato e l'host è rimesso al suo posto e mostrato di nuovo (il clic successivo agisce). `layer.ts`: a un `toggle` del nostro host, o a un cambio del suo attributo `popover` (`MutationObserver` sull'host: **Firefox chiude il popover senza `toggle` quando la pagina toglie l'attributo**, misurato), se l'host dovrebbe essere mostrato e non lo è (o non è più `manual`) è rimesso `manual` e ri-mostrato subito. Lo stato si legge all'arrivo dell'evento (i browser accodano e uniscono i `toggle`), quindi il nostro nascondi-e-mostra non conta. Al più 10 ri-mostrate al secondo, poi nessuna fino alla prossima azione (domanda 670).
- **663** `layer.ts` (`PageModals`, uno per documento, condiviso da overlay e barra): l'overlay passa i suoi campi (`anchor`); tra i loro antenati nel *flat tree* (slot assegnati, host delle shadow root) si cerca il `<dialog>` modale aperto, e ogni shadow root aperta incontrata è osservata come il documento (`open` dei dialog, `toggle` dei popover della pagina). `guard.ts`: gli antenati dell'host sono percorsi nel flat tree (`flatParent`), quindi anche la trasparenza dell'host della shadow root che contiene il dialog blocca il clic.
- **664** `overlay.ts`: con un dialog modale aperto si disegnano solo le icone dei campi dentro di esso (anche attraverso shadow root e iframe dello stesso documento); le altre sono nascoste (`display: none`) e ignorano gli eventi; il menu aperto su un campo rimasto fuori si chiude (il background riceve `aegis.close`). Alla chiusura del dialog tornano tutte.
- **665** la barra usa lo stesso `HostLayer`: guard sul top layer, ri-mostrata subito, dentro il dialog modale trovato dall'overlay anche in una shadow root.
- Script: `page.mjs` e `bidi.mjs` trovano l'host anche dentro le shadow root della pagina e non elencano le icone nascoste.

### 8.2 Esiti prima/dopo

Le stesse prove (quelle del 6.13 più le nuove del 6.14) sul codice di `e682bcf` (prima) e del 6.14 (dopo):

| Browser | Prima del 6.14 | Dopo |
|---|---|---|
| Chrome 158.0.8127.108 + Edge 158.0.4370.45 (`npm run browser-check`) | 256 ok, 28 fallite (14 per browser) | **286 ok, 0 fallite** |
| Firefox 161.0 (`npm run browser-check:firefox`) | 87 ok, 13 fallite | **100 ok, 0 fallite** |

Fallite prima e superate dopo: host nascosto dalla pagina (`hidePopover()`, attributo tolto, `popover="auto"`) di nuovo nel top layer senza azioni dell'utente; con il ri-mostrare annullato dalla pagina e un'esca `pointer-events: none` sopra l'icona (l'utente vede l'esca: colore misurato) il clic non fa nulla e non chiede nulla al background; smesso l'annullamento il primo clic rimette l'host in cima ed è ignorato, il secondo apre il menu; una pagina che chiude sempre il nostro popover ottiene al più 10 ri-mostrate e nessun clic agisce; login in un `<dialog>` modale dentro una shadow root aperta: host dentro quel dialog e nel top layer, icona sul campo, menu, compilazione (Chrome/Edge), ritorno sotto `<html>` alla chiusura; componente reso trasparente dalla pagina: clic ignorato, controllo opaco ok; pagina con un login fuori e uno nel dialog modale: aperto il dialog solo le 2 icone dei suoi campi, chiuso tornano le 2 della pagina.

Test jsdom: 247 prima, 262 dopo (15 nuovi in `test/top-layer-614.test.ts`; in `test/top-layer.test.ts` 4 test adattati al nuovo comportamento; lo stub chiude il popover quando la pagina toglie o cambia l'attributo).

### 8.3 Non provato

Siti veri con componenti web (la 663 chiedeva una prova su siti veri: non fatta, solo pagine di prova); shadow root chiuse della pagina (invisibili per costruzione); finestra visibile (headful); `fullscreenchange` (step 6.15).

## 9. Step 6.15: la pagina sopra il nostro host nel top layer, fullscreen e ping-pong dei popover (D112/662)

Data: 2026-12-02. Codice: `extension/src/ui/layer.ts`. Prove: `browser-check/checks-615.mjs` (Chrome, Edge, Firefox; area "6.15" di `check.mjs` e `firefox-check.mjs`); jsdom: `test/top-layer-615.test.ts` (lo stub `test/top-layer-stub.ts` ha ora `requestFullscreen()`, `webkitRequestFullscreen()`, `exitFullscreen()`, `fullscreenElement`). Il fullscreen è chiesto dalla pagina con un clic vero su un suo pulsante (serve un gesto dell'utente); funziona nei tre browser headless.

### 9.1 Cosa è cambiato

- **Fullscreen.** `PageModals` ascolta in cattura sul documento `fullscreenchange` e `webkitfullscreenchange`: quando un elemento della pagina entra in fullscreen (cioè nel top layer, senza `toggle`) l'host viene nascosto e mostrato di nuovo, come dopo un `toggle` di un popover della pagina, e torna sopra. Una volta per elemento (Chrome ed Edge possono mandare tutti e due gli eventi); l'uscita dal fullscreen non fa nulla. `webkitfullscreenchange` serve: **con `webkitRequestFullscreen()` Chrome ed Edge mandano solo l'evento con prefisso** (misurato: `[0,1]`); con `requestFullscreen()` solo quello senza (`[1,0]`); Firefox non ha più il metodo con prefisso.
- **Ping-pong.** Le ri-mostrate per stare sopra la pagina ("raise": `toggle` di apertura di un popover della pagina, fullscreen) hanno lo stesso limite delle ri-mostrate della 666/670: al più 10 in un secondo, poi nessuna fino alla prossima azione dell'overlay (contatori separati, azzerati da `attach()`). Prima del 6.15 non c'era limite.

### 9.2 Misure (prima/dopo)

| Caso | Prima del 6.15 | Dopo |
|---|---|---|
| Esca a schermo intero (`div` verde, `pointer-events: none`, `requestFullscreen()`) sopra l'icona | si vede l'esca (verde); l'host resta `:popover-open` ma sotto | l'icona è disegnata sopra l'esca (colore misurato), nei tre browser |
| ... clic sull'icona attraverso l'esca | **nessun effetto** nei tre browser: `elementFromPoint` = `html`, nessun menu, nessuna richiesta al background | uguale: **fuori dall'elemento a schermo intero tutto è inerte, top layer compreso** (come fuori da un `<dialog>` modale); l'icona si vede ma non agisce (domanda 701) |
| Lo stesso con `webkitRequestFullscreen()` (Chrome, Edge) | esca sopra l'icona | icona sopra (solo grazie all'ascolto di `webkitfullscreenchange`), clic senza effetto |
| `<html>` a schermo intero + esca `pointer-events: none` a `z-index` massimo | icona sopra, clic apre il menu (l'host è dentro `<html>`) | uguale |
| Uscita dal fullscreen | host aperto nel top layer | uguale |
| La pagina chiede di nuovo il fullscreen (altro elemento) a ogni nostro `toggle` | nessuna richiesta (l'host non si muoveva) | 1 richiesta, **rifiutata** nei tre browser (serve un nuovo gesto dell'utente): niente ciclo |
| Ping-pong di popover: la pagina ri-mostra il suo popover verde (`pointer-events: none`) sopra l'icona a ogni nostro `toggle` | **ciclo senza fine**: in 1,5 s 14.681–18.753 giri in Chrome/Edge, 91.377–105.126 in Firefox, e altri 4.264–36.661 nei 500 ms dopo; in Chrome ed Edge il clic di prova non viene consegnato in 5 s (la scheda non risponde più agli input) | **al più 10 giri**, poi il ciclo si ferma; resta sopra il popover della pagina (verde al punto dell'icona) |
| ... clic attraverso quel popover sull'icona | (Firefox) apre il nostro menu; (Chrome/Edge) non consegnato | **apre il nostro menu** e chiede le voci al background nei tre browser: **residuo S2** (domanda 700) |

Esiti complessivi, stesse verifiche sul codice di `61cfa55` (prima) e del 6.15 (dopo):

| Browser | Prima del 6.15 | Dopo |
|---|---|---|
| Chrome 158.0.8127.108 + Edge 158.0.4370.45 (`npm run browser-check`) | 324 ok, 6 fallite (3 per browser) | **332 ok, 0 fallite** |
| Firefox 161.0 (`npm run browser-check:firefox`) | 116 ok, 2 fallite | **118 ok, 0 fallite** |

(Le righe `info` contano tra le ok, come nelle sezioni precedenti; prima in Chrome/Edge mancano 2 righe perché il clic del ping-pong non veniva consegnato.) Fallite prima e superate dopo: icona disegnata sopra l'esca a schermo intero (`requestFullscreen()` nei tre browser, `webkitRequestFullscreen()` in Chrome/Edge); ping-pong di popover limitato. Il residuo del ping-pong (clic che passa) è registrato come `info`, non come verifica: è la domanda 700.

Test jsdom: 262 prima, 270 dopo (8 nuovi in `test/top-layer-615.test.ts`: fullscreen di un elemento, di `<html>` e dentro una shadow root; `webkitRequestFullscreen()` e un solo raise per i due eventi; uscita; host staccato; ping-pong di popover e di fullscreen limitati; raise distribuiti nel tempo non limitati). Senza la modifica a `layer.ts` 5 di questi falliscono.

### 9.3 Domande aperte (700-702)

| # | Domanda | Opzioni | Raccomandazione |
|---|---|---|---|
| 700 | (S2, residuo misurato) Una pagina che ri-mostra il suo popover a ogni nostro `toggle` resta sopra il nostro host dopo 10 giri (prima del 6.15 il ciclo era senza fine, e il risultato lo stesso: a ogni istante uno dei due sopra). Con un popover-esca `pointer-events: none` sopra l'icona, il clic dell'utente arriva all'icona: menu aperto e voci chieste al background nei tre browser; con la compilazione immediata (D99/610) basta un clic. Il guard non lo vede: l'host è `:popover-open` | A) accettare e documentare; B) il guard rifiuta clic e tasti mentre la pagina è "sopra di noi": stato acceso quando un raise è rifiutato dal limite (un elemento della pagina è entrato nel top layer dopo il nostro ultimo show), spento al prossimo show riuscito; il clic rifiutato rimette l'host in cima (come 666); C) B + rifiutare per N ms (es. 500) dopo ogni ingresso di un elemento della pagina nel top layer, anche se l'abbiamo superato; D) passato il limite, togliere l'overlay da quella pagina fino al ricaricamento | **B**: chiude il caso misurato con una regola precisa (una pagina che fa ping-pong rende l'overlay inutilizzabile solo su sé stessa, come 670); C solo se si trovano corse reali (un'esca deve restare visibile prima del clic, quindi deve battere il nostro raise in modo stabile, cioè passare il limite) |
| 701 | (fullscreen) Misurato nei tre browser: con un elemento della pagina (non `<html>`) a schermo intero tutto ciò che è fuori è inerte, top layer compreso. Nessun clic raggiunge l'host, né prima né dopo il 6.15 (il fullscreen non porta clic all'overlay). Dopo il 6.15 però le icone dei campi della pagina sono **disegnate sopra** l'elemento a schermo intero (es. un video), visibili ma inerti; prima erano coperte. Un login dentro un'app a schermo intero resta inutilizzabile in tutti e due i casi | A) tenere com'è (D112/662: ri-mostrare l'host); B) non ri-mostrare l'host al fullscreen (come prima del 6.15: icone coperte); C) come per i `<dialog>` modali (6.13, 664): con un elemento a schermo intero diverso da `<html>` l'host va DENTRO di esso (il guard accetta quel genitore, come il dialog), solo le icone dei campi dentro sono disegnate; D) nascondere tutte le icone (e chiudere il menu) finché un elemento diverso da `<html>` è a schermo intero | **C** (nessuna icona morta sopra un video, login a schermo intero usabile); D se si vuole il minimo. Intanto è rimasto A, come deciso in D112 (per la sicurezza A e B si equivalgono: misurato) |
| 702 | Limite dei raise: 10 al secondo come le ri-mostrate della 670, contatori separati, azzerati alla prossima azione dell'overlay. Una pagina che apre legittimamente più di 10 popover in un secondo (tooltip veloci) lascia le icone sotto i suoi popover fino alla prossima azione | A) tenere 10/s; B) limite più alto (es. 30/s); C) nessun limite (ciclo senza fine: misurato sopra, Chrome ed Edge smettono di consegnare gli input alla scheda) | **A** |

### 9.4 Non provato

Siti veri con video a schermo intero o app a schermo intero con login; finestra visibile (headful: in headless il fullscreen non cambia la dimensione della finestra); fullscreen dentro un iframe (l'iframe a schermo intero nel documento padre; il content script del frame ha il suo documento); `<dialog>` modale aperto insieme al fullscreen; Edge e Chrome con `webkitRequestFullscreen()` su `<html>`.

## 10. Step 6.16: il guard rifiuta i clic mentre la pagina è sopra di noi (D113/700)

Data: 2026-12-03. Codice: `extension/src/ui/layer.ts`, `guard.ts`, `overlay.ts`, `bar.ts`. Prove: `browser-check/checks-615.mjs` scenario (b), ora in due varianti (area "6.15" di `check.mjs` e `firefox-check.mjs`); jsdom: `test/top-layer-616.test.ts`.

### 10.1 Cosa è cambiato

- **Stato "coperto".** `HostLayer` accende `covered` quando il limite di 10 al secondo nega un raise (un popover della pagina aperto o un fullscreen sopra di noi) e lo spegne a ogni show riuscito (raise, spostamento, ri-mostrata dopo una chiusura della pagina) e allo stacco dell'host.
- **Guard.** `guard.ts` ha `mayAct(host, layer)`, usato dall'overlay (clic sull'icona e sulle voci, Invio nel menu) e dalla barra di salvataggio (pulsanti, D112/665): se l'host non è disegnato come atteso lo rimette a posto (come prima); se è coperto **rifiuta** l'evento e chiama `raiseForUser()`, che ri-mostra l'host una volta.
- **Limite.** Il raise del clic rifiutato non è sottoposto al limite (lo limitano i clic veri dell'utente: niente cicli infiniti) ma viene registrato nel limite: la risposta della pagina entro lo stesso secondo è negata e l'host torna coperto; dopo il secondo, la pagina ottiene al più altri 10 giri per clic.

### 10.2 Misure (prima/dopo)

La pagina ri-mostra il suo popover verde (`pointer-events: none`) sopra l'icona a ogni nostro `toggle`; dopo il ping-pong (al più 10 giri) il popover è sopra l'icona (verde misurato) nei tre browser.

| Caso | Prima del 6.16 | Dopo |
|---|---|---|
| (b1) la pagina continua a rispondere: clic attraverso il popover sull'icona | menu aperto e voci chieste al background (residuo S2, domanda 700) | **rifiutato**: nessun menu, nessuna richiesta al background (Chrome, Edge, Firefox); il raise del clic dà alla pagina 10 risposte, poi la pagina è di nuovo sopra (verde) |
| (b1) secondo clic 300 ms dopo | — | rifiutato anche lui; il ciclo si ferma di nuovo (0 giri nei 500 ms dopo) |
| (b2) la pagina smette dopo il ping-pong: primo clic | menu aperto (residuo S2) | **rifiutato** (nessun menu, nessuna richiesta); l'host torna in cima: al punto dell'icona non c'è più il verde |
| (b2) clic successivo | — | **apre il menu** e chiede le voci al background |

Esiti complessivi dopo il 6.16:

| Browser | Esito |
|---|---|
| Chrome 158.0.8127.108 + Edge 158.0.4370.45 (`npm run browser-check`) | **408 ok, 0 fallite** |
| Firefox 161.0 (`npm run browser-check:firefox`) | **138 ok, 0 fallite** (un primo giro: 135 ok e 3 fallite, tutte "save bar through the real background", nessun legame con il 6.16; verde al giro successivo, come già nell'8.2) |

Test jsdom: 312 → 320 (8 nuovi in `test/top-layer-616.test.ts`: clic rifiutato e raise poi clic che agisce; pagina che continua a rispondere, clic sempre rifiutati e giri limitati; Invio nel menu; clic non fidato che non alza l'host; stato spento da un raise permesso più tardi; host staccato; barra di salvataggio; `mayAct` da solo). Con il controllo di `covered` tolto da `mayAct` 5 degli 8 falliscono.

### 10.3 Domande aperte (720-723)

| # | Domanda | Opzioni | Raccomandazione |
|---|---|---|---|
| 720 | Lo stato "coperto" si spegne solo a uno show riuscito (raise, spostamento, clic rifiutato), non quando la pagina chiude da sé il popover (o esce dal fullscreen) che ci stava sopra: dopo un ping-pong finito con la pagina che toglie l'esca, il primo clic sull'icona è rifiutato anche se non c'è più nulla sopra (serve un secondo clic) | A) tenere così (prudente, solo sulle pagine che hanno fatto ping-pong); B) ricordare gli elementi della pagina entrati sopra di noi e spegnere lo stato quando nessuno è più aperto né a schermo intero | **A** (caso raro, un clic in più; B aggiunge stato da tenere in pari con la pagina) |
| 721 | Il raise del clic rifiutato non è limitato (lo limitano i clic veri dell'utente) ma conta nel limite: se arriva più di un secondo dopo il ping-pong, la pagina che continua a rispondere ottiene fino a 10 nuovi giri per clic (misurato: 10 nei tre browser), poi resta sopra e il clic successivo è di nuovo rifiutato. Su una pagina così l'overlay non si può usare | A) tenere così; B) dopo N clic rifiutati di fila togliere l'overlay dalla pagina fino al ricaricamento (opzione D della 700); C) non registrare il raise dell'utente nel limite | **A** (stesso effetto per l'utente di B senza un'altra regola; C darebbe alla pagina un giro in più) |
| 722 | Restano fuori dal rifiuto i tasti che non agiscono sui dati: Esc della barra (chiude la proposta, come prima del 6.16 non passava nemmeno dal guard), frecce/Home/End/Esc/Tab del menu (spostano l'evidenziazione o chiudono). Sono rifiutati Invio nel menu, il clic sull'icona, sulle voci e sui pulsanti della barra | A) tenere così (l'utente può sempre chiudere); B) far passare dal guard anche Esc/frecce | **A** |
| 723 | Instabilità viste in questo step, non legate al codice toccato: `test/popup.test.ts` "locked database ... `unlocked` refreshes the popup" fallito 2 volte su 4 giri (timeout di `until`), e in `browser-check:firefox` le 3 verifiche "save bar through the real background" fallite al primo giro e verdi al secondo (già viste nel log dell'8.2) | A) lasciare; B) piccolo step per allungare/stabilizzare le attese di quei due test | **B** (un gate che fallisce a caso finisce per essere ignorato) |

### 10.4 Non provato

La barra di salvataggio coperta solo nei test jsdom (nei browser veri la prova è sull'icona e sul menu); siti veri; finestra visibile; ping-pong con il fullscreen insieme al clic (col fullscreen il clic non arriva comunque, §9); tastiera nei browser veri con l'host coperto (Invio coperto solo in jsdom).


## 11. Step 6.17: fullscreen e riempimento dal popup (D113/671, 701)

### 11.1 Cosa è cambiato

- **701 (opzione C).** A schermo intero (Fullscreen API, anche `webkit*`) l'host va DENTRO l'elemento a schermo intero, come per i dialog modali (6.13/6.14), e disegna solo le icone dei campi lì dentro (`HostLayer.scope`, `layer.ts`); all'uscita torna sotto `<html>` (o nel dialog aperto). Il guard accetta come genitore anche l'elemento a schermo intero, ma solo finché è davvero quello della pagina (`fullscreenTarget` in `guard.ts`: cerca l'elemento vero attraverso le shadow root aperte). L'ingresso è limitato come un raise (10 al secondo): una pagina che richiede il fullscreen a ogni `toggle` nostro non crea un ping-pong (l'host resta dov'è e "coperto", 6.16).
- **Elemento che non può contenere figli** (`<video>`, `<audio>`, `<img>`, `<canvas>`, `<iframe>`, `<embed>`, `<object>`, elementi void, non-HTML come `<svg>`, host di una shadow root aperta senza `<slot>` predefinito: `canHold`): nessun overlay. L'host è chiuso (`blocked`; anche la barra di salvataggio sparisce) e torna quando la pagina esce dal fullscreen. Domanda 741.
- **Fullscreen e dialog modale insieme.** Vince il dialog (rende inerte tutto il resto, anche l'elemento a schermo intero), salvo che l'elemento a schermo intero sia dentro il dialog (un player in un dialog): allora vince l'elemento. Domanda 740.
- **671 (opzione B).** Il riempimento chiesto dal popup senza campo a fuoco prende il primo gruppo (login o codice) dentro `scope` (dialog modale aperto o elemento a schermo intero), con la stessa ricerca delle icone (antenati composti, shadow root aperte); il campo a fuoco decide sempre. Se dentro non c'è nessun gruppo: `no_fields`, senza chiedere nulla al background (domanda 743).

### 11.2 Misure (Chrome, Edge, Firefox; `checks-617.mjs`)

- Fullscreen di un `<div>` con un login: host dentro il div, 2 icone (solo quelle dei suoi campi, dentro il div sullo schermo), hit-testing sull'icona trova l'host (non più inerte), il clic apre il menu e chiede i login; all'uscita host sotto `<html>`, 4 icone. Uguale con `webkitRequestFullscreen()` (Chrome, Edge; Firefox non l'ha).
- Fullscreen di un `<video>`: nessuna icona, host non `:popover-open`, un clic al centro non fa nulla; all'uscita tutto torna.
- Un'esca a schermo intero (`checks-615.mjs` a1, a1w): l'host è dentro l'esca, nessuna icona disegnata (il pixel è verde), il clic dove era l'icona non fa nulla.
- Dialog modale aperto e un elemento FUORI dal dialog a schermo intero: l'host resta nel dialog. Chrome ed Edge: l'icona del dialog funziona (hit-testing trova l'host, il menu si apre). Firefox: il dialog diventa inerte (hit-testing trova il `<div>` a schermo intero, nessun menu): le icone sono disegnate ma non agiscono (domanda 744).
- Un elemento DENTRO il dialog a schermo intero: host dentro l'elemento, 2 icone, il menu si apre; all'uscita l'host torna nel dialog.
- Riempimento dal popup (`aegis.fill` inviato al tab dal background, solo Chrome ed Edge): con il dialog aperto e nessun campo a fuoco riempie il gruppo del dialog e non quello della pagina; durante il fullscreen di un `<div>` riempie i campi dentro.

### 11.3 Domande aperte (740-744)

Vedi PLAN.md (tabella "Domande aperte").

### 11.4 Non provato

- (Chiuso nel 6.19, vedi sotto:) fullscreen di un elemento in una shadow root CHIUSA. Con una shadow root aperta c'è solo il test jsdom (`fullscreenTarget` con un finto `fullscreenElement`), non una misura nei browser.
- Barra di salvataggio a schermo intero in un browser vero (usa lo stesso `HostLayer`; coperta solo dai test dell'host dell'overlay).
- Riempimento dal popup in Firefox (nessun modo di inviare `aegis.fill` alla pagina dal runner BiDi); coperto dai test jsdom e dalle misure in Chrome ed Edge.
- Frame (iframe) a schermo intero con campi nell'iframe.

### 11.5 Step 6.19: shadow host a schermo intero (D116/742)

Un elemento a schermo intero che è host di una shadow root CHIUSA, o aperta senza `<slot>` predefinito, è un non contenitore: host chiuso, né icone né barra finché dura (come `<video>`, 741). La shadow root chiusa si riconosce con le API dell'estensione (`element.openOrClosedShadowRoot` in Firefox, `chrome.dom.openOrClosedShadowRoot` in Chrome ed Edge: `shadowRootOf` in `guard.ts`), non con `el.shadowRoot` (null per la pagina e per il content script). Una root chiusa è non contenitore anche con uno slot predefinito (decisione 742). Dove nessuna delle due API esiste (jsdom) vale solo la root aperta. `fullscreenTarget` continua a guardare solo dentro le root aperte: con una root chiusa il bersaglio è l'host, che non contiene.

Misure (`checks-617.mjs` (b2`, pagina `fullscreen.html` con `#closedhost` e `#namedhost`): Chrome, Edge e Firefox, per ciascuno dei due casi: a schermo intero nessuna icona, host non `:popover-open` e non dentro l'elemento, un clic al centro non apre nulla; all'uscita host aperto sotto `<html>` e 4 icone. Test jsdom: `742: canHold` (finte API Chrome e Firefox).

Non provato: un browser senza nessuna delle due API (la root chiusa non sarebbe riconoscibile e l'host andrebbe dentro l'elemento, come prima del 6.19).
