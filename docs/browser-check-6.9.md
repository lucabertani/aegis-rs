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
| Caricamento | service worker attivo, content script nel mondo isolato, id fisso; l'host dell'overlay ha shadow root `closed` e la pagina vede solo un elemento `x-<12 hex>` senza attributi né figli | ok |
| Rilevamento campi | tutte le 26 pagine di `test/pages/`: numero di icone uguale a quello del rilevatore in jsdom (login classico, React/Vue/Angular/vanilla, OTP, shadow DOM aperte, SPA senza `<form>`, due passi, distrattori, registrazione e cambio password = 0); form aggiunto dopo il caricamento e modale rivelato da una classe ricevono le icone | ok |
| Sotto-frame | `iframe-same-origin`: il documento dell'iframe ha il suo overlay; il background risponde `blocked` a `aegis.logins` dal sotto-frame e non `blocked` dal frame principale (D99/500) | ok |
| Icona e menu (background vero, senza app) | clic vero sull'icona apre il menu "Could not reach Aegis" (nessun native host registrato: stato `error`, non `app_unavailable`, che richiede un `nm-host` registrato con l'app spenta); Esc chiude; Alt+Freccia giù apre | ok |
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
| `<dialog>` modale (D99/504) | login dentro `showModal()`: l'icona NON è visibile né cliccabile (vedi §5, 630) | difetto noto, informativo |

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
| 630 | (D99/504) Oggi un login dentro un `<dialog>` aperto con `showModal()` non mostra l'icona né apre il menu (misurato in Chrome ed Edge: l'host sta sotto il top layer ed è inerte). Come risolvere? | A) accettare e documentare; B) se la pagina ha un `<dialog>` modale aperto, mettere l'host dentro quel dialog e riportarlo sotto `<html>` alla chiusura (con `guard.ts` adattato: genitore valido = `<html>` o il dialog aperto), ascoltando l'apertura/chiusura del dialog; C) solo Popover API: NON basta (misurato, resta inerte) | **B**: è l'unica tecnica che ha funzionato; a parte, da provare su siti veri |
| 631 | (D108/611, S1/S2) Mettere l'host nel top layer con `popover="manual"` (azzerando gli stili UA) e ri-mostrarlo a ogni `toggle` di un popover della pagina | A) no, si resta con `guard.ts`; B) sì: chiude in Chrome ed Edge la `opacity`/`filter`/`mask` su `<html>` e i decoy `pointer-events: none` (S2); `guard.ts` resta per l'host spostato; Firefox: la Popover API c'è dalla 125 (minimo 128), da provare; C) solo il menu (non l'icona) nel top layer | **B**, dopo la prova in Firefox, insieme a 630-B |
| 632 | (D108/611) `IntersectionObserver` v2 come difesa | A) non adottarlo; B) come difesa unica: troppi falsi positivi (tema scuro, `transform`); C) in più a `guard.ts` (rifiuta il clic se `isVisible` è falso e S1 passa): con il top layer (631-B) non aggiunge nulla e riporterebbe i falsi allarmi | **A** (adottando 631-B; se 631 resta A, rivalutare C solo per i decoy `pointer-events: none`) |
| 633 | La parte con l'app vera (native messaging) in Chrome ed Edge richiede la registrazione del native host nel registro di Windows (D96/461): non fatta, `app_unavailable` con host registrato e il giro completo non provati | A) la fai tu a mano con una cartella dati di prova, seguendo l'elenco in §6; B) uno script nostro che registra e poi toglie la chiave (da progettare, tocca il registro) | **A**: coerente con D96 |

## 6. Cosa non è stato possibile provare, e perché

- **App e native messaging veri** (registro di Windows non toccato): con host registrato e app accesa: sblocco, elenco reale di voci, compilazione con password vere, TOTP vero, salvataggio e aggiornamento reali, `app_unavailable` ad app spenta, sblocco dal menu, `aegis.locked`/`unlocked` in diretta, migrazione della chiave da `storage.local` a IndexedDB con un'associazione già fatta (6.10), "Cancella dati di navigazione" e navigazione anonima che non tolgano né tocchino la chiave. Da fare a mano (633).
- **Pagine `https`** e la compilazione immediata con una sola voce (D99): `localhost` è `http`, quindi qui si è provato solo il ramo del menu con l'host (610); il ramo `https` ha i test jsdom.
- **Comando da tastiera** `aegis-open-menu` e **popup con `activeTab`** (`tab.url`, domanda 529): non si possono simulare con il protocollo DevTools; il popup si è aperto solo come pagina (§3).
- **Prerender** di Chrome (S14), **`sender.url` col frammento**, estensioni di tema scuro vere: solo il filtro CSS equivalente.
- **Finestra visibile** (headful), **più monitor/zoom**, **pagine con CSP rigide** e **siti veri**: non provati.
- **IntersectionObserver v2 dentro iframe di altra origine** (l'overlay è comunque solo nel frame principale per il compilare): non misurato.
- **Firefox**: fuori ambito di questo step.
