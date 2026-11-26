# Protocollo app ↔ estensione (`aegis-ipc`, versione 1)

Stato: step 5.1. Implementazione di riferimento: `crates/ipc` (Rust). Il server named pipe (step 5.2), `nm-host` (step 5.3) e l'estensione TypeScript (D32) seguono questo documento. I nomi dei campi e dei tipi qui sotto sono quelli sul filo; i test `envelope_wire_form_is_stable` e `*_round_trip` li fissano.

## 1. Percorso dei messaggi

```text
pagina ──(content script)──▶ background dell'estensione ──native messaging (stdio)──▶ nm-host ──named pipe──▶ app
```

- Nessuna porta di rete (§2.2). Il browser avvia `nm-host`; `nm-host` apre la pipe dell'app e **inoltra i frame byte per byte, senza decifrarli né interpretarli**: non conosce chiavi.
- Il dialogo con l'app lo fa **solo il background script** dell'estensione. Le pagine e i content script non parlano mai col protocollo: chiedono al background, che decide.
- L'URL della pagina inviato all'app è quello che il browser comunica al background (`tab.url` / `sender.url` del frame), mai un valore fornito dalla pagina.

## 2. Livelli

| Livello | Contenuto | Modulo |
|---|---|---|
| Frame | 4 byte di lunghezza little-endian, poi il contenuto. Lunghezza 1 … 1 048 576 (`MAX_FRAME_LEN`, il limite dei browser per i messaggi host → estensione), uguale nei due versi e sulla pipe | `frame` |
| Busta (*envelope*) | Oggetto JSON con `type`; tutte tranne `hello` hanno `v` (versione) | `wire` |
| Cifratura | La busta `sealed` contiene AES-256-CTR + HMAC-SHA-256 | `crypto` |
| Messaggio | Il testo in chiaro di `sealed`: richiesta, risposta o evento, di nuovo JSON | `message` |

### 2.1 JSON accettato

Più stretto del JSON generico, uguale nei due versi:

- radice sempre un oggetto; profondità massima 8;
- numeri solo interi non negativi fino a 2^53 − 1 (`Number.MAX_SAFE_INTEGER`), senza segno, frazione o esponente; niente zeri iniziali;
- chiavi duplicate rifiutate; UTF-8 valido; surrogati isolati rifiutati;
- **i campi sconosciuti si ignorano** (si possono aggiungere campi facoltativi senza cambiare versione); un `type` sconosciuto no (vedi §5).

Binari in **base64 standard con padding** (quello di `btoa`), forma canonica soltanto. Gli id di associazione sono 32 cifre esadecimali minuscole; gli id delle voci sono UUID minuscoli con trattini (`12345678-9abc-def0-0123-456789abcdef`).

## 3. Buste

| `type` | Verso | Campi | Note |
|---|---|---|---|
| `hello` | E → A | `versions` (array di interi, max 16), `browser`, `extension` (testo ≤ 64 caratteri, senza caratteri di controllo), `nonce` (32 byte) | Primo messaggio. Senza `v` |
| `welcome` | A → E | `v`, `app`, `nonce` (32 byte) | `v` = la versione più alta in comune |
| `associate` | E → A | `v`, `key` (32 byte), `name` (≤ 64 caratteri) | Solo la prima volta; apre la finestra di approvazione nell'app |
| `associated` | A → E | `v`, `id` (16 byte in esadecimale) | Approvato |
| `open` | E → A | `v`, `id`, `proof` (32 byte) | A ogni connessione |
| `opened` | A → E | `v`, `proof` (32 byte) | Sessione aperta |
| `sealed` | entrambi | `v`, `seq` (intero), `data` (cifrato + tag) | Solo dopo `opened` |
| `error` | entrambi | `v`, `code`, `versions` (solo con `unsupported_version`) | Chi lo manda chiude la connessione |

Esempi esatti (dai test):

```json
{"type":"hello","versions":[1],"browser":"firefox","extension":"0.1.0","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
{"type":"sealed","v":1,"seq":3,"data":"////"}
```

## 4. Sequenze

### 4.1 Prima associazione (D24: una volta per browser)

```text
estensione                                      app
  hello {versions:[1], nonce_c}          ──▶
                                         ◀──    welcome {v:1, nonce_s}
  key = 32 byte casuali (crypto.getRandomValues)
  mostra il codice di conferma C
  associate {key, name:"Firefox"}        ──▶
                                                finestra: "Associare Firefox? Codice C"  ── l'utente confronta i codici
                                         ◀──    associated {id}          (rifiuto: error denied, chiusura)
  salva (id, key) in storage.local       app salva (id, key, nome, browser)
  open {id, proof_c}                     ──▶    (prosegue come 4.2)
```

Codice di conferma: `HMAC-SHA-256(key, "aegis-ipc pairing code" ‖ nonce_c ‖ nonce_s)`, primi 8 byte come intero big-endian, modulo 10^8, scritto `1234 5678`. L'estensione lo mostra mentre aspetta; l'app lo mostra nella finestra. L'utente approva solo se coincidono, così un altro programma che si spaccia per l'estensione non viene approvato per sbaglio al posto del browser. Durante l'attesa l'app non accetta altri messaggi su quella connessione (qualsiasi frame → `unexpected_message` e chiusura).

### 4.2 Connessioni successive (nessuna conferma, D24)

```text
  hello {versions, nonce_c}              ──▶
                                         ◀──    welcome {v, nonce_s}
  open {id, proof_c}                     ──▶    cerca key per id; verifica proof_c
                                         ◀──    opened {proof_s}         (error not_associated / auth_failed)
  verifica proof_s
  sealed {seq:0, …}  …                   ◀─▶    sealed {seq:0, …}  …
```

### 4.3 Chiavi di sessione

```text
salt = SHA-256("aegis-ipc transcript" ‖ v (u32 BE) ‖ nonce_c ‖ nonce_s ‖ id)
OKM  = HKDF-SHA-256(salt, ikm = key, info = "aegis-ipc session keys", 160 byte)
       = enc_e→a ‖ mac_e→a ‖ enc_a→e ‖ mac_a→e ‖ auth      (32 byte ciascuna)
proof_c = HMAC-SHA-256(auth, "aegis-ipc client proof")
proof_s = HMAC-SHA-256(auth, "aegis-ipc server proof")
```

Le stringhe sono ASCII senza terminatore. Le prove si confrontano in tempo costante.

### 4.4 Messaggi cifrati

Per ogni verso `seq` parte da 0 e cresce di 1 a ogni messaggio; il destinatario accetta solo il numero atteso.

```text
contatore = seq (u64 BE) ‖ 0 (u64 BE)                 → WebCrypto AES-CTR, counter, length: 64
cifrato   = AES-256-CTR(enc_verso, contatore, testo)
tag       = HMAC-SHA-256(mac_verso, seq (u64 BE) ‖ cifrato)
data      = base64(cifrato ‖ tag)
```

Prima si verifica il tag, poi si decifra (encrypt-then-MAC). Testo in chiaro al massimo 512 KiB (`MAX_PLAINTEXT_LEN`), così la busta resta sotto il limite del frame. Tutte le primitive esistono in WebCrypto (`AES-CTR`, `HMAC`, `HKDF`, `SHA-256`): l'estensione non porta codice crittografico proprio.

## 5. Richieste, risposte, eventi

Richiesta: `{"id": n, "type": "...", ...}`, `n` da 1 crescente. Risposta: stesso `id`. Evento: solo `type`, senza `id`.

| Richiesta | Campi | Risposta | Note |
|---|---|---|---|
| `status` | — | `status {locked}` | |
| `unlock` | — | `unlock_shown` | D23: l'app mostra la propria richiesta di sblocco; l'esito arriva come evento `unlocked` |
| `get_logins` | `url` | `logins {logins: [{entry, title, username, match, totp}]}` | D20, step 1.10 (`Vault::find_entries_for_url`): stesso dominio registrabile, migliori prima. `match` = `path` / `host` / `domain`. **Senza password** |
| `get_credentials` | `url`, `entry` | `credentials {entry, username, password, totp?}` | Compilazione. L'app ricontrolla che la voce corrisponda all'`url`, altrimenti `url_mismatch` |
| `get_totp` | `url`, `entry` | `totp {code, expires_in}` | D22, seconda pagina di accesso; `no_totp` se manca |
| `save_login` | `url`, `title?`, `username`, `password` | `saved {entry}` | D22: solo dopo che l'utente ha scelto "salva" nell'estensione |
| `update_password` | `url`, `entry`, `password` | `saved {entry}` | D22; la vecchia password va nella cronologia della voce |
| `passkey_create`, `passkey_get` | (Fase 7) | `error not_implemented` | Riservati per D21/D25 (step 7.2); i campi li definisce la Fase 7, come nuove richieste nella stessa versione 1 |

| Evento | Quando |
|---|---|
| `locked` | Db bloccato (a mano, per inattività, chiuso) |
| `unlocked` | Db sbloccato |

Limiti: `url` ≤ 8 KiB, non vuoto, senza caratteri di controllo; titolo, utente, password, codice ≤ 16 KiB.

Errori di una richiesta ben formata (la sessione resta aperta): risposta `{"id":n,"type":"error","code":"…"}`. Con db bloccato ogni richiesta tranne `status` e `unlock` riceve `locked`. Un `type` di richiesta sconosciuto riceve `unknown_type`: un'estensione più nuova può provare una richiesta e ripiegare.

### 5.1 Codici di errore

`malformed`, `too_large`, `unsupported_version`, `unknown_type`, `unexpected_message`, `not_associated`, `auth_failed`, `bad_sequence`, `denied`, `locked`, `not_found`, `url_mismatch`, `no_totp`, `not_implemented`, `busy`, `internal`. Un codice sconosciuto ricevuto si legge come `internal`.

Fine della sessione (busta `error`, poi chiusura): qualsiasi frame non valido, troppo grande, fuori sequenza, con tag errato, con `v` diverso da quello concordato, inatteso nello stato corrente, o un testo cifrato senza `id` utilizzabile. Dopo un errore la connessione non si riusa: l'estensione si riconnette da `hello`.

## 6. Versioni

- `hello.versions` elenca le versioni dell'estensione; l'app sceglie la più alta in comune e la scrive in `welcome.v`. Nessuna in comune: `error unsupported_version` con `versions` dell'app, chiusura.
- Da `welcome` in poi ogni busta porta `v` = versione concordata; un valore diverso chiude la sessione. L'estensione rifiuta un `welcome` per una versione che non ha offerto.
- La versione entra nella derivazione delle chiavi: un intermediario non può abbassarla senza far fallire le prove.
- Cambia versione solo un cambiamento incompatibile (buste, cifratura, significato di un campo). Campi facoltativi nuovi e richieste nuove non la cambiano.

## 7. Modello di minaccia

| Avversario | Cosa può fare | Difesa | Resta scoperto |
|---|---|---|---|
| **Sito malevolo** (via estensione) | Script nella pagina, iframe, `postMessage`, campi nascosti | La pagina non parla col protocollo (§1). L'URL viene dal browser. L'app decide la corrispondenza (D20) e rifiuta voci di altri siti (`url_mismatch`). `get_logins` non dà password. Compilazione solo su azione dell'utente nell'estensione (step 6.x) | Un sito compromesso sul suo vero dominio ottiene le credenziali di quel dominio, come con ogni password manager. Nessuna conferma per sito (D24, scelta dell'utente) |
| **Altri utenti di Windows** | Aprire la pipe, leggere file | La pipe ammette solo l'utente corrente (ACL, step 5.2). Chiave di associazione nel profilo del browser e nelle impostazioni dell'app, entrambi nel profilo dell'utente | — (amministratore escluso: fuori scope) |
| **Processi locali dello stesso utente** | Connettersi alla pipe, aprire una pipe con lo stesso nome prima dell'app, leggere i file dell'utente | Senza la chiave: nessuna sessione (`not_associated` / `auth_failed`). Associazione solo con approvazione esplicita nell'app e codice di conferma. Un falso server senza chiave non supera `proof_s`: l'estensione non gli manda nulla | Un processo dello stesso utente può leggere `storage.local` del browser o la memoria dei processi: ottiene la chiave e si apre una sessione. Durante l'**associazione** la chiave viaggia in chiaro sulla pipe: un processo che si mette in mezzo (finta pipe) la vede, e il codice di conferma non lo smaschera perché vede anche i nonce (domanda 340). È lo stesso confine di R4: chi controlla la sessione Windows sbloccata ha accesso |
| **Replay e riordino** | Registrare e rimandare frame | `seq` atteso per verso; tag sul `seq`; chiavi nuove a ogni connessione (due nonce casuali); un `open` registrato fallisce con un nuovo `nonce_s` | — |
| **Messaggi ostili o enormi** | Frame giganti, JSON profondo, numeri enormi, UTF-8 rotto | Lunghezza verificata prima di allocare; JSON stretto (§2.1) con profondità limitata; limiti per campo; mai panico sui dati (test) | — |
| **Abbassamento di versione** | Togliere versioni da `hello` | La versione è nel transcript delle chiavi | Un intermediario con la chiave può tutto comunque |

Altro:

- Password e chiavi restano in buffer azzerati alla fine (`zeroize`); `Debug` non le stampa.
- `nm-host` non ha chiavi: comprometterlo equivale a un processo locale qualsiasi.
- Revoca: l'utente toglie un browser nell'app (step 5.4); da lì `open` riceve `not_associated` e l'estensione rifà l'associazione.

## 8. Lato app (per gli step 5.2–5.4)

`session::ServerSession` è una macchina a stati senza I/O: `handle(frame, store)` restituisce `Send`, `Close`, `Ended`, `AskUser` (mostrare la finestra con nome, browser e codice, poi `approve()` o `deny()`) o `Request` (rispondere con `respond(id, …)`; eventi con `event(…)`). `PairingStore` dà la chiave di un id. Se una risposta supera il limite, `respond` dà `too_large` senza consumare il numero di sequenza: l'app risponde con meno voci o con un errore. `session::ClientSession` è il client di riferimento usato nei test e da imitare nell'estensione.
