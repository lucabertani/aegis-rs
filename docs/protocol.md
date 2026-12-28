# Protocollo app ↔ estensione (`aegis-ipc`, versione 1)

Stato: step 5.1, con i messaggi passkey dello step 7.2 (§5.2, conferma nella finestra dell'app, senza Windows Hello, dello step 7.8 e di D122/D124/D126), `check_password` dello step 5.7 (§5.4), `get_groups` / `save_login.group` dello step 6.20 (§5.5) e `generate_password` di D151 (§5.6). Implementazione di riferimento: `crates/ipc` (Rust). Il server named pipe (step 5.2), `nm-host` (step 5.3) e l'estensione TypeScript (D32) seguono questo documento. I nomi dei campi e dei tipi qui sotto sono quelli sul filo; i test `envelope_wire_form_is_stable` e `*_round_trip` li fissano.

## 1. Percorso dei messaggi

```text
pagina ──(content script)──▶ background dell'estensione ──native messaging (stdio)──▶ nm-host ──named pipe / socket Unix──▶ app
```

- Nessuna porta di rete (§2.2). Il browser avvia `nm-host` (dallo step 8.0, D115, non è più un eseguibile a parte: è `aegis.exe` su Windows o `aegis` su macOS, che riconosce l'avvio da parte di un browser dai suoi argomenti ed esegue il ponte della crate `nm-host` prima di ogni altra cosa, senza GUI, istanza unica né registro; vedi §5.3); `nm-host` apre la pipe (Windows) o il socket Unix (`~/Library/Application Support/Aegis/nm.sock`, macOS) dell'app e **inoltra i frame byte per byte, senza decifrarli né interpretarli**: non conosce chiavi. Se l'app non è in esecuzione risponde lui, vedi §5.3.
- **Safari** (solo macOS, `PLAN-MACOS.md` M5) non ha flussi: ogni messaggio dell'estensione è una richiesta con una sola risposta, a un componente dentro `Aegis.app` che Safari avvia in una sandbox. Il componente (`aegis-safari`, crate `nm-host`, modulo `exchange`) tiene le connessioni e passa **gli stessi frame** sullo stesso socket, senza leggerli: per l'app e per il resto di questo documento Safari è un browser come gli altri. L'estensione (`extension/src/safari.ts`) manda i frame uno alla volta, tiene sempre aperta una richiesta che aspetta il prossimo, e sta sotto il limite di Safari (150 messaggi ogni 5 secondi). Anche fra background e pagine Safari fa a modo suo: in certe schede `tabs.sendMessage` non arriva mai, e la sua promessa si risolve con `undefined` come se fosse arrivato. Lì è la pagina ad aprire una porta (`runtime.connect`, `extension/src/page-link.ts`) e il background scrive su quella; inoltre la pagina, appena caricata, chiede da sé se c'è un accesso da salvare. Gli altri browser non aprono porte e usano `tabs.sendMessage`.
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
| `hello` | E → A | `versions` (array di interi, max 16), `browser`, `browser_version` (facoltativo, ≤ 64 caratteri), `extension` (testo ≤ 64 caratteri, senza caratteri di controllo), `nonce` (32 byte) | Primo messaggio. Senza `v` |
| `welcome` | A → E | `v`, `app`, `nonce` (32 byte) | `v` = la versione più alta in comune |
| `associate` | E → A | `v`, `key` (32 byte), `name` (≤ 64 caratteri) | Solo la prima volta; apre la finestra di approvazione nell'app |
| `associated` | A → E | `v`, `id` (16 byte in esadecimale) | Approvato |
| `open` | E → A | `v`, `id`, `proof` (32 byte) | A ogni connessione |
| `opened` | A → E | `v`, `proof` (32 byte) | Sessione aperta |
| `sealed` | entrambi | `v`, `seq` (intero), `data` (cifrato + tag) | Solo dopo `opened` |
| `error` | entrambi | `v`, `code`, `versions` (solo con `unsupported_version`) | Chi lo manda chiude la connessione (eccetto `app_unavailable` di `nm-host`, §5.3) |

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
  salva (id, key) nell'IndexedDB         app salva (id, key, nome, browser)
  dell'estensione
  open {id, proof_c}                     ──▶    (prosegue come 4.2)
```

**Dove sta la chiave nell'estensione (D108/614, step 6.10).** Nell'IndexedDB dell'origine dell'estensione (`moz-extension://…` / `chrome-extension://…`): database `aegis`, versione 1, object store `secrets`, record `pairing` = `{id: esadecimale, key: base64}`; scritture con `durability: "strict"` (`extension/src/pairing-store.ts`). Lo usano solo il background (e, volendo, le altre pagine dell'estensione). **I content script non lo raggiungono:** IndexedDB è legato all'origine del contesto che lo apre, e un content script gira nell'origine della pagina, quindi il suo `indexedDB` è il database della pagina, non quello dell'estensione; in Chrome ed Edge è il processo del browser a controllare l'origine di chi apre il database, quindi nemmeno un renderer compromesso della pagina lo apre. `storage.local`, dove la chiave stava fino allo step 6.8, è invece un'API dell'estensione che anche i content script possono chiamare (revisione 6.8, S5).

Migrazione da `storage.local` (al caricamento della chiave, all'apertura di una connessione):

1. chiave valida nell'IndexedDB → si usa, e un'eventuale copia rimasta in `storage.local` si toglie;
2. altrimenti chiave valida in `storage.local` → scritta nell'IndexedDB in una sola transazione che **non sovrascrive** un record valido già presente (due avvii del background insieme finiscono con la stessa chiave), e tolta da `storage.local` solo dopo che la transazione è stata confermata;
3. altrimenti, nessuna chiave in `storage.local`: si rilegge l'IndexedDB una volta (un altro avvio può averla appena spostata), poi nessuna associazione.

Ogni errore lascia la chiave da qualche parte: IndexedDB che non si apre o scrittura fallita → si usa la copia di `storage.local`, che resta, e si riprova al caricamento successivo; rimozione fallita → la chiave sta in tutti e due, il caricamento dopo toglie la vecchia. Le associazioni nuove si scrivono solo nell'IndexedDB. Su `not_associated` (§4.2) la chiave si cancella prima da `storage.local` (se fallisce, errore: altrimenti la migrazione la riporterebbe) e poi dall'IndexedDB.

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
| `save_login` | `url`, `title?`, `username`, `password`, `group?` | `saved {entry}` | D22: solo dopo che l'utente ha scelto "salva" nell'estensione. D108/613: la voce nuova riceve solo `schema://host[:porta]/percorso` dell'`url` (niente credenziali prima di `@`, query, frammento; percorso vuoto = `/`), tagliato dall'**app** qualunque cosa mandi il client; l'estensione manda già l'URL tagliato. Titolo predefinito: l'host. `group` (step 6.20): il gruppo scelto, vedi §5.5 |
| `get_groups` | — | `groups {groups: [{group, path}], default}` | Step 6.20 (D137): i gruppi in cui salvare una voce nuova e il gruppo predefinito del db. Vedi §5.5 |
| `update_password` | `url`, `entry`, `password` | `saved {entry}` | D22; la vecchia password va nella cronologia della voce |
| `check_password` | `url`, `entry`, `password` | `password_checked {entry, same}` | Step 5.7 (D102/531): `same` vero se `password` è quella salvata nella voce. Vedi §5.4 |
| `generate_password` | — | `generated {password}` | D151: una password nuova dal generatore dell'app, per un account nuovo o un cambio di password nella pagina. Anche con db bloccato. Vedi §5.6 |
| `passkey_create` | vedi §5.2 | `passkey_created` | Step 7.2: registra una passkey nuova |
| `passkey_get` | vedi §5.2 | `passkey_asserted` | Step 7.2: firma un'asserzione con una passkey esistente |

| Evento | Quando |
|---|---|
| `locked` | Db bloccato (a mano, per inattività, chiuso) |
| `unlocked` | Db sbloccato |

Limiti: `url` ≤ 8 KiB, non vuoto, senza caratteri di controllo; titolo, utente, password, codice ≤ 16 KiB.

Errori di una richiesta ben formata (la sessione resta aperta): risposta `{"id":n,"type":"error","code":"…"}`. Con db bloccato ogni richiesta tranne `status`, `unlock` e `generate_password` riceve `locked`. Un `type` di richiesta sconosciuto riceve `unknown_type`: un'estensione più nuova può provare una richiesta e ripiegare.

### 5.1 Codici di errore

`malformed`, `too_large`, `unsupported_version`, `unknown_type`, `unexpected_message`, `not_associated`, `auth_failed`, `bad_sequence`, `denied`, `locked`, `not_found`, `url_mismatch`, `no_totp`, `not_implemented`, `busy`, `internal`, e per le passkey `not_allowed`, `no_credentials`, `not_supported`, `excluded` (§5.2), e `app_unavailable` (§5.3, la manda solo `nm-host`). Un codice sconosciuto ricevuto si legge come `internal`.

Fine della sessione (busta `error`, poi chiusura): qualsiasi frame non valido, troppo grande, fuori sequenza, con tag errato, con `v` diverso da quello concordato, inatteso nello stato corrente, o un testo cifrato senza `id` utilizzabile. Dopo un errore la connessione non si riusa: l'estensione si riconnette da `hello`.

### 5.2 Passkey (step 7.2)

Modellate su `navigator.credentials.create()` / `get()`, ridotte a ciò che serve a un autenticatore. Sono nuove richieste nella versione 1 (§6): un'app vecchia risponde `unknown_type`.

**Chi costruisce cosa.** L'estensione manda l'URL della pagina (quello del browser, §1) e le opzioni che la pagina ha passato. L'**app** ricava l'origine dall'URL, la confronta con l'rp id e costruisce lei `clientDataJSON`, che rimanda nella risposta perché la pagina ne ha bisogno byte per byte. Motivo: ciò che l'app firma o attesta è ciò che l'app ha verificato, e coincide con l'origine che l'estensione ha mandato (step 7.4); un background script compromesso non può far firmare un'origine diversa dall'URL che ha inviato. Alternativa scartata: costruirlo nell'estensione e mandare l'hash (l'app firmerebbe un hash che non può controllare) — domanda 400.

Codifica: binari in base64 standard (§2.1; l'estensione converte da/verso il base64url di WebAuthn); gli identificatori COSE degli algoritmi sono numeri negativi, che il JSON del protocollo non ha, quindi viaggiano come **stringhe decimali** canoniche (`"-7"`; `"-07"`, `"+7"`, `"-7.0"` rifiutati).

`passkey_create`:

| Campo | Tipo | Note |
|---|---|---|
| `url` | testo | Come sopra (≤ 8 KiB). Da qui l'origine: `https`, oppure `http` solo su `localhost`; mai un indirizzo IP |
| `rp_id` | testo, facoltativo | `rp.id`; assente = host della pagina. ≤ 253 byte, minuscolo ASCII (Punycode), senza punto finale |
| `rp_name` | testo | `rp.name`; titolo della voce "`<nome> (Passkey)`"; se vuoto si usa l'rp id |
| `user_id` | binario, 1–64 byte | `user.id` (user handle) |
| `user_name` | testo | `user.name` |
| `challenge` | binario, 1–32768 byte (32 KiB) | Alcuni siti (es. Google) incorporano payload firmati di più KiB nella challenge |
| `algorithms` | array di stringhe, ≤ 32, facoltativo | `pubKeyCredParams[].alg`. Vuoto/assente = predefinito WebAuthn (ES256, RS256) |
| `exclude` | array di binari (≤ 1023 byte), ≤ 64, facoltativo | `excludeCredentials[].id` |
| `user_verification` | `required` / `preferred` / `discouraged`, facoltativo | Predefinito `preferred` |
| `cross_origin` | booleano, facoltativo | Richiesta da un frame di origine diversa dalla pagina in cima: finisce in `clientDataJSON` come `"crossOrigin":true`. `topOrigin` non è scritto (facoltativo in WebAuthn) |

`passkey_created`: `credential_id`, `client_data_json`, `authenticator_data`, `attestation_object` (formato `none`, quindi la pagina non riceve attestazione), `public_key` (SubjectPublicKeyInfo DER, per `getPublicKey()`), `algorithm` (stringa, sempre `"-7"` oggi).

`passkey_get`: `url`, `rp_id`, `challenge`, `user_verification`, `cross_origin` come sopra; `allow` = `allowCredentials[].id` (vuoto/assente = qualsiasi passkey dell'rp id, credenziali individuabili).

`passkey_asserted`: `credential_id`, `client_data_json`, `authenticator_data`, `signature` (ES256, DER), `user_handle` (facoltativo: assente se la passkey non lo ha).

Errori (sempre risposta `error`, la sessione resta aperta):

| Codice | Quando | `DOMException` che l'estensione solleva |
|---|---|---|
| `url_mismatch` | URL non valido o non sicuro (http fuori da localhost, IP), o rp id non compatibile con l'origine | `SecurityError` |
| `not_supported` | `algorithms` non vuoto e senza ES256 (-7). RS256 e gli altri: D-351 in attesa | `NotSupportedError` |
| `excluded` | una credenziale di `exclude` esiste già per quell'rp id | `InvalidStateError` |
| `no_credentials` | `passkey_get` senza passkey per l'rp id (o nessuna in `allow`) | ripiego sull'autenticatore di sistema (step 7.3) |
| `denied` | non usato dalle passkey: un rifiuto dell'utente è `not_allowed` (step 7.4, WebAuthn non distingue) | `NotAllowedError` |
| `not_allowed` | l'utente ha annullato nella finestra dell'app (Esc, chiusura, Annulla; D126), oppure il db è stato bloccato con la finestra aperta, oppure la scelta non è valida. Non dipende da Windows Hello. `user_verification: required` è sempre soddisfatto, perché il bit UV è sempre acceso | `NotAllowedError`, senza ripiegare sull'autenticatore del browser (dalla D126) |
| `busy` | l'app sta già chiedendo all'utente per un'altra richiesta passkey (la finestra è una sola, D126). L'estensione lo tratta come `NotAllowedError` | l'estensione può riprovare |
| `locked` | db bloccato (§5) | l'estensione può mandare `unlock` |
| `malformed`, `too_large` | campo non valido (testo che il file non può contenere compreso) | `TypeError` / `NotAllowedError` |
| `internal` | altro | `UnknownError` |

**Sequenza di una registrazione** (l'asserzione è uguale, con `passkey_get`):

```text
pagina: navigator.credentials.create({publicKey})
  content script ──▶ background: (opzioni, il browser conosce l'URL del frame)
  background ──▶ app:  passkey_create {url, rp_id, rp_name, user_id, user_name, challenge, algorithms, exclude, …}
                       app: controlla origine e rp id, algoritmi, exclude
                       app: apre la sua finestra di conferma (D126) e aspetta: Invio conferma,
                            Esc/chiusura annullano → `not_allowed`; UV acceso (lo sblocco del db è la verifica)
                       app: confermato: genera la chiave, crea la voce, SALVA il db
  background ◀── app:  passkey_created {credential_id, client_data_json, authenticator_data, attestation_object, public_key, algorithm}
  background: costruisce PublicKeyCredential con questi byte; la pagina li invia al sito
```

L'app salva il database **prima** di rispondere: se il salvataggio fallisce risponde `internal` e il sito non conosce una passkey che l'utente non ha.

Funzione lato app: `aegis_ipc::authenticator` (funzionalità cargo `authenticator`, spenta di serie perché `nm-host` non linki il codice del db): `respond(vault, request, approval)` risponde ai due messaggi usando l'autenticatore dello step 7.1, **senza chiedere nulla all'utente**: chiede l'app, in `crates/app/src/passkey.rs`.

**La finestra di conferma (D126, step 7.8; rivede la D122).** Ogni creazione e ogni uso passa da una piccola finestra dell'app, sopra il browser e fuori dalla portata della pagina: nomina il sito (rp id) e l'account (creazione: «Salvare una nuova passkey per <sito> come <utente>?»; uso con una passkey: «Usare la passkey <utente> su <sito>?»; uso con più passkey dello stesso sito: un elenco, la prima selezionata, frecce e Invio o clic). Invio conferma; Esc, la chiusura della finestra o «Annulla» rispondono `not_allowed`; la finestra non annulla da sola per la perdita del focus. Nessun Windows Hello (resta solo per lo sblocco, `hello_unlock`). La verifica dell'utente è lo sblocco del database con la password principale e la conferma nella finestra: `Approval { user_verified: true, entry }` e il bit UV dei dati dell'autenticatore è sempre acceso (soddisfa anche `required`, D124). Quello che si può sapere subito (origine, rp id, algoritmi, `exclude`, nessuna passkey: `check_create` / `candidates`, db bloccato, sola lettura) risponde **prima** di aprire la finestra, col suo codice. Se la finestra è già aperta per un'altra richiesta la risposta è `busy`. L'app non risponde finché l'utente non decide (la connessione resta aperta, il resto dell'app lavora); `entry` è la passkey scelta nell'elenco (nessuna scelta = la prima nell'ordine del db), **la scelta dell'utente decide quale credenziale firma**, senza cambiare il formato dei messaggi: il protocollo non cambia sul filo. Con la connessione chiusa (la pagina è andata in timeout o ha annullato con `AbortSignal`, la scheda è stata chiusa: l'estensione chiude la connessione, `src/passkeys.ts`) la finestra si chiude e non si crea né si firma nulla; con il db bloccato a finestra aperta la risposta è `not_allowed`. Il db si salva prima di rispondere a una creazione e, se non si salva, la voce nuova si toglie e la risposta è `internal`; db parcheggiato nella tray = riaperto, la finestra compare comunque (la GUI si costruisce solo per lei e si rilascia alla fine), la finestra ha un timeout proprio di 10 minuti (come il massimo dell'estensione, D127/851): scaduto, si chiude come le altre chiusure e la richiesta riceve `not_allowed`; perdere il focus non la annulla (D127/850); il db è tenuto finché la finestra è aperta e poi per 30 s, come per le altre richieste (step 7.6, D113/681). Limiti: ogni registrazione crea una voce nuova nella cartella radice (non sostituisce una passkey dello stesso account: domanda 682); contatore sempre 0 (come KeePassXC).

Minacce:

| Minaccia | Difesa |
|---|---|
| Un sito chiede l'rp id di un altro dominio (`evil.com` con `rp_id: "example.com"`, `example.com.evil.com`, `com`, un suffisso pubblico come `github.io`) | L'app confronta l'rp id con l'host dell'URL del browser: ammessi solo l'host stesso o un suffisso di dominio registrabile (lista dei suffissi pubblici, come per D20); altrimenti `url_mismatch`. Il controllo avviene anche in `passkey_get`, prima di cercare le passkey. Se l'rp id non c'è, vale l'host. Inoltre i dati dell'autenticatore contengono SHA-256 dell'rp id, che il sito vero ricontrolla |
| Origine falsa nei dati del client | `clientDataJSON` lo scrive l'app dall'URL ricevuto; l'estensione non lo fornisce |
| Pagina non sicura / IP | `http` solo su `localhost`; IP rifiutati |
| Replay della challenge | La challenge entra nell'hash firmato insieme all'origine: un'asserzione vecchia non vale per una challenge nuova (il sito la rifiuta), e l'app non può sapere se una challenge è fresca, è compito del sito. Replay dei frame verso l'app: `seq` e tag (§4.4) |
| Il sito scopre che l'utente ha una passkey | `excluded` e `no_credentials` lo rivelano, ma solo alla pagina dell'rp id giusto, che lo saprebbe comunque (WebAuthn lo ammette) |
| Passkey usata senza che l'utente se ne accorga | Step 7.4 (D25): conferma a ogni uso. Finché non c'è, il chiamante non deve collegare `respond` a un'app che risponde da sola |
| Sessione dell'estensione compromessa | Come `get_credentials`: chi ha la chiave di associazione può chiedere; la conferma dell'utente in 7.4 è la difesa |

**Lato estensione (step 7.3).** Tre pezzi, solo nel frame principale delle pagine `http(s)`:

- `passkey-page.js` (`src/passkey/shim.ts`), nel *main world* della pagina a `document_start`, prima degli script della pagina: sostituisce `CredentialsContainer.prototype.create/get` tenendo le funzioni originali. Prende solo le richieste `publicKey` modali che l'app può servire; il resto va alla funzione originale del browser con gli stessi argomenti: mediation `conditional` (autofill) e `silent`, insieme ad altri tipi di credenziale, `authenticatorAttachment: "cross-platform"`, `hints` senza `client-device`, `pubKeyCredParams` senza ES256, `largeBlob` richiesto, opzioni oltre i limiti sopra, segnale già annullato. Restituisce oggetti con il prototipo di `PublicKeyCredential` / `AuthenticatorAttestationResponse` / `AuthenticatorAssertionResponse` (`instanceof` vale), con `toJSON()`, `getTransports()` = `["internal"]`, `authenticatorAttachment` = `platform`, `credProps.rk` = vero se chiesto. Una richiesta alla volta per documento (la seconda: `NotAllowedError`); un `AbortSignal` rifiuta subito con il suo motivo e la risposta che arriva dopo si scarta. `isUserVerifyingPlatformAuthenticatorAvailable`, `isConditionalMediationAvailable` e `getClientCapabilities` restano quelle del browser.
- `passkey-relay.js` (`src/passkey/relay.ts`), content script nel mondo isolato, `document_start`: riceve le richieste come `CustomEvent` `aegis-passkey-request` (testo JSON), risponde subito con un `ack` (senza, lo script della pagina passa all'originale) e poi con `aegis-passkey-reply`. Inoltra solo se il documento ha il focus ed è visibile (come pretendono i browser), altrimenti risponde "originale". Non aggiunge URL.
- Il background (`src/passkeys.ts`) serve solo `frameId` 0 con scheda e URL `http(s)` (altrimenti "originale", D94/403), manda all'app `url` = `sender.url` e `cross_origin: false`, aspetta fino al `timeout` della pagina tra 30 s e 10 min (5 min senza), e ricontrolla che `clientDataJSON` abbia tipo, challenge e origine dell'URL del browser e, con `allow`, che la credenziale usata sia tra quelle.

Esiti per la pagina: `excluded` → `InvalidStateError`; `not_allowed` (l'utente ha annullato, D126), `busy`, tempo scaduto, risposta incoerente → `NotAllowedError` (niente seconda finestra, niente autenticatore del browser); allo scadere del tempo, o se la pagina annulla (`AbortSignal`, il content script manda `aegis.passkey.cancel` al background) o la scheda si chiude, l'estensione chiude la connessione con l'app, che chiude la finestra; tutti gli altri errori (`no_credentials`, `locked`, `url_mismatch`, `not_supported`, `internal`, `unknown_type`…), app spenta o irraggiungibile, frame non servito → la funzione originale del browser (autenticatore di sistema). Niente di ciò che passa per gli eventi è segreto per la pagina: sono le sue opzioni e la credenziale che ha chiesto per la propria origine; una pagina che falsifica i messaggi inganna solo sé stessa, e i frame di altre origini non possono generare eventi in questo documento.

### 5.3 `app_unavailable`: l'app è spenta (D94/390)

**Chi è `nm-host` (step 8.0, D115).** Un solo eseguibile: `aegis.exe`. I manifest del native host puntano al percorso reale dell'eseguibile in esecuzione (`std::env::current_exe()`, assoluto, senza il prefisso `\\?\`, collegamenti simbolici non risolti, UTF-8 nel JSON; step 8.0a, D116): il nome del file non è fisso, e chi rinomina o sposta il file ottiene i manifest nuovi al successivo avvio dell'istanza di default. Il ponte non scrive mai nel registro (il riallineamento è solo dell'avvio normale). Il riallineamento ( a ogni avvio dell'istanza di default sostituisce da solo le registrazioni che puntavano al vecchio `aegis-nm-host.exe`). All'inizio di `main`, prima di tutto il resto, il programma entra nel ponte solo se gli argomenti hanno esattamente una di queste forme: Chrome ed Edge, l'origine `chrome-extension://<id>/` e, su Windows, `--parent-window=<numero>`; Firefox, il percorso del manifest e l'id del componente (`aegis@aegis.local`). Qualunque altra riga di comando è un avvio normale. Il ponte usa stdin e stdout che il browser ha dato al processo (sottosistema Windows: nessuna console). La pipe è sempre quella dell'utente (`aegis_ipc::pipe::pipe_path()`), come prima: un browser non può passare opzioni, quindi un'istanza con `--data-dir` (D82/278) non è raggiunta da un browser e `--data-dir` non fa parte della riga del ponte; solo per i test, `--browser-pipe <percorso>` in coda a una riga del ponte indica un'altra pipe.

Unico codice che **non** viene dall'app ma da `nm-host`: la pipe non esiste o non si apre (di solito perché Aegis non è avviato). `nm-host` non apre la pipe all'avvio ma al **primo frame ricevuto dal browser** (in pratica `hello`). Se l'apertura fallisce risponde con la busta `error` e resta vivo:

```json
{"type":"error","v":1,"code":"app_unavailable"}
```

(`v` è sempre 1: `nm-host` non conosce la versione negoziata; l'estensione non controlla `v` nelle buste `error`. Senza campo `versions`. I byte esatti sono in `frames.app_unavailable` di `extension/test/vectors.json`, generato da `crates/ipc` e verificato anche dai test di `nm-host`.)

- **Un tentativo a ogni messaggio.** Ogni frame in arrivo dal browser, finché l'app non risponde, fa riprovare l'apertura della pipe (con la breve attesa già prevista se la pipe è occupata) e, se fallisce, riceve un nuovo `app_unavailable`. Così un'app avviata dopo il browser viene trovata dal messaggio successivo, senza riavviare né il browser né `nm-host`. Alla prima apertura riuscita il primo frame va all'app e da lì `nm-host` torna alla semplice inoltro; se l'app chiude la pipe, `nm-host` termina (come prima) e l'estensione si riconnette da `hello`.
- **Cosa fa l'estensione.** Tratta `app_unavailable` come errore di connessione, non di protocollo: **non** cancella l'associazione (a differenza di `not_associated`), **non** ritenta in un ciclo da sola, mostra lo stato "app non in esecuzione" (campo `state` della risposta `aegis.state`/`aegis.ping` del background; il popup dello step 6.5 lo mostrerà) e riprova a connettersi alla prossima azione dell'utente o della pagina (ogni nuova connessione riparte da `hello` e fa riprovare `nm-host`). Per un riprovo temporizzato (es. quando il popup è aperto) il ritmo non deve superare un tentativo ogni pochi secondi.
- **Sicurezza.** La busta non è autenticata, come ogni `error` prima di `opened`: un processo che si spaccia per `nm-host` può solo far credere all'estensione che l'app sia spenta (nessun segreto passa, nessuna sessione si apre). Il passaggio inverso non è possibile: un'app falsa non supera `proof_s`.
- **Messaggio all'utente (D102/536).** Quando la proposta di salvataggio dello step 6.6 trova l'app spenta, la barra "Aegis non è in esecuzione" compare **una volta per sessione del browser**; le volte successive la proposta si scarta in silenzio. Il segno "già mostrato" sta in `storage.session` (chiave `unavailableShown`), che il browser svuota alla chiusura. Lo stato del popup e il menu del campo, aperti dall'utente, lo dicono sempre.

### 5.4 `check_password`: la password è cambiata? (step 5.7, D102/531)

La proposta "aggiorna la password" dello step 6.6 deve sapere se la password appena inviata dalla pagina è diversa da quella salvata. Il confronto lo fa l'**app**: la password salvata non esce mai.

```json
{"id":4,"type":"check_password","url":"https://example.com/login","entry":"12345678-9abc-def0-0123-456789abcdef","password":"hunter2"}
{"id":4,"type":"password_checked","entry":"12345678-9abc-def0-0123-456789abcdef","same":true}
```

- Stesse regole di `get_credentials`: `locked` con db bloccato, `not_found` per una voce che non c'è o è nel cestino, `url_mismatch` se la voce non corrisponde all'`url` (D20). Senza password nella voce, la password salvata vale la stringa vuota.
- Confronto esatto dei byte UTF-8: spazi ai bordi e maiuscole contano. In tempo costante: le due password diventano HMAC-SHA-256 con una chiave fissa e i due tag si confrontano in tempo costante (`aegis_ipc::crypto::secrets_equal`), così il tempo non dice dove differiscono né la lunghezza di quella salvata oltre al tempo di hashing. La copia della password salvata e quella ricevuta sono azzerate dopo l'uso (`zeroize`).
- La risposta non contiene la password: solo la voce e `same`. Il db non cambia.
- Nuova richiesta nella versione 1 (§6): un'app vecchia risponde `unknown_type`; l'estensione lo legge come "diversa" (propone l'aggiornamento) e **non** ripiega su `get_credentials`.
- Minaccia: chi ha la sessione può provare password una per una per una voce del sito (un oracolo). Non dà più di `get_credentials`, che la stessa sessione può già chiedere; il guadagno è che la password salvata non passa più per il background dell'estensione nel caso della proposta.


### 5.5 Il gruppo delle voci salvate dal browser (step 6.20, D137)

Il gruppo predefinito si sceglie nelle impostazioni del database ("Gruppo per le voci salvate dal browser"). Sta nel file, nei dati personalizzati del database (`Meta/CustomData` del KDBX), alla chiave `AEGIS_BROWSER_GROUP`, come UUID del gruppo (forma con trattini, minuscola; in lettura anche maiuscola o senza trattini). La radice è il predefinito e non scrive la chiave (sceglierla la toglie). Chiave assente, valore non valido, gruppo che non c'è più o nel cestino: si usa la radice, senza errore e senza riscrivere il valore. KeePassXC conserva la chiave quando salva il file.

```json
{"id":5,"type":"get_groups"}
{"id":5,"type":"groups","groups":[{"group":"11111111-1111-1111-1111-111111111111","path":"Family"},{"group":"fedcba98-7654-3210-0f1e-2d3c4b5a6978","path":"Mail/Work"}],"default":"fedcba98-7654-3210-0f1e-2d3c4b5a6978"}
{"id":6,"type":"save_login","url":"https://example.com/login","username":"alice","password":"hunter2","group":"fedcba98-7654-3210-0f1e-2d3c4b5a6978"}
```

- `groups`: tutti i gruppi tranne il cestino e ciò che contiene, in ordine d'albero, la radice per prima. `path`: i nomi dal primo livello separati da `/`; la radice ha il proprio nome (altrimenti il nome del db, altrimenti il nome del file). Solo UUID e percorso: nient'altro dei gruppi. Al più 1000 gruppi (il predefinito c'è sempre); una risposta oltre il limite di dimensione è dimezzata.
- `default`: il gruppo predefinito già controllato (la radice se il valore salvato non vale).
- Come le altre richieste: `locked` con db bloccato, solo per un browser associato.
- `save_login.group` facoltativo, scritto per ultimo. Assente: il predefinito (un'estensione vecchia salva lì). Non un UUID (o `null`): `malformed`. Un UUID di un gruppo che non c'è o è nel cestino: il predefinito, senza errore.
- `update_password` non sposta la voce: il gruppo resta quello che è.
- Nuova richiesta e campo facoltativo nella versione 1 (§6): un'app vecchia risponde `unknown_type` a `get_groups` e l'estensione non offre la scelta (manda `save_login` senza `group`).
- Estensione: chiede `get_groups` quando decide di proporre "salva", tiene i gruppi con la proposta e nella barra mostra un elenco con il predefinito selezionato (solo con almeno due gruppi, e non su una pagina di un altro host, D108/612). Manda `group` solo se è uno di quelli ricevuti e diverso dal predefinito.
- Passkey (§5.2): la finestra di conferma di una **creazione** offre lo stesso elenco, con il predefinito selezionato; Invio conferma con il gruppo mostrato, Esc annulla. L'uso di una passkey non cambia. Il protocollo non cambia: la scelta è nella finestra dell'app.

### 5.6 `generate_password`: una password per un account nuovo (D151)

Nei moduli di registrazione e di cambio password l'estensione mette l'icona di Aegis sulla nuova password e sulla sua conferma; il menu ha una sola voce, "Usa una password generata da Aegis". Solo quando l'utente la sceglie, la chiede all'app:

```json
{"id":7,"type":"generate_password"}
{"id":7,"type":"generated","password":"Fresh-Pass-20-chars!"}
```

- La genera il generatore dell'editor delle voci (`aegis_core::pwgen`), con le sue opzioni di partenza: 20 caratteri, minuscole, maiuscole, cifre e simboli, almeno uno per classe. Una sola fonte di casualità e di regole per l'app e i browser.
- Non legge e non scrive il database: risponde anche con db bloccato, senza URL e senza voce. L'app non tiene la password: la copia della risposta è azzerata dopo l'invio.
- Solo per un browser associato e una sessione aperta, come le altre richieste; il background la chiede solo per il frame principale di una pagina `http(s)` (domanda 500).
- L'estensione la scrive nella nuova password e nella conferma, tutte e due o nessuna (campo in sola lettura, `maxlength` troppo corto: nulla e un messaggio), sovrascrivendo quello che c'era (D150). **Non** la segna come "compilata da Aegis": dopo l'invio del modulo la barra propone di salvarla come una password scritta a mano (step 6.6), e con D149 il salvataggio scrive anche il file. Il background non la tiene: la consegna una volta al content script.
- Nuova richiesta nella versione 1 (§6): un'app vecchia risponde `unknown_type`, e il menu dice che Aegis non si raggiunge.
- Minaccia: chi ha la sessione può chiedere password casuali, che non dicono nulla del database. La pagina riceve la password solo dopo una scelta vera dell'utente (`isTrusted`) nel menu chiuso nello shadow root.

## 6. Versioni

- `hello.versions` elenca le versioni dell'estensione; l'app sceglie la più alta in comune e la scrive in `welcome.v`. Nessuna in comune: `error unsupported_version` con `versions` dell'app, chiusura.
- Da `welcome` in poi ogni busta porta `v` = versione concordata; un valore diverso chiude la sessione. L'estensione rifiuta un `welcome` per una versione che non ha offerto.
- La versione entra nella derivazione delle chiavi: un intermediario non può abbassarla senza far fallire le prove.
- Cambia versione solo un cambiamento incompatibile (buste, cifratura, significato di un campo). Campi facoltativi nuovi e richieste nuove non la cambiano.

## 7. Modello di minaccia

| Avversario | Cosa può fare | Difesa | Resta scoperto |
|---|---|---|---|
| **Sito malevolo** (via estensione) | Script nella pagina, iframe, `postMessage`, campi nascosti | La pagina non parla col protocollo (§1). L'URL viene dal browser. L'app decide la corrispondenza (D20) e rifiuta voci di altri siti (`url_mismatch`). `get_logins` non dà password. Compilazione solo su azione dell'utente nell'estensione (step 6.x) | Un sito compromesso sul suo vero dominio ottiene le credenziali di quel dominio, come con ogni password manager. Nessuna conferma per sito (D24, scelta dell'utente) |
| **Altri utenti del sistema** | Aprire la pipe o il socket, leggere file | Su Windows la pipe ammette solo l'utente corrente (ACL, step 5.2). Su macOS la cartella ha modo `0700`, il socket `0600`, e `getpeereid` rifiuta ogni connessione di un altro utente (incluso `root`) prima di leggere un byte (M3.1). Chiave di associazione nel profilo del browser e nelle impostazioni dell'app, entrambi nel profilo dell'utente | — (amministratore con accesso ai file escluso: fuori scope) |
| **Processi locali dello stesso utente** | Connettersi alla pipe, aprire una pipe con lo stesso nome prima dell'app, leggere i file dell'utente | Senza la chiave: nessuna sessione (`not_associated` / `auth_failed`). Associazione solo con approvazione esplicita nell'app e codice di conferma. Un falso server senza chiave non supera `proof_s`: l'estensione non gli manda nulla | Un processo dello stesso utente può leggere i dati del profilo del browser (IndexedDB dell'estensione, D108/614) o la memoria dei processi: ottiene la chiave e si apre una sessione. Durante l'**associazione** la chiave viaggia in chiaro sulla pipe: un processo che si mette in mezzo (finta pipe) la vede, e il codice di conferma non lo smaschera perché vede anche i nonce (domanda 340). È lo stesso confine di R4: chi controlla la sessione Windows sbloccata ha accesso |
| **Replay e riordino** | Registrare e rimandare frame | `seq` atteso per verso; tag sul `seq`; chiavi nuove a ogni connessione (due nonce casuali); un `open` registrato fallisce con un nuovo `nonce_s` | — |
| **Messaggi ostili o enormi** | Frame giganti, JSON profondo, numeri enormi, UTF-8 rotto | Lunghezza verificata prima di allocare; JSON stretto (§2.1) con profondità limitata; limiti per campo; mai panico sui dati (test) | — |
| **Abbassamento di versione** | Togliere versioni da `hello` | La versione è nel transcript delle chiavi | Un intermediario con la chiave può tutto comunque |

Altro:

- Password e chiavi restano in buffer azzerati alla fine (`zeroize`); `Debug` non le stampa.
- `nm-host` non ha chiavi: comprometterlo equivale a un processo locale qualsiasi.
- Revoca: l'utente toglie un browser nell'app (step 5.4); da lì `open` riceve `not_associated` e l'estensione rifà l'associazione.

## 8. Lato app (per gli step 5.2–5.4)

`session::ServerSession` è una macchina a stati senza I/O: `handle(frame, store)` restituisce `Send`, `Close`, `Ended`, `AskUser` (mostrare la finestra con nome, browser e codice, poi `approve()` o `deny()`) o `Request` (rispondere con `respond(id, …)`; eventi con `event(…)`). `PairingStore` dà la chiave di un id. Se una risposta supera il limite, `respond` dà `too_large` senza consumare il numero di sequenza: l'app risponde con meno voci o con un errore. `session::ClientSession` è il client di riferimento usato nei test e da imitare nell'estensione.
