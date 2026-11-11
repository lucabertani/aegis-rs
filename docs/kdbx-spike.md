# Spike KDBX (step 0.7): il crate `keepass` regge lettura e scrittura?

Data: 2026-11-11. Crate: `keepass` 0.17.0 (feature `save_kdbx4`, `totp`). Codice e risultati grezzi: `spikes/kdbx/`
(`results/*.txt`), database di prova e relative password: `testdata/README.md`. Tutte le misure sono mie, su questa
macchina (Windows 11, rustc 1.99.1, build release). Non ho mai aperto ne' cercato database reali: solo file generati qui.

## 1. Verdetto in una tabella

| Requisito | Esito | In breve |
|---|---|---|
| Aprire KDBX 4 (password / key file / entrambi) | **ok** | anche KDBX 3.x e KDB; key file XML v1/v2, esadecimale, binario |
| Scrivere KDBX 4.1 | **ok, con riserva** | dietro la feature `save_kdbx4`; il README lo chiama "experimental" |
| Scrivere un file KDBX **4.0** (quello che KeePassXC produce di default) | **manca** | `save()` rifiuta tutto cio' che non e' esattamente 4.1 (`UnsupportedVersion`); si puo' forzare `config.version = KDB4(1)`, ma e' un aggiornamento silenzioso di formato |
| Compatibilita' con KeePassXC | **ok sui casi provati** | tutti i file riscritti: `keepassxc-cli` mostra output identico al file originale (voci, campi, allegati byte per byte, TOTP, tag) |
| Nessuna perdita di dati al salvataggio | **parziale** | 1 rischio reale di perdita silenziosa (allegati condivisi, par. 4.2), 1 bug sull'ordine della cronologia, elementi XML sconosciuti scartati o file illeggibile (par. 4.3) |
| Memoria a regime piccola (~11 MB aperto) | **parziale** | ~2 KiB per voce con il db in RAM: 500 voci ~1 MB, 5000 voci ~10 MB. Con db rilasciato torna a +0,2..1,3 MB sopra la base |
| Memoria in tray (~3 MB) | **ok se si fa `drop(db)`** | dopo il drop restano +0,2 / +0,3 / +1,3 MiB (50 / 500 / 5000 voci) di heap; `SetProcessWorkingSetSizeEx` porta il working set privato a ~80 KiB |
| Picco durante l'apertura | **non evitabile** | +64 MiB transitori con Argon2 a 64 MiB (e' il costo del KDF, non del crate); rientra subito |
| Allegati caricati in modo pigro | **manca** | tutto il pool binario e' in RAM dopo `open()`; 2,3 MiB di allegati = +2,3 MiB di working set |
| Igiene dei segreti | **debole** | valori protetti in chiaro nell'heap (non cifrati in RAM); copie intermedie non azzerate (misurate); issue aperta upstream #391 |
| Salvataggio atomico (tmp + rename) | **ok** | `save(&self, &mut dyn Write, DatabaseKey)` scrive su qualunque `Write` |
| Salute del crate | **discreta, instabile come API** | MIT, attivo (release 19 ott 2026), ma 0.14 -> 0.17 in 5 settimane e riscrittura del modello dati: fissare la versione esatta |

## 2. Copertura API (domanda 1)

Verificata con `kdbx-spike api` (`results/api.txt`): ogni riga scrive, salva in memoria, riapre e confronta.

| Funzione | Esito | Tipi / funzioni |
|---|---|---|
| Apertura con password, key file, entrambi | supportato | `Database::open(&mut dyn Read, DatabaseKey)`, `Database::parse(&[u8], ..)`, `DatabaseKey::new().with_password(..).with_keyfile(&mut dyn Read)`; provato anche con key file creato da KeePassXC. Hash del key file v2 non verificato (TODO nel codice) |
| Salvataggio KDBX 4 | parziale | `Database::save`; solo versione 4.1 (vedi sopra); KDBX 3 si legge ma non si scrive |
| Nuovo database | supportato | `Database::new()`, `Database::with_config(DatabaseConfig)`. Default **debole**: Argon2d con 1 MiB, 50 iterazioni: l'app deve impostare i propri parametri |
| Cambio chiave master | supportato | non c'e' una "set key": `DatabaseKey` non e' memorizzato nel `Database`, lo si passa a ogni `save()`; salvare con un'altra chiave la cambia (provato: la vecchia non apre piu') |
| Cambio KDF / cifrari | supportato | campi pubblici di `DatabaseConfig`: `kdf_config: KdfConfig::{Aes, Argon2, Argon2id}`, `outer_cipher_config` (AES256/Twofish/ChaCha20), `inner_cipher_config` (Plain/Salsa20/ChaCha20), `compression_config`. Seed, IV e master seed vengono rigenerati a ogni salvataggio. Per scrivere `KdfConfig::Argon2*` serve `argon2::Version`, non riesportato: dipendenza diretta da `rust-argon2` |
| Gruppi e voci | supportato | `root_mut()`, `GroupMut::{add_group, add_entry, move_to, remove}`, `EntryMut`, `Group`, `Entry` (modello a mappe piatte con id) |
| Campi personalizzati protetti e no | supportato | `Entry.fields: HashMap<String, Value<String>>`, `Value::{Unprotected, Protected}` |
| Tag | supportato | `Entry.tags`, `Group.tags` (Vec<String>) |
| Scadenza e tempi | supportato | `Times {creation, last_modification, last_access, expiry, location_changed, expires, usage_count}`; `NaiveDateTime` al secondo |
| Cronologia | parziale | `Entry.history: Option<History>`, `EntryMut::edit_tracking`. Ordine sbagliato dopo le modifiche (par. 4.4); `history_max_items/size` letti e scritti ma mai applicati; niente API per potare o ripristinare (`entries` e' `pub(crate)`) |
| Cestino + DeletedObjects | parziale | `Database::recycle_bin()`, `Meta::{recyclebin_enabled, recyclebin_uuid}`, `Database.deleted_objects`. Non esiste "sposta nel cestino": `track_changes().remove()` cancella davvero e registra in `deleted_objects`; il cestino va creato e popolato a mano (`move_to`) |
| Allegati | supportato, con bug | `EntryMut::add_attachment(nome, Value<Vec<u8>>)`, `iter_all_attachments`, flag protetto conservato; vedi par. 4.2 |
| Icone personalizzate | supportato | `set_icon_custom_new(Vec<u8>)`, `Icon::{BuiltIn, Custom}`, `CustomIcon` (nome, data, dati) |
| CustomData (voce/gruppo/meta) | supportato | `custom_data: HashMap<String, CustomDataItem>` su `Entry`, `Group`, `Meta`; header pubblico: `DatabaseConfig.public_custom_data: Option<VariantDictionary>` |
| AutoType | supportato | `Entry.autotype: Option<AutoType{enabled, default_sequence, data_transfer_obfuscation, associations}>`; sul gruppo `enable_autotype`, `default_autotype_sequence` |
| TOTP | parziale | `Entry::get_raw_otp_value()` (campo `otp`), `Entry::get_otp() -> TOTP`, `TOTP::{value_now, value_at, get_secret}` (feature `totp`). Solo URI `otpauth://`; i vecchi campi `TOTP Seed/Settings` e Steam non sono interpretati. La feature trascina `url` (ICU): ~50 crate in piu' nell'albero |

## 3. Misure

Ogni riga e' un processo nuovo (`results/measure-*.txt`). "Base" = processo appena avviato: 0,55 MiB di working set
privato, 0,85 MiB di commit. Valori in KiB, salvo dove indicato. Test: Argon2id 64 MiB / 2 iter / 2 thread, o AES-KDF 6 M round.

### 3.1 Memoria

| db | voci | dopo `open` (WS privato, sopra la base) | commit dopo open | picco WS sopra la base | picco commit sopra la base | dopo `drop(db)` + indice leggero | dopo drop di tutto (+HeapCompact) | dopo trim working set |
|---|---|---|---|---|---|---|---|---|
| small-argon2id | 50 | 832 (+280) | 1144 | +65 868 | +65 780 | 748 | 728 | 76 |
| small-aes | 50 | 828 (+284) | 1136 | +1024 | +368 | 744 | 716 | 76 |
| medium-argon2id | 499 (+4 allegati, 2,3 MiB) | 4604 (+4060) | 5200 | +68 272 | +68 192 | 1104 | 876 | 80 |
| medium-aes | 499 | 4624 (+4076) | 5228 | +13 740 | +14 584 | 1084 | 868 | 80 |
| large-argon2id | 5000 | 10 460 (+9912) | 10 992 | +66 228 | +66 140 | 3152 | 1852 | 72 |
| large-aes | 5000 | 10 536 (+9996) | 11 092 | +18 272 | +18 448 | 2968 | 1856 | 84 |
| small-keyfile | 50 | 820 (+280) | 1132 | +65 932 | +65 784 | 740 | 712 | 80 |

- **Costo per voce a regime** (db in RAM): ~2,0 KiB per voce "tipica" (5 campi + 2 tag + tempi + 1/10 con PIN protetto):
  5000 voci = ~10 MiB. Nel medium (con 150 istantanee di cronologia) 3,4 KiB per voce al netto degli allegati: ogni
  istantanea di cronologia e' una copia completa della voce.
- **Allegato da 2 MiB**: **resta in RAM** dopo `open()`. Svuotando i payload degli allegati (3x100 KiB + 2 MiB) il working
  set scende di 2348 KiB (`results/measure-strip.txt`). Non esiste lettura pigra: il pool binario e' letto per intero
  dal file (`INNER_HEADER_BINARY_ATTACHMENTS`) in `Vec<u8>` dentro `Database.attachments`.
- **Picco in apertura**: 64 MiB (Argon2) + copie transitorie del file: file letto per intero, payload cifrato, payload
  compresso, payload decompresso, XML copiato (`xml.to_vec()`), albero serde, poi il modello. Con AES-KDF il picco e'
  +13,7 MiB (medium) / +18,3 MiB (large) pur con file da 2,4 MiB / 358 KiB.
- **I 64 MiB di Argon2 tornano al sistema**: dopo `open`, WS privato 832 KiB e commit 1144 KiB (base 552/860). L'allocatore
  di sistema li restituisce subito (blocco grande, `VirtualAlloc` diretto): non serve alcun trucco. Il picco resta solo nel
  contatore "peak". Dopo il drop di db e indice, `HeapCompact` toglie ~0,1..1,3 MiB; `SetProcessWorkingSetSizeEx(-1,-1)` svuota
  il working set (a ~80 KiB per l'intero processo) senza toccare il commit.
- **Residuo dell'heap**: dopo `drop` di tutto, 5000 voci lasciano ~+1,3 MiB (commit +1,4 MiB) sopra la base (frammentazione).
  Quattro cicli open/drop del large non mostrano crescita illimitata (`results/measure-cycle.txt`: commit dopo drop 2,1 / 2,4 / 2,3 / 2,2 MiB, WS privato 1,7 / 2,0 / 1,5 / 1,6 MiB).
- **Indice leggero** (titolo, utente, URL per voce, copiati prima del drop): 5000 voci = ~1,3 MiB.

### 3.2 Velocita' (mediana di 3, ms; `results/speed.txt`)

| db | open totale | di cui KDF | decrypt+inflate (senza parse XML) | parse XML | save in memoria | save atomico su disco (tmp+fsync+rename) |
|---|---|---|---|---|---|---|
| small-argon2id | 60 | ~59 | 58 | ~2 | 62 | 66 |
| small-aes | 75 | ~75 | 74 | ~1 | 73 | 77 |
| medium-argon2id | 76 | ~58 | 66 | ~11 | 132 | 140 |
| medium-aes | 90 | ~71 | 81 | ~9 | 140 | 149 |
| large-argon2id | 135 | ~59 | 68 | ~67 | 153 | 150 |
| large-aes | 147 | ~73 | 79 | ~68 | 155 | 164 |

Il KDF e' misurato con un db vuoto con gli stessi parametri. I parametri del task sono molto piu' leggeri di un db
reale (tipicamente ~1 s di KDF): li' il KDF dominera' e parse+save restano sotto ~0,2 s anche a 5000 voci. Il save paga
un nuovo KDF a ogni salvataggio (il seed cambia), quindi `save` costa almeno quanto l'apertura.

## 4. Round trip (domanda 2)

Metodo: per ogni riferimento: header grezzo prima/dopo, `open` -> `save` -> `open`, confronto `Database ==`, confronto
del **XML interno decifrato** prima/dopo (valori protetti mascherati per lunghezza, tempi decodificati, elementi vuoti
ignorati), poi verifica dei file riscritti con `keepassxc-cli` 2.8.0 (`ls`, `show -s --all --show-attachments`, `show -t`,
`attachment-export`, `db-info`). Risultati completi: `results/roundtrip.txt`.

Esito: su `xc-ref-v40`, `xc-ref-aes`, `xc-ref-argon2` e sui file generati dal crate `Database ==` e' vero; per i tre
riferimenti KeePassXC l'output di `keepassxc-cli show -s --all` sul file riscritto e' **identico** a quello dell'originale
(52 e 92 righe, cronologia non visibile da CLI ma conservata nel confronto XML); l'allegato da 2 MiB e quello da 100 KiB
esportati da KeePassXC sono identici byte per byte; l'elenco voci di medium e large e' identico; TOTP produce lo stesso codice.

### 4.1 Elenco completo di cio' che cambia (osservato)

1. **Versione**: 4.0 -> rifiutato; 3.x -> rifiutato. Con la versione forzata a 4.1 il file diventa 4.1 (KeePassXC 2.8.0 scrive 4.0 di default
   e 3.1 con `db-create`). Un 3.1 passa a 4.1 e perde `Meta/HeaderHash` (previsto).
2. **Tag**: separatore `,` (KeePassXC) riscritto come `;`. KeePassXC legge entrambi (output `show` identico).
3. **Icona**: se una voce ha icona personalizzata, l'`IconID` predefinito (anche 0) non viene piu' scritto.
4. **Gruppi**: `EnableAutoType`/`EnableSearching` da `true/false` a `True/False` (solo maiuscole; KeePassXC legge).
5. **`QualityCheck`**: scritto esplicitamente su ogni voce (assente in origine = vero). Innocuo.
6. **Elementi vuoti** (`<Tags></Tags>`, `<DefaultAutoTypeSequence/>`, ecc.): omessi. Equivalente.
7. **Ordine dei campi nella voce**: non stabile. I campi sono una `HashMap`: cinque salvataggi consecutivi di una voce con 12
   campi personalizzati hanno dato 5 ordini XML diversi. Possibile riordino visibile dei campi personalizzati; file diversi byte a byte a ogni salvataggio.
8. **Header**: ordine dei campi (IV/seed) e del dizionario KDF diverso; salt/IV/master seed nuovi (voluto); parametri (round AES, memoria/iterazioni/lane Argon2, `V`) invariati; campo commento (id 1) scartato in lettura e non riscritto.
9. **Tempi**: sotto il secondo scartati (il formato non li ha).
10. **Meta**: ordine degli elementi conservato; tutti gli elementi di `Meta` presenti nei file KeePassXC provati risultano modellati.
11. **Cronologia**: conservata, ma l'ordine si rompe alle modifiche successive (par. 4.4).
12. **Back-reference degli allegati**: non ricostruite in lettura (par. 4.2).

Conservati senza differenze nei test: DeletedObjects, CustomData (voce/gruppo/meta), icone personalizzate (con nome e data),
AutoType con associazioni, colori, URL override, flag "protetto" per campo e per allegato, `MemoryProtection`, scadenze, `UsageCount`,
allegati dedup di KeePassXC (stesso binario condiviso), gruppi annidati, `PreviousParentGroup`, header pubblico (`public_custom_data`),
cifrari/KDF/compressione.

### 4.2 Perdita di dati silenziosa: allegati condivisi

`Database::open()` non ricostruisce le back-reference `Attachment.entries` (per le icone si', per gli allegati no). KeePassXC
salva un solo binario per allegati identici. Provato (`results/shared-attachment.txt`): stesso file allegato a due voci,
apertura col crate, `EntryMut::remove()` su una delle due, `save`: il binario **condiviso viene cancellato dal pool** e
la voce rimasta mostra `small.txt (0 B)`, senza alcun errore. Correttivo verificato: chiamare
`Database::remove_unused_attachments()` subito dopo `open()` (ricostruisce le reference) - dopo di che l'allegato resta (29 B).
Upstream #360 e' una variante dello stesso difetto (riferimenti pendenti dalla cronologia).

### 4.3 Elementi sconosciuti

Provato su una copia del crate con il parser XML esposto (`spikes/kdbx/extras`, `results/unknown-elements.txt`):

- Elemento sconosciuto in `KeePassFile`, `Meta`, `Root`, `Entry`, `String`, `Times`, o attributo sconosciuto su `Value`: letto senza errori e **scartato** al salvataggio.
- Elemento sconosciuto **dentro un `Group`** (prima o dopo figli): **il file non si apre piu'** (`unknown variant ... expected Group or Entry`). Non e' perdita di dati ma blocco.
- Campo di header esterno o interno con id sconosciuto: errore `InvalidEntry`, file non apribile.
Oggi KeePassXC non scrive nulla di tutto cio', ma una versione futura o un altro client (es. plugin) lo potrebbe fare.

### 4.4 Ordine della cronologia

KeePassXC scrive la cronologia dal piu' vecchio al piu' recente e il crate la conserva cosi' in lettura. `History::add_entry`
(chiamata da `edit_tracking`) inserisce in testa. Riprodotto (`results/history-order.txt`): dopo una modifica la nuova istantanea sta
in posizione 0 e le altre restano in ordine cronologico. KeePassXC pota la cronologia per posizione: dopo modifiche col crate
potrebbe eliminare le istantanee piu' recenti e tenere le vecchie (descritto nell'issue upstream #389; il comportamento lato
KeePassXC l'ho preso da li', non l'ho riprodotto). Aggirabile ricostruendo la `History` con `add_entry` in ordine inverso, poi `remove_unused_attachments()`.

## 5. Igiene dei segreti (domanda 5)

- `Value::Protected` e' `SecretBox<String>` / `SecretBox<Vec<u8>>`: **testo in chiaro nell'heap**, nascosto solo a livello di tipo (`Display` stampa `[redacted]`); viene azzerato al drop. Non c'e' cifratura in memoria, ne' `mlock`.
- `DatabaseKey` e' `ZeroizeOnDrop`; il `Database` **non conserva** la chiave composta ne' la master key. L'app ripassa la `DatabaseKey` a ogni salvataggio, quindi deve tenere password/key file da qualche parte (azzerabile).
- Sulle vie di apertura e salvataggio le copie intermedie sono `Vec<u8>` normali: elementi di chiave (sha256 della password), chiave trasformata, master key, payload decifrato, XML, chiavi dei cifrari, buffer dei valori protetti decifrati (`String::from_utf8_lossy(..).to_string()`). Upstream #391 (aperta il 2026-10-29).
- **Misura** (`results/hygiene.txt`, scansione della propria memoria privata dopo ogni fase, needle assenti dall'immagine): dopo
  `drop` di db, db riaperto e buffer del file restano **1 copia della password della voce, 2 della master password, 3-4 dell'allegato** nell'heap/stack liberati.
  Dopo `save` con db vivo la master password e' gia' presente in 1 copia fuori dal `DatabaseKey`.
- Quindi: azzeramento solo parziale. Per il requisito "nessun segreto dopo il lock" serve una patch (vedi opzioni) o accettare il residuo.

## 6. Salute del crate (domanda 6)

- Versione 0.17.0, pubblicata 2026-10-19; licenza MIT; `rust-version 1.89`; repository `sseemayer/keepass-rs`, 177 stelle, 34 contributori (2 principali), 19 commit dal 11 luglio.
- Cadenza: 0.13.0 (24 mag) -> 0.14.0 (14 set) -> 0.15.0 (21 set) -> 0.16.0 e 0.17.0 (19 ott); 155 versioni totali. Il modello dati e' stato riscritto (id, `EntryMut`/`GroupMut`, back-reference): **API instabile**, serve pin esatto.
- Scrittura KDBX 4: dietro `save_kdbx4`, README: "experimental support for KDBX4.1 writing". Cipher inner/outer, KDF e HMAC block stream implementati e provati con KeePassXC (AES/ChaCha20 e KDF AES/Argon2id interoperati; Twofish e ChaCha20 esterno provati solo contro il crate stesso).
- Issue aperte (9): #391 segreti non azzerati, #389 ordine cronologia, #373 manca il salvataggio KDBX 4.0, #360 allegati e cronologia, #336 merge perde allegati/icone, #385 sostituire `totp-lite`. Nessuna segnalazione di perdita di dati dal salvataggio "normale"; quella degli allegati condivisi (4.2) non l'ho trovata tra le issue (aperte o chiuse) cercando per parola chiave; #360 e' un difetto vicino.
- Dipendenze: 73 voci nell'albero senza `totp` (`cargo tree -e normal`), 124 con `totp` (per `url`/ICU). Per questo spike 124 totali.
- `unsafe`: nessuno nel crate (grep su `src/`); le dipendenze (cifrari, flate2, ecc.) ne usano di loro.  Upstream #360 segnala un panic su riferimenti pendenti agli allegati della cronologia.
- Binario del test, release con LTO: 1,6 MiB.

## 7. Salvataggio atomico (domanda 7)

`Database::save(&self, destination: &mut dyn std::io::Write, key: DatabaseKey)` e `Database::open(&mut dyn Read, ..)` / `parse(&[u8], ..)`.
Il crate non tocca il filesystem: l'app puo' fare tmp nella stessa cartella + `sync_all` + `rename` (provato in `speed`: 150 ms a 5000 voci). Serve davvero:
`save` scrive l'header sul `Write` prima di costruire il payload, quindi un errore a meta' puo' lasciare un file parziale in destinazione se si scrive direttamente.
Il payload (XML, compressione, cifratura, blocchi HMAC) e' costruito per intero in memoria, quindi anche il picco di save e' dell'ordine di quello di open (senza il KDF).

## 8. Opzioni

| Opzione | Pro | Contro |
|---|---|---|
| **A. Crate cosi' com'e'** | zero lavoro; interop provata con KeePassXC | tre rischi di perdita/blocco non coperti (4.2, 4.3, 4.4); salvataggio 4.0 impossibile; segreti nell'heap; API instabile |
| **B. Crate + strato di workaround nell'app** (pin esatto) | poco lavoro: forzare 4.1 esplicitamente, `remove_unused_attachments()` dopo ogni open, ricostruire la cronologia in ordine, helper cestino, applicare noi `history_max_*`, ricaricare/droppare il db per tenere il tray piccolo | non risolve segreti non azzerati, ne' gli elementi sconosciuti nei gruppi, ne' gli allegati in RAM; peak e per-voce restano quelli misurati |
| **C. Fork/vendoring con patch** (MIT) | si possono correggere alla radice: zeroize dei buffer intermedi, back-reference, ordine cronologia, `$value` tollerante, preservazione degli elementi ignoti, rimozione di `url`/`serde` pesanti, magari lettura streaming; possibilita' di proporre le patch upstream | si mantiene un fork di un crate in rapida evoluzione; ~13 k righe da conoscere; la scrittura resta "experimental" |
| **D. Strato KDBX proprio** (su RustCrypto: aes, chacha20, argon2, sha2, hmac, flate2, quick-xml) | controllo totale: parser pass-through che conserva ogni elemento sconosciuto, nessun picco da copie multiple, segreti in buffer azzerabili, allegati pigri, indice compatto senza `HashMap<String,..>` per voce | e' la parte piu' rischiosa da scrivere da zero (formato, HMAC a blocchi, XML, header, cifrari, KDBX 3 se serve); molti test di compatibilita' da costruire; settimane, non giorni |

### Cosa sceglierei

**B, passando a C solo per le patch che servono davvero** (zeroize e tolleranza agli elementi ignoti), con questa architettura: all'apertura costruire un
indice leggero (titolo/utente/URL/id, ~270 byte per voce) e **rilasciare il `Database`**; riaprirlo (o tenerlo) solo per modifica/copia
di un segreto/salvataggio. Motivo: i test mostrano che il modello in RAM costa ~2 KiB per voce (10 MiB a 5000 voci: da solo e' tutto il budget
da 11 MB) mentre rilasciarlo riporta l'heap quasi alla base; il crate legge e riscrive correttamente quello che KeePassXC produce e il
costo di riscrivere il lato scrittura e crittografia da zero (D) non e' giustificato finche' il tuo db e' di qualche centinaio di voci.
Se invece la tua banca dati e' grande (migliaia di voci o allegati da MB), o se "nessun segreto residuo dopo il lock" e'
un requisito rigido, D (o C pesante) diventa l'opzione giusta. **Non conosco la dimensione del tuo db reale** (non l'ho cercato, per la regola di sicurezza):
e' il dato che sposta la decisione.

Costo da mettere in conto per B/C: ogni riapertura rifa' il KDF (con i tuoi parametri reali: ~1 s e 64 MiB di picco), e per riaprire serve conservare password/key file (azzerabili) o richiederli di nuovo.

## 9. Cosa non ho verificato

- Nessun database con Argon2 scritto da KeePassXC dall'inizio alla fine (la CLI 2.8.0 non permette di sceglierlo): `xc-ref-argon2` parte da uno scheletro scritto dal crate e poi riscritto da KeePassXC.
- Solo `keepassxc-cli` 2.8.0; la GUI di KeePassXC, KeePass 2.x originale, KeePassDX, ecc. non sono stati provati; non ho verificato come la GUI mostra l'ordine dei campi o della cronologia dopo un salvataggio col crate.
- Twofish e ChaCha20 come cifrario esterno: provati solo crate -> crate, non contro KeePassXC.
- Il test sugli elementi XML sconosciuti gira su una copia modificata del crate (stesso codice, due funzioni pubbliche aggiunte).
- La perdita di dati per allegati condivisi e' stata riprodotta con l'API `EntryMut::remove`; non ho esplorato tutte le altre vie che consumano le back-reference.
- Memoria misurata con l'allocatore di sistema (heap Windows, `HeapAlloc`); con un altro allocatore (mimalloc ecc.) i numeri cambiano.
- Tempi misurati con KDF leggeri; nessuna misura con file di decine di MB di allegati.
- `.gitignore` ignora `*.keyx`: `testdata/spike.keyx` non verra' committato senza un'eccezione (non l'ho toccato).
