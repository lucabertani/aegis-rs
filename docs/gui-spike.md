# Confronto prototipi GUI (step 0.4–0.5)

Data: 2026-11-11. Tutti i numeri sono **misurati su questa macchina** con `tools/memcheck`
(Windows 11, schermo al 150%, build release con LTO). La stessa schermata per tutti: `spikes/SPEC.md`.
Metrica ufficiale: working set privato = colonna "Memoria" di Gestione attività.

Limiti: finestra aperta ≤ 21,1 MB · in tray ≤ 5 MB.

## Numeri

| Candidato | RAM aperta (peggiore) | RAM in tray | Allocata aperta / tray | Avvio | Riapertura dalla tray | Eseguibile | Limiti rispettati |
|---|---|---|---|---|---|---|---|
| **Slint 1.18.1 — renderer software** | 11,0 MB | 2,8 MB | 11,6 / 3,5 MB | 39–51 ms | 25–29 ms | 8,7 MB | sì / sì |
| **Slint 1.18.1 — Skia su CPU** | 13,2 MB | 4,9 MB | 14,1 / 5,9 MB | 46–76 ms | 23–75 ms | 16,2 MB | sì / sì (al limite) |
| **iced 0.14 — tiny-skia (CPU)** | 15,1 MB | 4,2–4,3 MB | 16,4 / 5,9 MB | 67–72 ms | 42–47 ms | 3,0 MB | sì / sì |
| Slint 1.18.1 — FemtoVG (GPU, controllo) | 33,0 MB | 17,7 MB | 52,3 / 31,2 MB | ~210 ms | 113–135 ms | 8,5 MB | no / no |
| **GPUI 0.2.2 ufficiale + gpui-component 0.5.1** | 89–103 MB | 191–205 MB | 105–118 / 208–222 MB | 229–255 ms | 50–105 ms | 9,7 MB | no / no |

Note sulle misure:

- "RAM in tray" è **senza** svuotamento forzato del working set. Con lo svuotamento tutti scendono
  a 0,5–0,8 MB sulla metrica ufficiale, GPUI compreso, ma la memoria allocata non cambia: per GPUI
  restano 221 MB allocati.
- Slint software e iced sono stati rimisurati dall'orchestratore dopo i subagent: stessi valori.
- I tempi di avvio a freddo (primo lancio dopo la compilazione) sono più alti: iced 252 ms,
  Slint FemtoVG 637 ms, GPUI 330 ms.
- KeePassXC, per riferimento: 21,1 MB a finestra aperta e 2,6 MB in un'altra rilevazione, con
  ~93 MB allocati. Non è stato rimisurato col protocollo completo: tutti i candidati CPU stanno
  comunque sotto i 20 MB dell'obiettivo iniziale, quindi il confronto non cambierebbe l'esito.

## GPUI: cosa è stato misurato davvero

Il prototipo usa il GPUI **pubblicato da Zed** su crates.io (0.2.2, fermo a ottobre 2025) con
gpui-component 0.5.1, l'ultima versione compatibile. È l'unica combinazione di provenienza certa.

- Le versioni recenti di gpui-component (0.6 → 0.9.1, ora "GPUI Kit") richiedono `gpui-pre`, uno
  snapshot del codice di Zed ripubblicato dal manutentore di gpui-component (Longbridge), non da Zed.
  **Non è stato provato.** I 19–25 MB citati nella ricerca si riferiscono a quella generazione.
- Con la 0.2.2 la memoria non viene restituita chiudendo la finestra, e per restare vivo senza
  finestre il processo ha bisogno di una finestra nascosta che costa quanto la prima: da qui il
  raddoppio in tray.
- Sulla macchina ci sono due GPU (NVIDIA RTX 4070 + Intel Arc): due esecuzioni identiche differiscono
  di ~13 MB.

## Grafica

Screenshot (stessa schermata, tema scuro):

- `spikes/gui-slint/dist/gui-slint-software.png` (anche `-skia-software` e `-femtovg`)
- `spikes/gui-iced/dist/gui-iced.png`
- `spikes/gui-gpui/dist/gui-gpui.png`

Su questa schermata i tre risultati sono molto vicini: testo nitido, angoli arrotondati puliti, icone
chiare. Le differenze stanno in ciò che il prototipo non usa:

| | Slint software | Slint Skia CPU | iced tiny-skia | GPUI |
|---|---|---|---|---|
| Ombre | no | sì | sì | sì |
| Icone vettoriali (SVG) | solo con una feature aggiuntiva | sì | sì, con dipendenza aggiuntiva | sì |
| Componenti pronti | buoni; **manca l'albero** | idem | pochi; **mancano albero e lista virtuale** | i più ricchi (albero, tabella, input con occhio) |
| Screen reader | sì (AccessKit, non compilato nel prototipo) | sì | **no** | dichiarato solo nelle versioni recenti |
| Testo non occidentale | da verificare | sì | sì | sì |

## Sviluppo

| | Slint | iced | GPUI |
|---|---|---|---|
| Come si scrive la UI | linguaggio dedicato `.slint` + Rust | Rust puro, stile Elm | Rust puro, modello a entità |
| Stabilità dell'API | alta (1.x, rilasci ogni ~2 mesi) | media ("sperimentale", ultima versione dic. 2025) | bassa (rotture frequenti) |
| Compilazione release | 1,5 min (software) – 3,5 min (Skia) | ~45 s | 6,5 min a freddo |
| Tray | integrata nel framework | fatta a mano con Win32 | fatta a mano con Win32 |
| Licenza | GPL-3.0, oppure gratuita con schermata "About Slint" obbligatoria | MIT | Apache-2.0 |

## Non verificato

- Clic reale sull'icona in tray in tutti e tre i prototipi: il ripristino è stato provato solo col
  timer automatico (era vietato simulare input sulla macchina dell'utente).
- Tasti freccia, hover, pulsante mostra/nascondi password: implementati ma non provati a mano.
- Fluidità dello scorrimento: memcheck invia lo scorrimento e la memoria resta piatta, ma nessuno ha
  misurato i tempi per fotogramma.
- Comportamento su macOS di tutti i candidati.
- Nei prototipi mancano db reale, indice di ricerca e server per il browser: nell'app vera si
  aggiungono alcuni MB, soprattutto in tray.

## Come riprodurre

```
cargo build --release -p memcheck
target\release\memcheck.exe run <percorso exe> --label <nome> --header
```

Con `AEGIS_SPIKE_TRIM=1` nell'ambiente il prototipo svuota il working set quando va in tray.
