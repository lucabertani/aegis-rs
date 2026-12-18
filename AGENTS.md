# Regole operative

- Se faccio una modifica, devo testarla e non dire semplicemente "fatto" e poi non funziona.
- Prima di dichiarare completato un fix o una modifica:
  1. Compila il codice ed esegui i test automatici pertinenti (`cargo test ...`).
  2. Quando il bug riguarda comportamento reale (es. UI, focus finestre, shortcut, integrazione Windows), verifica concretamente il comportamento end-to-end (non limitarti a compilare o leggere il codice).
  3. Riporta con precisione cosa è stato eseguito, cosa ha passato e cosa non è stato possibile verificare.
