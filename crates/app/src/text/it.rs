//! Italian texts.

use aegis_ui_api::{System, TextKey};

use super::{CryptoProblem, DiskChange, Leaving, Msg, StartupProblem, What};

pub(super) fn label(system: System, key: TextKey) -> &'static str {
    use TextKey::*;
    let mac = system == System::MacOs;
    match key {
        // Common
        Ok => "OK",
        Cancel => "Annulla",
        Close => "Chiudi",
        Save => "Salva",
        Delete => "Elimina",
        Restore => "Ripristina",
        Copy => "Copia",
        Type => "Digita",
        Reveal => "Mostra",
        Conceal => "Nascondi",
        Browse => "Sfoglia…",
        Add => "Aggiungi",
        Remove => "Rimuovi",
        Rename => "Rinomina",
        Edit => "Modifica",
        Apply => "Applica",
        Yes => "Sì",
        No => "No",
        Back => "Indietro",
        // Application
        AppName => "Aegis",
        AppLock => "Blocca",
        AppSaveDatabase => "Salva il database",
        AppSettings => "Impostazioni",
        AppDatabaseSettings => "Impostazioni del database",
        AppAbout => "Informazioni",
        AppQuit => "Esci",
        // Unlock screen
        UnlockTitle => "Sblocca il database",
        UnlockDatabaseFile => "File del database",
        UnlockPassword => "Password",
        UnlockKeyFile => "File chiave",
        UnlockNoKeyFile => "Nessun file chiave",
        UnlockSubmit => "Sblocca",
        UnlockWithSystem if mac => "Sblocca con Touch ID",
        UnlockWithSystem => "Sblocca con Windows",
        UnlockOpenOther => "Apri un altro database",
        UnlockCreateNew => "Nuovo database",
        UnlockBusy => "Sblocco in corso…",
        // New database
        CreateTitle => "Nuovo database",
        CreateLocation => "Posizione",
        CreatePassword => "Password",
        CreateConfirmPassword => "Ripeti la password",
        CreateKeyFileNone => "Nessun file chiave",
        CreateKeyFileExisting => "Usa un file chiave esistente",
        CreateKeyFileGenerate => "Crea un nuovo file chiave",
        CreateSubmit => "Crea",
        CreateBusy => "Creazione in corso…",
        // Encryption settings
        CryptoTitle => "Cifratura",
        CryptoCipher => "Cifrario",
        CryptoCipherAes256 => "AES-256",
        CryptoCipherTwofish => "Twofish",
        CryptoCipherChaCha20 => "ChaCha20",
        CryptoKdf => "Derivazione della chiave",
        CryptoKdfAes => "AES-KDF",
        CryptoKdfArgon2d => "Argon2d",
        CryptoKdfArgon2id => "Argon2id",
        CryptoAesRounds => "Giri",
        CryptoIterations => "Iterazioni",
        CryptoMemoryMib => "Memoria (MiB)",
        CryptoParallelism => "Parallelismo",
        CryptoCompression => "Comprimi il database",
        CryptoAdvanced => "Impostazioni avanzate",
        // Main window
        MainGroups => "Gruppi",
        MainAutomaticWidths => "Larghezze automatiche",
        MainEntries => "Voci",
        MainDetails => "Dettagli",
        MainSearchPlaceholder => "Cerca",
        MainClearSearch => "Cancella la ricerca",
        MainNoSelection => "Seleziona una voce",
        MainNoEntries => "Nessuna voce",
        MainNewEntry => "Nuova voce",
        MainEditEntry => "Modifica la voce",
        MainDeleteEntry => "Elimina la voce",
        MainMoveEntryTo => "Sposta in…",
        MainMoveEntry => "Sposta la voce",
        MainNewGroup => "Nuovo gruppo",
        MainRenameGroup => "Rinomina il gruppo",
        MainDeleteGroup => "Elimina il gruppo",
        MainEmptyRecycleBin => "Svuota il cestino",
        MainOpenUrl => "Apri l'indirizzo",
        MainCopyUrl => "Copia l'indirizzo",
        MainKeyEnter => "Invio",
        MainKeyDelete => "Canc",
        // written by `Texts::label` from the keys themselves
        MainKeyCopyUsername | MainKeyCopyPassword | MainKeyCopyTotp | MainKeyOpenUrl => "",
        MainUnsaved => "Modifiche non salvate",
        MainReadOnly => "File di sola lettura",
        MainExpired => "Scaduta",
        // Entry fields
        FieldTitle => "Titolo",
        FieldUsername => "Nome utente",
        FieldPassword => "Password",
        FieldUrl => "Indirizzo",
        FieldNotes => "Note",
        FieldTags => "Etichette",
        FieldExpiry => "Scadenza",
        FieldNeverExpires => "Non scade",
        FieldIcon => "Icona",
        FieldCustomFields => "Campi personalizzati",
        FieldOtherUrls => "Altri indirizzi",
        FieldAttachments => "Allegati",
        FieldHistory => "Cronologia",
        FieldTotp => "Password monouso",
        FieldCreated => "Creata",
        FieldModified => "Modificata",
        FieldPasskeys => "Passkey",
        FieldProtected => "Protetto",
        // Entry editor
        EditorTitleNew => "Nuova voce",
        EditorTitleEdit => "Modifica la voce",
        EditorAddField => "Aggiungi un campo",
        EditorAddUrl => "Aggiungi un indirizzo",
        EditorFieldName => "Nome",
        EditorFieldValue => "Valore",
        EditorAddAttachment => "Aggiungi un allegato",
        EditorSaveAttachment => "Salva su file…",
        EditorReplaceAttachment => "Sostituisci…",
        EditorStandardIcons => "Icone standard",
        EditorCustomIcons => "Icone personalizzate",
        EditorAddCustomIcon => "Aggiungi un'icona…",
        EditorHistoryView => "Visualizza",
        EditorHistoryRestore => "Ripristina questa versione",
        EditorHistoryDelete => "Elimina questa versione",
        EditorHistoryClear => "Elimina tutte le versioni",
        EditorViewingVersion => "Stai vedendo una versione precedente",
        // TOTP
        TotpSetUp => "Configura",
        TotpUriOrSecret => "Indirizzo otpauth:// o segreto",
        TotpSecret => "Segreto",
        TotpAlgorithm => "Algoritmo",
        TotpDigits => "Cifre",
        TotpPeriod => "Periodo (secondi)",
        TotpSteam => "Steam Guard",
        TotpRemove => "Rimuovi",
        TotpInvalid => "Password monouso non valida",
        TotpSecondsLeft => "secondi rimasti",
        TotpShowCode => "Mostra il codice",
        // Password generator
        GenTitle => "Generatore di password",
        GenLength => "Lunghezza",
        GenLowercase => "Lettere minuscole",
        GenUppercase => "Lettere maiuscole",
        GenDigits => "Cifre",
        GenSymbols => "Simboli",
        GenExcludeAmbiguous => "Escludi i caratteri che si assomigliano",
        GenEachClass => "Almeno uno per ogni tipo",
        GenRegenerate => "Generane un'altra",
        GenUse => "Usa questa password",
        GenStrength => "Robustezza",
        StrengthVeryWeak => "Molto debole",
        StrengthWeak => "Debole",
        StrengthFair => "Discreta",
        StrengthStrong => "Robusta",
        StrengthVeryStrong => "Molto robusta",
        // Quick-search popup
        QuickPlaceholder => "Cerca nelle voci",
        QuickSuggested => "Per questa finestra",
        QuickResults => "Risultati",
        QuickNoResults => "Nessun risultato",
        QuickLocked => "Il database è bloccato",
        QuickTypeUsername => "Digita il nome utente",
        QuickCopyUsername => "Copia il nome utente",
        QuickTypePassword => "Digita la password",
        QuickCopyPassword => "Copia la password",
        QuickTypeTotp => "Digita il codice monouso",
        QuickCopyTotp => "Copia il codice monouso",
        // Settings window
        SettingsTitle => "Impostazioni",
        SettingsStartAtLogin if mac => "Apri al login",
        SettingsStartAtLogin => "Avvia con Windows",
        SettingsStartMinimized => "Avvia ridotto a icona",
        SettingsCloseMinimizes => "Il pulsante di chiusura riduce a icona",
        SettingsMinimizeToTray if mac => "Riduci nella barra dei menu",
        SettingsMinimizeToTray => "Riduci nell'area di notifica",
        SettingsGlobalShortcut => "Scorciatoia globale",
        SettingsRecordShortcut => "Registra la scorciatoia",
        SettingsAutoLockMinutes => "Blocca dopo (minuti)",
        SettingsClipboardClearSeconds => "Svuota gli appunti dopo (secondi)",
        SettingsLanguage => "Lingua",
        SettingsTheme => "Tema",
        SettingsSaveAutomatically => "Salva dopo ogni modifica",
        SettingsKeyCustody => "Avvia già sbloccato",
        SettingsHelloUnlock if mac => "Sblocca con Touch ID",
        SettingsHelloUnlock => "Sblocca con Windows Hello",
        SettingsSectionStartup => "Avvio e finestra",
        SettingsSectionSecurity => "Blocco e sicurezza",
        SettingsSectionDatabase => "Database",
        SettingsSectionAppearance => "Aspetto",
        SettingsSectionBrowsers => "Browser autorizzati",
        SettingsBrowsersEmpty => "Nessun browser autorizzato.",
        SettingsBrowserColName => "Browser",
        SettingsBrowserColVersion => "Versione",
        SettingsBrowserColAdded => "Data di aggiunta",
        SettingsBrowserRemove => "Rimuovi",
        SettingsSafariExtension => "Estensione per Safari",
        SettingsSafariOpen => "Apri le impostazioni di Safari",
        SettingsRecording => "Premi la nuova scorciatoia…",
        SettingsShortcutKeyHint if mac => {
            "Usa una lettera, una cifra o un tasto con nome come Spazio, una freccia o F1, insieme a ⌘, ⌃ o ⌥."
        }
        SettingsShortcutKeyHint => {
            "Usa una lettera, una cifra o un tasto con nome come Spazio, una freccia o F1, insieme a Ctrl, Alt o al tasto Windows."
        }
        SettingsKeyCustodyHint if mac => {
            "Conserva la chiave del database che Aegis apre all'avvio, protetta dal Portachiavi del Mac, così Aegis parte già sbloccato. Chiunque usi la tua sessione del Mac può allora aprire il database."
        }
        SettingsKeyCustodyHint => {
            "Conserva la chiave del database che Aegis apre all'avvio, protetta dall'account di Windows, così Aegis parte già sbloccato. Chiunque usi la tua sessione di Windows può allora aprire il database."
        }
        SettingsHelloUnlockHint if mac => {
            "Dopo un blocco, Touch ID, Apple Watch o la password del Mac confermano lo sblocco."
        }
        SettingsHelloUnlockHint => {
            "Dopo un blocco, Windows Hello conferma lo sblocco. Funziona solo se questo PC ha Windows Hello configurato."
        }
        ThemeDark => "Scuro",
        ThemeLight => "Chiaro",
        LanguageItalian => "Italiano",
        LanguageEnglish => "English",
        // About screen
        AboutTitle => "Informazioni su Aegis",
        AboutVersion => "Versione",
        AboutFramework => "Interfaccia",
        AboutSlintNotice => {
            "L'interfaccia è costruita con Slint, usato con la licenza Slint Royalty-Free."
        }
        // Database settings
        DbTitle => "Impostazioni del database",
        DbName => "Nome",
        DbDescription => "Descrizione",
        DbDefaultUsername => "Nome utente predefinito",
        DbBrowserGroup => "Gruppo per le voci salvate dal browser",
        DbRecycleBinEnabled => "Usa il cestino",
        DbHistoryMaxItems => "Versioni conservate per voce",
        DbHistoryMaxSizeMib => "Dimensione della cronologia per voce (MiB)",
        DbUnlimited => "Illimitata",
        DbCredentials => "Chiave principale",
        DbChangePassword => "Cambia la password",
        DbRemovePassword => "Rimuovi la password",
        DbChangeKeyFile => "Cambia il file chiave",
        DbRemoveKeyFile => "Rimuovi il file chiave",
        DbEncryption => "Cifratura",
        DbFormat => "Formato",
        DbPasswordSet => "La password è impostata",
        DbPasswordNone => "Nessuna password",
        DbKeyFileSet => "Il file chiave è impostato",
        DbPasswordPending => "La nuova password sarà usata dopo \"Applica\"",
        DbKeyFilePending => "Il nuovo file chiave sarà usato dopo \"Applica\"",
        DbCredentialsLocked => {
            "Per cambiare la master password, il file chiave o le impostazioni di cifratura, blocca il database e sbloccalo con la master password."
        }
        // Passkeys
        PasskeyListTitle => "Passkey",
        PasskeyRelyingParty => "Sito",
        PasskeyUser => "Utente",
        PasskeyDelete => "Rimuovi passkey",
        PasskeyNone => "Nessuna passkey",
        PasskeyUnreadable => "Passkey incompleta",
        PasskeyPromptHint => "Invio conferma, Esc annulla",
        PasskeyPromptGroup => "Gruppo",
    }
}

fn what(w: What) -> &'static str {
    match w {
        What::Username => "Nome utente",
        What::Password => "Password",
        What::Totp => "Codice monouso",
        What::Url => "Indirizzo",
        What::Field => "Valore",
    }
}

fn leaving_verb(l: Leaving) -> &'static str {
    match l {
        Leaving::Lock => "bloccare",
        Leaving::Close => "chiudere",
        Leaving::Quit => "uscire",
    }
}

fn leaving_button(l: Leaving) -> &'static str {
    match l {
        Leaving::Lock => "blocca",
        Leaving::Close => "chiudi",
        Leaving::Quit => "esci",
    }
}

/// "e", or "ed" before a word that starts with "e" (the button of `leaving_button`).
fn and_word(l: Leaving) -> &'static str {
    if leaving_button(l).starts_with('e') {
        "ed"
    } else {
        "e"
    }
}

/// The name of a text field as the core names it (`EditError::InvalidText`), in Italian.
fn field_name(field: &str) -> &str {
    match field {
        "Title" => "titolo",
        "UserName" => "nome utente",
        "Password" => "password",
        "URL" => "indirizzo",
        "Notes" => "note",
        "TOTP" => "password monouso",
        "tag" => "etichetta",
        "attachment name" => "nome dell'allegato",
        "custom field value" => "valore del campo personalizzato",
        "database description" => "descrizione del database",
        "database name" => "nome del database",
        "default user name" => "nome utente predefinito",
        "field name" => "nome del campo",
        "group name" => "nome del gruppo",
        "icon name" => "nome dell'icona",
        "recycle bin name" => "nome del cestino",
        "root group name" => "nome del gruppo radice",
        other => other,
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

pub(super) fn msg(system: System, msg: &Msg) -> String {
    use Msg::*;
    let mac = system == System::MacOs;
    match msg {
        ChooseDatabase => "Scegli il file del database.".into(),
        ChooseNewDatabasePath => "Scegli dove creare il database.".into(),
        NeedCredentials => "Inserisci una password o scegli un file chiave.".into(),
        WrongCredentials => "La password o il file chiave non sono corretti.".into(),
        NotKeePass => "Questo file non è un database KeePass.".into(),
        UnsupportedVersion(format) => format!(
            "Il formato del database ({format}) non è supportato. Si aprono solo i file KDBX 4."
        ),
        UnsupportedContent => {
            "Il database contiene dati che questa versione non può conservare intatti, quindi non è stato aperto."
                .into()
        }
        CorruptDatabase => "Il file del database è danneggiato o incompleto.".into(),
        CorruptKeyFile => "Il file chiave è danneggiato.".into(),
        // The technical detail stays in English everywhere, so it is not appended here.
        KeyFileUnreadable(_) => "Non è stato possibile leggere il file chiave.".into(),
        KeyFileMissing => "Il file chiave non è stato trovato.".into(),
        KeyFileAccessDenied => {
            "Accesso al file chiave negato: mancano i permessi o il file è in uso da un altro programma."
                .into()
        }
        KeyFileWriteFailed(why) => {
            format!("Non è stato possibile scrivere il file chiave: {why}")
        }
        DatabaseUnreadable(why) => {
            format!("Non è stato possibile leggere il file del database: {why}")
        }
        DatabaseMissing => "Il file del database non esiste.".into(),
        PasswordsDiffer => "Le due password sono diverse.".into(),
        AlreadyExists => "In questa posizione esiste già un file.".into(),
        InvalidCrypto(problem) => match problem {
            CryptoProblem::AesRounds => "Il numero di giri non è nei limiti.".into(),
            CryptoProblem::Iterations => "Il numero di iterazioni non è nei limiti.".into(),
            CryptoProblem::Memory => "La memoria indicata non è nei limiti.".into(),
            CryptoProblem::Parallelism => "Il parallelismo non è nei limiti.".into(),
            CryptoProblem::Other => "Le impostazioni di cifratura non sono valide.".into(),
        },
        InvalidCharacters(field) => format!(
            "Il testo «{}» contiene un carattere che un file KeePass non può contenere.",
            field_name(field)
        ),
        SystemUnlockUnavailable if mac => {
            "Lo sblocco con Touch ID, Apple Watch o la password del Mac non è disponibile.".into()
        }
        SystemUnlockUnavailable => "Lo sblocco con Windows non è disponibile.".into(),
        BadGroupName => "Il nome non è valido.".into(),
        HistoryLimitOutOfRange => "Il limite della cronologia non è nei limiti.".into(),
        KeepOneCredential => {
            "La chiave principale deve avere una password o un file chiave.".into()
        }
        Internal(why) => format!("Problema imprevisto: {why}"),

        AutoLockRange => "Inserisci un numero di minuti da 1 a 999.".into(),
        ClipboardRange => "Inserisci un numero di secondi da 5 a 999.".into(),
        ShortcutNeedsModifier if mac => "La scorciatoia deve includere ⌘, ⌃ o ⌥.".into(),
        ShortcutNeedsModifier => {
            "La scorciatoia deve includere Ctrl, Alt o il tasto Windows.".into()
        }
        SettingsNotSaved(why) => format!(
            "Non è stato possibile salvare le impostazioni: {why}. Restano in vigore fino alla chiusura di Aegis."
        ),

        Saved => "Database salvato.".into(),
        NothingToSave => "Non ci sono modifiche da salvare.".into(),
        Reloaded => "Il database è stato riletto dal file.".into(),
        ReloadedExternal => {
            "Il file è stato modificato da un altro programma: il database è stato ricaricato.".into()
        }
        ReloadFailed(why) => format!(
            "Il file è stato modificato da un altro programma ma non è stato possibile ricaricarlo; il database aperto è rimasto com'era. {}",
            self::msg(system, why)
        ),
        FileUnchanged => "Il file su disco non è cambiato.".into(),
        Copied(w, seconds) => {
            let (done, cleared) = if *w == What::Password {
                ("copiata", "cancellata")
            } else {
                ("copiato", "cancellato")
            };
            format!("{} {done}, verrà {cleared} tra {seconds} s.", what(*w))
        }
        Typed(w) => {
            let done = if *w == What::Password { "digitata" } else { "digitato" };
            format!("{} {done}.", what(*w))
        }
        ClipboardCleared => "Appunti svuotati.".into(),
        DeliverFailed(why) => format!("Non è stato possibile inviarlo: {why}"),
        NoTotp => "Questa voce non ha una password monouso utilizzabile.".into(),
        MovedToBin => "Spostato nel cestino.".into(),
        NothingToDeliver => "Non c'è nulla da copiare o digitare.".into(),
        UrlSchemeRefused => "Vengono aperti solo indirizzi http e https.".into(),
        SettingsApplied => "Impostazioni applicate.".into(),
        DeletedForGood => "Eliminato.".into(),
        Restored => "Ripristinato.".into(),
        BinEmptied(entries, groups) => format!(
            "Cestino svuotato ({}, {}).",
            plural(*entries, "voce", "voci"),
            plural(*groups, "gruppo", "gruppi")
        ),
        DatabaseCreated => "Database creato.".into(),
        LockedUnsaved => {
            "Bloccato. Le modifiche che non è stato possibile salvare sono andate perse.".into()
        }
        Refused(_) => "La modifica è stata rifiutata.".into(),
        RootGroupFixed => "Il gruppo radice non si può spostare né eliminare.".into(),
        MoveIntoItself => "Un gruppo non si può spostare dentro sé stesso.".into(),
        NotInRecycleBin => "L'elemento non è nel cestino.".into(),
        Gone => "L'elemento non esiste più.".into(),
        Reloading => "Rilettura del database…".into(),

        FieldNameEmpty => "Il campo ha bisogno di un nome.".into(),
        FieldNameDuplicate => "Esiste già un campo con questo nome.".into(),
        FieldNameStandard => "Questo è il nome di un campo standard.".into(),
        FieldNameTotp => {
            "Questo nome appartiene alla password monouso, che ha una sezione propria.".into()
        }
        TagEmpty => "Un'etichetta non può essere vuota.".into(),
        TagSeparator => {
            "Un'etichetta non può contenere virgole, punti e virgola o tabulazioni.".into()
        }
        ExpiryInvalid => "Questa data non esiste.".into(),
        IconNotPng => "L'icona deve essere un'immagine PNG.".into(),
        IconTooLarge => "L'icona supera i 256 KB.".into(),
        AttachmentNameEmpty => "L'allegato ha bisogno di un nome.".into(),
        AttachmentNameInvalid => {
            "Il nome non può contenere / o \\ né caratteri di controllo.".into()
        }
        AttachmentNameDuplicate => "Esiste già un allegato con questo nome.".into(),
        AttachmentTooLarge => "Il file è troppo grande per essere allegato.".into(),
        FileReadFailed(why) => format!("Non è stato possibile leggere il file: {why}"),
        FileWriteFailed(why) => format!("Non è stato possibile scrivere il file: {why}"),
        TotpInvalid(why) => format!("Questa configurazione della password monouso non è valida: {why}"),
        TotpNoSecret => "Imposta prima il segreto.".into(),
        GeneratorNoClass => "Scegli almeno un tipo di carattere.".into(),
        GeneratorZeroLength => "La lunghezza deve essere almeno 1.".into(),
        GeneratorTooShort => "La lunghezza è minore del numero di tipi di carattere.".into(),
        GeneratorRandomFailed => "Il sistema non ha fornito numeri casuali.".into(),
        EntryGone => "La voce non esiste più.".into(),
        DraftOutdated => "La voce è stata modificata nel frattempo.".into(),

        DeleteForeverTitle => "Elimina definitivamente".into(),
        DeleteEntryForeverText(title) => {
            format!("«{title}» verrà eliminata definitivamente. L'operazione non si può annullare.")
        }
        DeleteGroupForeverText(name, entries) => format!(
            "Il gruppo «{name}» e tutto ciò che contiene ({}) verranno eliminati definitivamente. L'operazione non si può annullare.",
            plural(*entries, "voce", "voci")
        ),
        EmptyBinTitle => "Svuota il cestino".into(),
        EmptyBinText(entries, groups) => format!(
            "{} e {} verranno eliminati definitivamente. L'operazione non si può annullare.",
            plural(*entries, "voce", "voci"),
            plural(*groups, "gruppo", "gruppi")
        ),
        DeleteVersionTitle => "Elimina questa versione".into(),
        DeleteVersionText(date) => {
            format!("La versione del {date} verrà eliminata dalla cronologia.")
        }
        RestoreVersionTitle => "Ripristina questa versione".into(),
        RestoreVersionText(date, dirty) => {
            let mut text = format!(
                "La voce tornerà alla versione del {date}. Lo stato attuale resta nella cronologia."
            );
            if *dirty {
                text.push_str(" Le modifiche nell'editor andranno perse.");
            }
            text
        }
        ClearHistoryTitle => "Elimina tutte le versioni".into(),
        ClearHistoryText(count) => {
            let (verb, done) = if *count == 1 {
                ("verrà", "eliminata")
            } else {
                ("verranno", "eliminate")
            };
            format!("{} {verb} {done} dalla cronologia.", plural(*count, "versione", "versioni"))
        }
        DeleteIconTitle => "Elimina questa icona".into(),
        DeleteIconText(uses) => {
            let back = if *uses == 1 { "tornerà" } else { "torneranno" };
            format!(
                "L'icona verrà tolta dal database e {} {back} all'icona standard.",
                plural(*uses, "elemento", "elementi")
            )
        }
        DiscardDraftTitle => "Scarta le modifiche".into(),
        DiscardDraftText => "La voce ha modifiche non salvate. Vuoi scartarle?".into(),
        UnsavedTitle => "Modifiche non salvate".into(),
        UnsavedText(l) => format!(
            "Il database ha modifiche non salvate. Vuoi salvarle prima di {}?",
            leaving_verb(*l)
        ),
        FileChangedTitle => "Il file è stato modificato".into(),
        FileChangedText(change) => {
            let what = match change {
                DiskChange::Changed => "Il file del database è stato modificato da un altro programma.",
                DiskChange::Missing => "Il file del database è stato eliminato o spostato.",
                DiskChange::Unreadable => "Al momento non è possibile controllare il file del database.",
            };
            format!("{what} Hai anche modifiche non salvate. Cosa si deve fare?")
        }
        ReadOnlyTitle => "Il file è di sola lettura".into(),
        ReadOnlyText => {
            "Il file del database è di sola lettura, quindi non si può salvare. Rendilo scrivibile o salva una copia altrove."
                .into()
        }
        FileLockedTitle => "Il file è in uso".into(),
        FileLockedText(tries) => format!(
            "Un altro programma sta usando il file del database ({tries} tentativi). Chiudilo e riprova."
        ),
        SaveFailedTitle => "Il database non è stato salvato".into(),
        SaveFailedText => {
            "Non è stato possibile salvare il database. Le modifiche sono ancora in memoria.".into()
        }
        OpenFailedTitle => "Non è stato possibile aprire il database".into(),

        ButtonKeepEditing => "Continua a modificare".into(),
        ButtonDiscard => "Scarta".into(),
        ButtonSaveAnd(l) => format!("Salva {} {}", and_word(*l), leaving_button(*l)),
        ButtonDiscardAnd(l) => format!("Scarta {} {}", and_word(*l), leaving_button(*l)),
        ButtonOverwrite => "Sovrascrivi il file".into(),
        ButtonReloadDiscard => "Rileggi e perdi le mie modifiche".into(),
        ButtonRetry => "Riprova".into(),
        ButtonDeleteForever => "Elimina".into(),
        ButtonEmpty => "Svuota".into(),
        ButtonRestoreVersion => "Ripristina".into(),

        AboutTagline => "Un gestore personale di password per database KeePass.".into(),
        UnknownTime => "ora sconosciuta".into(),
        TrayOpen => "Apri Aegis".into(),
        TrayLock => "Blocca".into(),
        TrayQuit => "Esci".into(),
        TrayTooltipNoDatabase => "Aegis — nessun database".into(),
        TrayTooltipLocked => "Aegis — bloccato".into(),
        TrayTooltipUnlocked => "Aegis — sbloccato".into(),
        // The technical detail stays in English everywhere, so it is not appended here.
        AutostartFailed(_) if mac => {
            "L'impostazione «Apri al login» non è stata modificata. Se l'hai disattivata in Impostazioni di Sistema > Generali > Elementi login ed estensioni, riattivala lì.".into()
        }
        AutostartFailed(_) => {
            "L'impostazione «Avvia con Windows» non è stata modificata.".into()
        }
        ShortcutInUse if mac => {
            "La scorciatoia globale è già in uso da macOS o da un altro programma.".into()
        }
        ShortcutInUse => "La scorciatoia globale è già in uso da un altro programma.".into(),
        ShortcutFailed(_) => "La scorciatoia globale non è stata registrata.".into(),
        TypeNoTarget => {
            "Non c'è una finestra in cui digitare: la finestra di destinazione non è più in primo piano."
                .into()
        }
        TypeKeysHeld if mac => {
            "Digitazione annullata: rilascia i tasti ⌘, ⌃, ⌥ e ⇧ e riprova.".into()
        }
        TypeKeysHeld => {
            "Digitazione annullata: rilascia i tasti Ctrl, Shift, Alt e Win e riprova.".into()
        }
        TypePermissionTitle => "Per digitare serve il tuo permesso".into(),
        TypePermissionText => "macOS lascia digitare Aegis negli altri programmi solo se glielo permetti. Apri Impostazioni di Sistema, premi + sotto l'elenco e scegli Aegis: puoi limitarlo alle sole app che vuoi. Poi ripeti la digitazione.".into(),
        ButtonOpenSystemSettings => "Apri Impostazioni di Sistema".into(),
        TypeTargetElevated if mac => {
            "macOS non consente ad Aegis di digitare in questa finestra. Consentilo in Impostazioni di Sistema > Privacy e sicurezza > Ignora protezioni di sistema e app, poi riprova.".into()
        }
        TypeTargetElevated => {
            "Non è possibile digitare in una finestra avviata come amministratore.".into()
        }
        CustodyNeedsMasterPassword => {
            "Per cambiare la master password, il file chiave o le impostazioni di cifratura, blocca il database e sbloccalo con la master password."
                .into()
        }
        CustodyKeyFileWarning if mac => {
            "Avvio già sbloccato attivo. Questo database usa un file chiave: all'avvio si aprirà anche senza il file chiave, per chiunque usi il tuo account del Mac."
                .into()
        }
        CustodyKeyFileWarning => {
            "Avvio già sbloccato attivo. Questo database usa un file chiave: all'avvio si aprirà anche senza il file chiave, per chiunque usi il tuo account Windows."
                .into()
        }
        CustodyReloadNeedsPassword => {
            "Il database è stato modificato da un altro programma. Inserisci la master password per riaprirlo."
                .into()
        }
        // The technical detail stays in English everywhere, so it is not appended here.
        CustodyNotDeleted(_) => {
            "Non è stato possibile eliminare la chiave conservata per l'avvio già sbloccato.".into()
        }
        HelloPrompt if mac => "sbloccare il database".into(),
        HelloPrompt => "Sblocca il database di Aegis".into(),
        HelloFailed if mac => {
            "Touch ID, Apple Watch o la password del Mac non hanno dato la conferma. Riprova o inserisci la master password."
                .into()
        }
        HelloFailed => "Windows Hello non ha dato la conferma. Riprova o inserisci la master password.".into(),
        HelloUnavailable if mac => {
            "Touch ID, Apple Watch o la password del Mac non sono disponibili. Inserisci la master password."
                .into()
        }
        HelloUnavailable => "Windows Hello non è disponibile. Inserisci la master password.".into(),
        PickOpenDatabaseTitle => "Apri database".into(),
        PickNewDatabaseTitle => "Crea database".into(),
        PickKeyFileTitle => "Scegli il file chiave".into(),
        PickNewKeyFileTitle => "Salva il nuovo file chiave".into(),
        PickAttachmentTitle => "Aggiungi allegato".into(),
        PickSaveAttachmentTitle => "Salva allegato".into(),
        PickIconTitle => "Scegli un'icona".into(),
        FilterDatabase => "Database KeePass (*.kdbx)".into(),
        FilterKeyFile => "File chiave (*.keyx, *.key)".into(),
        FilterPng => "Immagini PNG (*.png)".into(),
        FilterAllFiles => "Tutti i file (*.*)".into(),
        IconFontMissing if mac => {
            "Il carattere delle icone di Aegis non è stato caricato: alcune icone possono mancare o comparire come testo. Tutto funziona comunque."
                .into()
        }
        IconFontMissing => "Il carattere delle icone \"Segoe Fluent Icons\" non è installato su questo computer: alcune icone possono mancare o comparire come testo. Tutto funziona comunque.".into(),
        TemporaryCopy => "macOS sta eseguendo una copia temporanea di Aegis, che i browser non possono trovare. Esci da Aegis, spostalo nella cartella Applicazioni e aprilo da lì.".into(),
        SafariChecking => "Chiedo a Safari…".into(),
        SafariOn => "Attiva. Safari vuole anche che tu consenta i siti, uno per uno o tutti insieme: si fa nelle sue impostazioni, oppure cliccando l'icona di Aegis in Safari.".into(),
        SafariOff => "Spenta. Metti la spunta su Aegis nell'elenco delle estensioni, nelle impostazioni di Safari, poi torna qui.".into(),
        SafariUnknown => "Safari non la conosce ancora. Assicurati che Aegis sia in Applicazioni, poi torna qui.".into(),
        SafariSettingsNotOpened => "Le impostazioni di Safari non si sono aperte. In Safari scegli Safari > Impostazioni > Estensioni.".into(),
        PasskeyRemoveTitle => "Rimuovi la passkey".into(),
        PasskeyRemoveText(site, user) => {
            let who = if user.is_empty() {
                site.clone()
            } else {
                format!("{site} ({user})")
            };
            format!(
                "La passkey di {who} verrà rimossa da questa voce. La voce resta. Non potrai più accedere con questa passkey, a meno di crearla di nuovo sul sito."
            )
        }
        ButtonRemovePasskey => "Rimuovi".into(),
        PasskeyRemoved => "Passkey rimossa.".into(),
        MoveEntryTitle => "Sposta la voce".into(),
        MoveEntryText(title) => format!("Scegli il gruppo in cui spostare «{title}»."),
        NoGroupToMoveTo => "Non c'è un altro gruppo in cui spostare la voce.".into(),
        DeleteToBinTitle => "Sposta nel cestino".into(),
        DeleteEntryToBinText(title) => {
            format!("«{title}» verrà spostata nel cestino. Da lì potrai ripristinarla.")
        }
        DeleteGroupToBinText(name, entries) => format!(
            "Il gruppo «{name}» e tutto ciò che contiene ({}) verranno spostati nel cestino. Da lì potrai ripristinarli.",
            plural(*entries, "voce", "voci")
        ),
        RemoveFieldTitle => "Rimuovi il campo".into(),
        RemoveFieldText(name) => {
            format!("Il campo «{name}» e il suo valore verranno rimossi da questa voce.")
        }
        RemoveOtherUrlTitle => "Rimuovi l'indirizzo".into(),
        RemoveOtherUrlText(url) => {
            format!("L'indirizzo «{url}» verrà rimosso da questa voce.")
        }
        RemoveAttachmentTitle => "Rimuovi l'allegato".into(),
        RemoveAttachmentText(name) => {
            format!("L'allegato «{name}» verrà rimosso da questa voce.")
        }
        RemoveTagTitle => "Rimuovi l'etichetta".into(),
        RemoveTagText(tag) => format!("L'etichetta «{tag}» verrà rimossa da questa voce."),
        RemoveTotpTitle => "Rimuovi la password monouso".into(),
        RemoveTotpText => {
            "La password monouso di questa voce verrà rimossa. I suoi codici non verranno più generati.".into()
        }
        RemoveMasterPasswordTitle => "Rimuovi la password".into(),
        RemoveMasterPasswordText => {
            "La password principale verrà rimossa dal database, che si aprirà solo con il file chiave. La modifica si applica quando premi Applica.".into()
        }
        RemoveMasterKeyFileTitle => "Rimuovi il file chiave".into(),
        RemoveMasterKeyFileText => {
            "Il file chiave verrà rimosso dal database, che si aprirà solo con la password. La modifica si applica quando premi Applica.".into()
        }
        TrayReopenFailed if mac => {
            "Non è stato possibile riaprire il database tornando dalla barra dei menu, quindi è stato bloccato. Inserisci la master password.".into()
        }
        TrayReopenFailed => {
            "Non è stato possibile riaprire il database all'uscita dalla tray ed è stato bloccato. Inserisci la master password.".into()
        }
        StartupTitle => "Aegis non è partito".into(),
        Startup(problem) => match problem {
            StartupProblem::BadArguments(why) => {
                format!("La riga di comando non è valida: {why}.\n\nUso: aegis [--data-dir <cartella>]")
            }
            StartupProblem::NoSettingsFolder if mac => {
                "macOS non indica dove tenere le impostazioni del programma. Scegli una cartella con --data-dir <cartella>."
                    .into()
            }
            StartupProblem::NoSettingsFolder => {
                "Windows non indica dove tenere le impostazioni del programma. Scegli una cartella con --data-dir <cartella>."
                    .into()
            }
            StartupProblem::Gui(why) => {
                format!("Il sistema delle finestre non è partito: {why}")
            }
            StartupProblem::Service(why) if mac => {
                format!("Un servizio di macOS di cui il programma ha bisogno non è partito: {why}")
            }
            StartupProblem::Service(why) => {
                format!("Un servizio di Windows di cui il programma ha bisogno non è partito: {why}")
            }
        },
        Browser(msg) => super::browser::it(msg),
        SessionEventsUnavailable if mac => {
            "Aegis non riceve da macOS gli avvisi di blocco schermo e sospensione: non si bloccherà da solo in quei casi. Il blocco per inattività funziona comunque."
                .into()
        }
        SessionEventsUnavailable => "Aegis non riceve da Windows gli avvisi di blocco schermo e sospensione: non si bloccherà da solo in quei casi. Il blocco per inattività funziona comunque.".into(),
    }
}
