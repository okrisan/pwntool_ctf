# Contesto ret2libc / ROP

## In breve
La tecnica ret2libc descrive una classe di attacchi in cui il flusso di controllo viene deviato verso codice già presente in una libreria (spesso libc), invece di eseguire byte forniti dall'utente. ROP (*Return-Oriented Programming*) è un modello più generale che concatena brevi sequenze di istruzioni già presenti nel processo.

Questa scheda è materiale didattico. Il modulo solver include un template pwntools limitato al caso CTF x86-64 non-PIE con leak di `puts`, ritorno a `main` e libc corrispondente. Non è un risolutore universale: offset, prompt, gadget, protocollo della leak e corrispondenza della libc vanno verificati.

## Diagramma concettuale

```text
Memoria del processo (schema semplificato)
+------------------------------+
| Stack                        |
| dati locali / chiamate       |
|------------------------------|
| indirizzo di ritorno         |  <- controllo del flusso
+------------------------------+
| Mappature eseguibili         |
| programma                    |
| librerie condivise (libc)    |  <- codice già presente
+------------------------------+
```

## Quando è rilevante
- Il processo è soggetto a una corruzione della memoria che può influenzare il flusso di controllo.
- NX impedisce normalmente l'esecuzione di dati collocati nello stack, ma non rende automaticamente sicuro il programma.
- ASLR/PIE rendono variabili gli indirizzi; la loro presenza modifica il modello di sicurezza.
- La disponibilità di funzioni libc importate è un dato contestuale, non una vulnerabilità.

## Mitigazioni
- Correggere la causa primaria della corruzione della memoria e validare dimensioni e ownership.
- Abilitare PIE e ASLR, NX, stack canary e RELRO completo.
- Usare compilazione hardening (ad esempio `_FORTIFY_SOURCE` dove applicabile) e sanitizzatori durante i test.
- Ridurre le primitive pericolose e adottare API con limiti espliciti.

<!-- livello: intermedio -->
## Intermedio: cosa verificare in un laboratorio
1. Confermare il punto di ingresso dei dati e il limite effettivo del buffer.
2. Verificare che l'eventuale corruzione raggiunga un dato sensibile, senza assumere che una funzione importata sia raggiungibile.
3. Annotare NX, PIE, ASLR, canary e RELRO separatamente: sono difese distinte.
4. Registrare la versione della libc del laboratorio e la corrispondenza con l'ambiente di esecuzione.

## Esempio concettuale
Un programma che copia input non validato in un buffer fisso può avere un difetto di memoria. NX può impedire l'esecuzione di codice iniettato nello stack; non elimina il difetto. L'analisi difensiva deve quindi concentrarsi sulla correzione della copia e sulla verifica delle mitigazioni.

<!-- livello: avanzato -->
## Avanzato: limiti dell'analisi statica
- L'ELF da solo non rivela la provenienza dei dati né tutte le condizioni di raggiungibilità.
- Versioni differenti di libc, linker, ABI e compilatore modificano layout e comportamento.
- Una lista di import non dimostra che una funzione venga invocata nel percorso vulnerabile.
- L'assenza di un simbolo può dipendere da stripping, linking statico o risoluzione dinamica.

## Riferimenti per lo studio
Consultare la documentazione ABI della propria architettura, la documentazione del linker/loader e le guide di hardening del compilatore. Eseguire i test soltanto in un laboratorio autorizzato e isolato.
