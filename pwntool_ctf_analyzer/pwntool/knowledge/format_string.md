# Possibile format string

## In breve
Una vulnerabilità di format string può presentarsi quando dati controllati dall'utente vengono interpretati come stringa di formato, anziché essere passati come semplice contenuto. L'import di `printf` o la presenza di `%` in una stringa non provano il difetto.

## Schema concettuale
```text
Sicuro:   printf("%s", testo_utente)
Rischioso: funzione_printf(testo_utente)
```

## Mitigazioni
Usare formati costanti definiti dal programma e passare i dati esterni come argomenti separati. Abilitare gli avvisi del compilatore relativi ai formati e rivedere le chiamate variadiche.

## Laboratorio pratico
Il generatore `format-write` crea uno script basato su `fmtstr_payload` quando lo studente ha già verificato indice degli argomenti, indirizzo scrivibile e valore. Il template attuale richiede ELF x86/x86-64 non-PIE; non esegue automaticamente il probing dell'offset né verifica i permessi della destinazione.

<!-- livello: intermedio -->
## Intermedio
Tracciare la provenienza del parametro `format` in ogni chiamata e considerare wrapper, logging e macro.

<!-- livello: avanzato -->
## Avanzato
La severità dipende dalla piattaforma, dalla libc, dai controlli del formato e dal contesto in cui la funzione viene invocata. Le scritture `%n` vanno analizzate rispetto a offset degli argomenti, allineamento, byte vietati, terminazione dell'input e permessi della memoria.
