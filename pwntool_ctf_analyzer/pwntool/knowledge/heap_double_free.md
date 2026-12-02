# Superficie heap: possibile double free

## In breve
Un double free avviene quando la stessa allocazione viene rilasciata più di una volta senza una nuova allocazione valida tra gli eventi. Le chiamate `malloc`/`free` non costituiscono prova.

## Schema concettuale
```text
alloca X -> free(X) -> free(X)  [errore di gestione ownership]
```

## Mitigazioni
Centralizzare il rilascio, rendere esplicita l'ownership, invalidare i riferimenti e usare strumenti di analisi dinamica in ambienti di test.

<!-- livello: intermedio -->
## Intermedio
Verificare tutti i rami di errore, i percorsi di cleanup e le condizioni in cui più riferimenti condividono la stessa allocazione.

<!-- livello: avanzato -->
## Avanzato
Le protezioni dell'allocator e i dettagli di tcache/fastbin dipendono dalla versione della libc; non sono deducibili dalla sola tabella degli import.
