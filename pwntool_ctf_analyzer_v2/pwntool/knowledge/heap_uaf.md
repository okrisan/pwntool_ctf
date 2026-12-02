# Superficie heap: possibile use-after-free

## In breve
Un use-after-free si verifica quando un programma continua a usare un oggetto dopo averne rilasciato la memoria. Gli import `malloc` e `free` non dimostrano che ciò accada.

## Schema concettuale
```text
allocazione A -> puntatore p
free(p)       -> memoria rilasciata
uso(p)        -> accesso a oggetto non più valido
```

## Mitigazioni
Definire ownership chiara, azzerare/inibire i riferimenti dopo il rilascio, usare RAII o astrazioni sicure, testare con AddressSanitizer e allocator hardening.

<!-- livello: intermedio -->
## Intermedio
Analizzare alias, callback, error path, concorrenza e trasferimenti di ownership.

<!-- livello: avanzato -->
## Avanzato
Il comportamento dipende dall'allocator e dal pattern di riuso; la sola presenza di chiamate heap non consente di inferire tcache/fastbin o una primitiva sfruttabile.
