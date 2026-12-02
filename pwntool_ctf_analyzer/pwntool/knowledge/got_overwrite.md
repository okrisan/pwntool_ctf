# Superficie GOT / RELRO

## In breve
La Global Offset Table è coinvolta nella risoluzione di riferimenti dinamici. RELRO limita le possibilità di modifica delle aree usate per le rilocazioni dopo l'avvio.

## Schema concettuale
```text
chiamata a funzione esterna
        |
       PLT ---> GOT ---> indirizzo risolto
                  ^
          RELRO limita la scrittura
```

## Mitigazioni
Preferire RELRO completo (`-Wl,-z,relro,-z,now`) e mantenere aggiornati linker e runtime.

## Laboratorio pratico
Il template `format-write` può essere impiegato per studiare una scrittura controllata su una destinazione scelta manualmente. Non presume che la GOT sia scrivibile: con Full RELRO le entry interessate sono normalmente read-only dopo il rilocation, quindi scegliere una destinazione compatibile e verificare i mapping.

<!-- livello: intermedio -->
## Intermedio
La configurazione RELRO non dimostra che esista una scrittura arbitraria. Occorre analizzare separatamente la causa della vulnerabilità e i permessi effettivi delle pagine.

<!-- livello: avanzato -->
## Avanzato
Interpretare correttamente segmenti GNU_RELRO, tag dinamici e comportamento del loader; tenere conto di linking statico e piattaforme non ELF.
