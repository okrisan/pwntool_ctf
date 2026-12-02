# Possibile funzione-obiettivo

## In breve
Nelle challenge didattiche può esistere una funzione che stampa una flag o attiva un percorso speciale. Un nome come `win` è soltanto un indizio: va verificato il corpo della funzione e il suo contesto.

## Schema concettuale
```text
programma
  |-- percorso ordinario
  |-- funzione speciale (nome indicativo)
```

## Mitigazioni e verifiche
Non lasciare funzioni di test nel prodotto finale; rimuovere percorsi debug e flag hardcoded; verificare simboli esportati e configurazione di build.

<!-- livello: intermedio -->
## Intermedio
Un simbolo può essere locale, non raggiungibile o eliminato/alterato dal linker. Verificare il disassemblato e i riferimenti, senza basarsi soltanto sul nome.

<!-- livello: avanzato -->
## Avanzato
Le ottimizzazioni, il stripping e la risoluzione dei simboli possono cambiare ciò che è osservabile nel file ELF.
