# Possibile overflow su buffer

## In breve
Un buffer overflow si verifica quando un'operazione scrive oltre i limiti di un'area di memoria. La presenza di import come `gets` o `strcpy` è un indizio, non una prova: contano dimensioni, dati e flusso di controllo.

## Schema concettuale
```text
Memoria contigua
+-------------------+
| buffer previsto   |
+-------------------+
| dati adiacenti    | <- una scrittura fuori limite può corromperli
+-------------------+
```

## Mitigazioni
Usare API con limiti verificabili, validare le lunghezze, preferire tipi e strutture che conservino la dimensione del buffer, abilitare stack canary/NX/PIE e testare con AddressSanitizer.

<!-- livello: intermedio -->
## Intermedio
Verificare il chiamante, la dimensione allocata, la dimensione massima dell'input e ogni conversione di tipo. Non dedurre un offset dal nome della funzione.

<!-- livello: avanzato -->
## Avanzato
La raggiungibilità dipende da path condition, stato del processo, ABI e ottimizzazioni. Un report statico non sostituisce revisione del codice, fuzzing controllato e test con sanitizzatori.
