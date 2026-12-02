"""Cheat sheet statica di Binary Exploitation, scritta per studenti.

I contenuti sono locali e deterministici: non vengono generati da modelli AI.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from .lab_procedures import get_procedure_steps

CHEAT_SHEET_ENTRIES: list[dict[str, Any]] = [
    {
        "title": "Da dove comincio?",
        "category": "Metodo di lavoro",
        "content": r"""# Da dove comincio?

**Obiettivo:** capire che cosa fa il programma prima di provare a modificarne il comportamento.

Pensa a una challenge come a un rompicapo: prima osservi i pezzi, poi formuli un'ipotesi e infine la controlli.

### Procedura consigliata

1. **Identifica il file.** È un ELF Linux? È a 32 o 64 bit? Qual è l'architettura? È little-endian o big-endian?
2. **Leggi le protezioni.** Controlla NX, PIE, Canary e RELRO. Sono ostacoli o indizi, non risposte automatiche.
3. **Guarda simboli e funzioni importate.** Cerca nomi interessanti come `main`, `win`, `gets`, `printf`, `malloc` e `free`.
4. **Osserva le stringhe.** Messaggi, prompt e percorsi possono suggerire come usare il programma.
5. **Formula una sola ipotesi alla volta.** Per esempio: “l'input potrebbe superare il buffer”.
6. **Verifica in locale.** Riproduci il comportamento con input controllati e usa il debugger per capire cosa è cambiato.
7. **Documenta il risultato.** Scrivi cosa hai osservato, cosa hai dedotto e cosa non hai ancora verificato.

### Le tre parole da non confondere

- **Indizio:** qualcosa che fa pensare a una vulnerabilità.
- **Vulnerabilità verificata:** hai riprodotto il comportamento anomalo.
- **Exploit verificato:** hai dimostrato che il comportamento produce l'effetto previsto nel laboratorio.

> Un detector aiuta a trovare una pista. Non può dimostrare da solo che un binario sia sfruttabile.
""",
    },
    {
        "title": "Memoria: stack e heap",
        "category": "Fondamenti",
        "content": r"""# Memoria: stack e heap

Un programma usa diverse zone di memoria. Due nomi che incontrerai spesso sono **stack** e **heap**.

### Stack: una pila di piatti

Lo stack assomiglia a una pila di piatti: l'ultimo piatto messo sopra è il primo che togli. Le funzioni lo usano per organizzare dati temporanei, informazioni di chiamata e, secondo l'architettura, dati necessari per tornare alla funzione precedente.

```text
          indirizzi più alti
        +--------------------+
        | dati della funzione|
        +--------------------+
        | variabili locali   |
        +--------------------+
        | informazioni       |
        | della chiamata     |
        +--------------------+
          indirizzi più bassi
```

### Heap: uno scaffale con spazi prenotati

L'heap è una zona in cui il programma chiede blocchi di memoria quando servono, spesso con `malloc`, e li restituisce con `free`.

```text
Heap (schema semplificato)
+----------+  +----------+  +----------+
| blocco A |  | blocco B |  | libero    |
+----------+  +----------+  +----------+
```

### Perché è importante?

- Un errore nello stack può danneggiare dati vicini o informazioni usate per il ritorno da una funzione.
- Un errore nell'heap può far usare un blocco già liberato o liberare due volte lo stesso blocco.
- La disposizione reale dipende da architettura, compilatore, versione delle librerie e momento dell'esecuzione.

**Da ricordare:** gli schemi sono didattici, non mappe esatte di ogni programma.
""",
    },
    {
        "title": "Stack overflow",
        "category": "Stack e control flow",
        "content": r"""# Stack overflow

**In parole semplici:** un programma prepara una scatola di una certa grandezza, ma riceve più dati di quanti ci stiano. I dati in più possono finire nello spazio vicino.

### Esempio concettuale

```text
Buffer previsto:  [ A A A A A A A A ]
Input troppo lungo:[ A A A A A A A A B B B B ... ]
                                      ^
                           i byte in più invadono
                           memoria vicina
```

### Procedura in un laboratorio CTF

1. Individua la funzione che legge l'input e la dimensione del buffer.
2. Prova input di lunghezza crescente sulla copia locale della challenge.
3. Se il programma si interrompe, ripeti il test in modo controllato con il debugger.
4. Su x86/x86-64 puoi usare un pattern cyclic per stimare l'offset del dato che ha raggiunto il controllo del flusso.
5. Sugli altri processori osserva il registro di programma e gli eventuali registri di ritorno (LR/RA/PR), poi verifica il layout nel debugger.
6. Controlla Canary, PIE, NX e le altre protezioni prima di scegliere la tecnica successiva.

### Attenzione

Un crash non significa automaticamente che controlli il ritorno della funzione. Potresti aver danneggiato una variabile, un puntatore o un dato usato più avanti.

**Domanda guida:** quale dato è stato sovrascritto e come lo hai dimostrato?
""",
    },
    {
        "title": "Ret2win",
        "category": "Stack e control flow",
        "content": r"""# Ret2win

**Idea:** in alcune challenge esiste già una funzione “premio”, spesso chiamata `win`, che normalmente non viene raggiunta. L'esercizio consiste nel capire se un errore nel programma permette di far arrivare l'esecuzione a quella funzione.

È come trovare una porta già presente in un edificio e capire quale percorso porta ad aprirla: non devi inventare una nuova stanza.

### Procedura di studio

1. Cerca simboli e funzioni con nomi come `win`, `print_flag` o `success`.
2. Leggi il disassembly della funzione e verifica che sia davvero il traguardo della challenge.
3. Individua la funzione che riceve l'input e studia il buffer.
4. Riproduci l'eventuale overflow in locale e misura l'offset con gli strumenti adatti all'architettura.
5. Verifica l'indirizzo della funzione: con PIE attivo l'indirizzo può cambiare a ogni avvio.
6. Considera ABI e allineamento dello stack; le regole non sono uguali per tutti i processori.
7. Prova la soluzione solo sul binario del laboratorio e conserva il log della verifica.

### Quando non basta

Se è attivo un Canary, se il flusso non è controllabile o se l'indirizzo non è stabile, il template più semplice potrebbe non funzionare. Il tool deve mostrare questi limiti, non nasconderli.
""",
    },
    {
        "title": "Ret2libc",
        "category": "Riutilizzo del codice",
        "content": r"""# Ret2libc

**Idea:** invece di mettere nuovo codice nella memoria del programma, si studia se è possibile riutilizzare funzioni che sono già presenti nelle librerie del sistema.

La “libc” è una libreria molto usata dai programmi C. Contiene funzioni comuni, per esempio quelle per stampare testo o gestire processi.

### Perché si studia?

La protezione **NX** può impedire di eseguire istruzioni in alcune zone di memoria, come lo stack. Riutilizzare codice già caricato è un approccio diverso dall'iniettare codice nuovo.

### Procedura concettuale

1. Verifica architettura, ABI, NX, PIE e Canary.
2. Controlla quali funzioni della libreria sono disponibili nel programma.
3. Capisci se la challenge permette di osservare un indirizzo della libreria (un *leak*).
4. Identifica la versione esatta della libc: indirizzi e comportamento possono cambiare tra versioni.
5. Ricostruisci la base della libreria solo quando hai un leak affidabile e riferimenti corretti.
6. Verifica registri degli argomenti, allineamento e flusso di ritorno secondo l'ABI.

### Vocabolario

- **Leak:** informazione che rivela un indirizzo o un dato che normalmente non conosceresti.
- **ASLR:** cambia gli indirizzi usati dal programma e dalle librerie.
- **Base libc:** punto di partenza della libreria nella memoria del processo.

> Un template ret2libc non può indovinare una libc corretta: la versione deve corrispondere al laboratorio.
""",
    },
    {
        "title": "ROP e gadget",
        "category": "Riutilizzo del codice",
        "content": r"""# ROP e gadget

ROP significa **Return-Oriented Programming**. Un *gadget* è un piccolo pezzo di istruzioni già presente nel programma o in una libreria, che termina con un'istruzione di trasferimento del controllo (su x86 spesso `ret`).

### Un paragone

Immagina di avere un set di mattoncini già pronti. Non costruisci un mattoncino nuovo: scegli quelli esistenti e studi come sono collegati. In ROP i “mattoncini” sono brevi sequenze di istruzioni.

### Cosa devi controllare

1. Architettura e modalità del processore: un gadget x86-64 non è un gadget ARM.
2. Indirizzi e stabilità: PIE e ASLR possono cambiare dove si trova il codice.
3. Registri: ogni ABI stabilisce dove passare gli argomenti delle funzioni.
4. Ordine della sequenza: un gadget può modificare registri o stack prima di proseguire.
5. Allineamento: alcune ABI richiedono che lo stack rispetti confini precisi.

### Attenzione

La presenza di gadget non dimostra che esista una catena valida. È necessario verificare ogni passaggio nel debugger e rispettare le regole dell'architettura.
""",
    },
    {
        "title": "Format string",
        "category": "Errori di formattazione",
        "content": r"""# Format string

Una funzione come `printf` usa una stringa di formato per decidere come mostrare i dati.

**Uso corretto:** `printf("Ciao %s", nome);`

**Uso rischioso:** `printf(nome);` quando `nome` arriva direttamente dall'utente.

Nel secondo caso il programma può interpretare i caratteri speciali inseriti dall'utente come comandi di formattazione.

### Simboli da conoscere

- `%x` e `%p` mostrano valori numerici o indirizzi.
- `%s` tratta un valore come puntatore a una stringa.
- `%n` è particolare: può scrivere in memoria il numero di caratteri stampati. È per questo che viene studiato nelle challenge format-string.

### Procedura di analisi

1. Cerca chiamate a `printf`, `fprintf` o funzioni simili.
2. Controlla se il testo controllato dall'utente è usato come formato o come semplice argomento.
3. Riproduci il caso in un programma didattico locale.
4. Verifica l'architettura, la posizione degli argomenti e l'indirizzo interessato.
5. Non dare per scontato che l'indice degli argomenti sia uguale tra architetture o compilazioni diverse.

### Come si corregge?

Usa una stringa di formato fissa, per esempio `printf("%s", nome)`, e tratta l'input come dato, non come istruzione di formattazione.
""",
    },
    {
        "title": "GOT e RELRO",
        "category": "Linking e protezioni",
        "content": r"""# GOT e RELRO

Quando un programma usa una funzione che si trova in una libreria esterna, il linker dinamico deve trovare l'indirizzo corretto.

La **GOT** (Global Offset Table) è una tabella che aiuta a tenere traccia di alcuni indirizzi usati dal programma.

### Un paragone

Pensa alla rubrica del telefono: il nome è quello della funzione, il numero è l'indirizzo a cui il programma deve saltare.

### RELRO

RELRO è una protezione che rende non modificabili alcune aree usate per il linking dinamico.

- **No RELRO:** meno protezioni sulle tabelle interessate.
- **Partial RELRO:** alcune aree sono protette, ma non tutte nello stesso modo.
- **Full RELRO:** le relocazioni vengono completate e le aree GOT interessate diventano di sola lettura.

### Cosa fare nell'analisi

1. Leggi il valore RELRO nel checksec.
2. Identifica le funzioni importate e le sezioni GOT/PLT.
3. Comprendi quando avviene il linking: all'avvio o al primo uso.
4. Non concludere che una GOT sia scrivibile solo perché esiste.

**Da ricordare:** GOT è una struttura; RELRO è una protezione che ne limita alcune modifiche.
""",
    },
    {
        "title": "Heap: use-after-free e double free",
        "category": "Heap",
        "content": r"""# Heap: use-after-free e double free

L'heap contiene blocchi di memoria richiesti dal programma mentre è in esecuzione.

### Use-after-free (UAF)

Succede quando il programma libera un blocco con `free`, ma in seguito continua a usare un puntatore che indicava quel blocco.

È come restituire un libro in biblioteca e poi continuare a usare la vecchia tessera per scriverci sopra: nel frattempo il posto potrebbe essere stato assegnato a un altro libro.

### Double free

Succede quando lo stesso blocco viene passato a `free` più di una volta senza che il programma abbia gestito correttamente il puntatore.

### Procedura di laboratorio

1. Cerca le chiamate a `malloc`, `calloc`, `realloc` e `free`.
2. Disegna quando ogni puntatore viene creato, usato e liberato.
3. Controlla se dopo `free` il puntatore viene azzerato o continua a essere usato.
4. Riproduci il caso con un programma piccolo e strumenti come AddressSanitizer o GDB.
5. Annota la versione di glibc: i controlli dell'allocatore cambiano tra versioni.

### Attenzione

Le tecniche heap dipendono molto dall'allocatore, dalla dimensione dei blocchi e dallo stato della memoria. Non esiste un payload universale valido per ogni challenge.
""",
    },
    {
        "title": "Le protezioni: NX, PIE, Canary, ASLR",
        "category": "Linking e protezioni",
        "content": r"""# Le protezioni: NX, PIE, Canary, ASLR

Le protezioni sono accorgimenti che rendono più difficile sfruttare un errore. Non sono tutte la stessa cosa.

| Nome | Spiegazione semplice |
|---|---|
| **NX** | Alcune zone di memoria possono contenere dati ma non eseguire istruzioni. |
| **PIE** | Il programma può essere caricato a indirizzi diversi. |
| **ASLR** | Il sistema varia gli indirizzi di memoria a ogni esecuzione. |
| **Canary** | Un valore di controllo aiuta a rilevare alcune sovrascritture dello stack. |
| **RELRO** | Rende protette alcune strutture usate dal linker dinamico. |
| **Fortify** | Alcune funzioni possono ricevere controlli aggiuntivi durante la compilazione. |

### Come leggerle

1. Cerca la tabella checksec nel report.
2. Per ogni protezione chiediti: quale parte del problema rende più difficile?
3. Distingui la protezione compilata nel binario dalle protezioni attive del sistema.
4. Non considerare una protezione come prova che il programma sia sicuro: può esistere comunque un bug.

### Esempio

NX non corregge un buffer overflow. Cambia però quali strategie di exploitation possono essere applicabili.
""",
    },
    {
        "title": "Architetture e ABI",
        "category": "Architetture",
        "content": r"""# Architetture e ABI

Un processore è come una macchina con un proprio insieme di istruzioni e regole. Non puoi assumere che una procedura x86-64 funzioni anche su ARM o MIPS.

**ABI** significa *Application Binary Interface*: è l'insieme di regole che permette a funzioni e programmi compilati di collaborare.

### Cosa cambia tra architetture?

- **Registri:** i piccoli contenitori interni al processore hanno nomi e ruoli diversi.
- **Argomenti:** una funzione può ricevere i parametri in registri, nello stack o in entrambi.
- **Ritorno:** il flusso può usare uno stack, un link register o altre convenzioni.
- **Endianness:** cambia l'ordine in cui i byte di un numero vengono memorizzati.
- **Istruzioni:** gadget e istruzioni di salto sono specifici dell'architettura.

### Mini-esempio di endianness

Il numero `0x12345678` può essere memorizzato così:

```text
Big-endian:    12 34 56 78
Little-endian: 78 56 34 12
```

### Procedura

1. Leggi architettura, bitness ed endianness dal report.
2. Leggi il profilo ABI della scheda “ABI multi-arch”.
3. Usa strumenti di disassembly configurati per l'architettura corretta.
4. Verifica registri e ritorni nel debugger: un nome di registro non va trasferito da un'architettura all'altra.
""",
    },
    {
        "title": "GDB: osservare il programma",
        "category": "Strumenti",
        "content": r"""# GDB: osservare il programma

GDB è un debugger: permette di fermare un programma e guardare cosa succede dentro, passo dopo passo.

### Comandi iniziali

```gdb
file ./challenge
break main
run
info registers
bt
x/16gx $sp
continue
```

- `break main`: ferma il programma all'ingresso di `main`.
- `run`: avvia il programma.
- `info registers`: mostra i registri.
- `bt`: mostra la catena delle chiamate.
- `x/...`: esamina una zona di memoria; il formato va adattato all'architettura.
- `continue`: riprende l'esecuzione.

### Metodo per non perdersi

1. Metti un breakpoint vicino al punto che vuoi capire.
2. Esegui un input piccolo e prevedibile.
3. Avanza una istruzione alla volta solo quando serve.
4. Confronta registri e memoria prima e dopo l'input.
5. Salva i comandi e le osservazioni utili.

> I nomi dei registri e i formati di `x` dipendono dall'architettura. Controlla sempre il profilo ABI.
""",
    },
    {
        "title": "Glossario rapido",
        "category": "Fondamenti",
        "content": r"""# Glossario rapido

| Parola | Significato semplice |
|---|---|
| **ELF** | Formato comune degli eseguibili e delle librerie su Linux. |
| **Binary** | Il file eseguibile già compilato. |
| **Buffer** | Spazio di memoria che contiene temporaneamente dei dati. |
| **Offset** | Distanza, misurata in byte, tra due posizioni. |
| **Crash** | Il programma si interrompe in modo inatteso. |
| **Leak** | Il programma rivela un'informazione, per esempio un indirizzo. |
| **Gadget** | Piccolo gruppo di istruzioni già presente nel codice. |
| **Libc** | Libreria C comune usata da molti programmi Linux. |
| **ASLR** | Tecnica che varia gli indirizzi in memoria. |
| **PIE** | Modalità che consente al programma di essere caricato a indirizzi variabili. |
| **ABI** | Regole che spiegano come funzioni e programmi si passano i dati. |
| **Debugger** | Strumento per osservare ed eseguire un programma passo dopo passo. |
| **Proof of Concept (PoC)** | Dimostrazione piccola e ripetibile di un comportamento. |

### Regola d'oro

Quando scrivi una conclusione, separa sempre **ciò che hai visto**, **ciò che pensi significhi** e **ciò che hai verificato**.
""",
    },
]


def get_cheatsheet_entries() -> list[dict[str, object]]:
    """Restituisce schede e procedure operative senza esporre lo stato globale."""
    entries = deepcopy(CHEAT_SHEET_ENTRIES)
    for entry in entries:
        entry["steps"] = get_procedure_steps(str(entry["title"]))
    return entries
