# Architetture ELF e ABI: guida di laboratorio

Il profilo ABI mostrato dal tool è un riferimento iniziale, non una deduzione certa della convenzione usata dal binario. Verificare sempre ABI, endianness, ISA, varianti ABI, compilatore e prologo/epilogo effettivi.

## Come leggere il profilo

- **Registri argomento:** registri usuali per i primi parametri, se l'ABI li passa in registri. Una lista vuota può indicare argomenti sullo stack o un'ABI non configurata.
- **Registro risultato:** registro usato comunemente per restituire un valore.
- **Stack pointer:** registro che identifica il top dello stack.
- **Link/return register:** registro di collegamento/ritorno, se presente. Su molte ISA il return address non viene messo automaticamente sullo stack dal `call`.
- **Allineamento:** requisito ABI al punto di chiamata o nel frame; non dedurre l'offset del buffer da questo numero.

## Convenzioni di riferimento

| Architettura | ABI di riferimento | Argomenti tipici | Valore di ritorno | Attenzione |
|---|---|---|---|---|
| x86 32-bit | System V i386/cdecl | Stack | EAX | Ordine e padding degli argomenti dipendono dalla convenzione |
| x86-64 | System V AMD64 | RDI, RSI, RDX, RCX, R8, R9 | RAX | Stack allineato a 16 byte in corrispondenza delle chiamate |
| ARM 32-bit | AAPCS/EABI | R0-R3 | R0 | Distinguere ARM e Thumb; LR spesso salvato dal prologo |
| AArch64 | AAPCS64 | X0-X7 | X0 | X30/LR e allineamento SP a 16 byte |
| MIPS | O32/N32/N64 | A0-A3 (O32) | V0 | Delay slot, RA, GP e ABI da determinare |
| PowerPC | System V | R3-R10 | R3 | LR può essere salvato nel frame |
| PowerPC64 | ELFv1/ELFv2 | R3-R10 | R3 | ELFv1 può usare function descriptor |
| SPARC | V8/V9 | O0-O5 | O0 | Register window, stack bias e `ret/restore` |
| SystemZ | Linux SystemZ | R2-R6 | R2 | R14 e linkage area |
| m68k | System V m68k | Stack | D0 | Return address sullo stack; frame da verificare |
| RISC-V | psABI | A0-A7 | A0 | RA salvato dal prologo; possibile estensione compressed |
| SuperH | ABI toolchain-specific | R4-R7 | R0 | PR contiene normalmente il return address |
| eBPF | Linux eBPF | R1-R5 | R0 | Bytecode verificato dal kernel, non normale stack di processo |

<!-- livello: intermedio -->
## Approfondimento intermedio: ricostruire il frame

1. Individuare il prologo della funzione e annotare ogni decremento/incremento dello stack pointer.
2. Identificare i salvataggi di LR/RA, frame pointer e registri callee-saved.
3. Individuare l'epilogo e verificare da quale slot o registro viene ripristinato il flusso di controllo.
4. Stabilire endianness e dimensione del puntatore dal file ELF, senza assumerli dal computer che esegue il tool.
5. Usare il debugger per verificare il valore effettivo del PC/LR/RA dopo il crash.

## Approfondimento avanzato: casi che rompono i template generici

- **ARM/Thumb:** gli indirizzi delle funzioni possono codificare lo stato Thumb nel bit meno significativo; un ELF può contenere entrambe le modalità.
- **MIPS:** i delay slot e il registro GP possono essere essenziali, specialmente per codice PIC.
- **PowerPC64:** prima di usare un simbolo verificare ELFv1 o ELFv2; in ELFv1 una voce di symbol table può identificare un descrittore funzione.
- **SPARC:** register window e stack bias rendono non portabile il semplice schema `padding + indirizzo funzione`.
- **RISC-V:** la dimensione istruzione può variare in presenza dell'estensione C; la struttura di frame dipende dal compilatore e dall'ottimizzazione.
- **SystemZ/SuperH:** il return address può essere conservato in un link register e salvato solo in determinati prologhi.

## Limiti del laboratorio

Il tool esegue ricognizione ELF e disassembly per le macchine esplicitamente mappate. Alcune architetture rare sono riconosciute ma senza decoder Capstone integrato. Il template ret2win multi-architettura è un harness locale che impacchetta un indirizzo rispettando word size ed endianness: non individua l'offset e non certifica che il simbolo sia un target di ritorno valido. Per eseguire un ELF non nativo occorre un emulatore user-mode appropriato e uno sysroot compatibile.
