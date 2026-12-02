# Challenge CTF locali

Eseguire i comandi di compilazione da questa directory (`examples/`). Per avviare il tool, installare prima il progetto in modalità editable dalla directory principale (`pip install -e .`).

Questo esempio è volutamente vulnerabile e serve esclusivamente per esercitazioni locali.
Non esporlo in rete e non riutilizzarlo in applicazioni reali.

Compilazione su Linux x86-64:

```bash
gcc -O0 -g -fno-stack-protector -fno-pie -no-pie \
    -Wno-stringop-overflow -o ret2win ret2win.c
```

Analisi:

```bash
python -m pwntool ./ret2win --level avanzato --out report.md
```

Ricerca locale dell'offset (richiede core dump e pwntools):

```bash
ulimit -c unlimited
python -m pwntool ./ret2win --find-offset --prompt "Inserisci il payload:" \
    --generate ret2win --symbol win --exploit-out exploit.py
```

Verifica e avvio locale:

```bash
python exploit.py --debug
```

L'offset restituito è un candidato: confermarlo sempre con GDB e controllare registri,
stack e istruzione di ritorno prima di usare il template.


## Ret2libc x86-64 (leak di puts)

Questo esempio espone un gadget `pop rdi; ret` nominato e una funzione vulnerabile con buffer da 64 byte. È destinato a un laboratorio locale non-PIE senza canary.

Compilazione e identificazione della libc:

```bash
gcc -O0 -g -fno-stack-protector -fno-pie -no-pie \
    -Wno-stringop-overflow -o ret2libc ret2libc.c
ldd ./ret2libc
```

Copiare il percorso della `libc.so.6` riportato da `ldd`. Per ricavare l'offset e generare il template a due stadi:

```bash
ulimit -c unlimited
python -m pwntool ./ret2libc --find-offset --prompt "Send input:" \
    --libc /percorso/alla/libc.so.6 --generate ret2libc \
    --exploit-out exploit_ret2libc.py
python exploit_ret2libc.py --debug
```

Il template esegue in locale con la libc specificata tramite `LD_PRELOAD`. Controllare che sia la stessa libreria usata dal binario, verificare il leak e ispezionare la catena prima dell'esecuzione. Per un endpoint remoto CTF il servizio deve fornire o documentare la libc esatta; il tool non ne effettua fingerprinting automatico. Se il protocollo non restituisce la leak su una singola riga, adattare il `recvline()` nel codice generato.

## Format string

```bash
gcc -O0 -g -fno-stack-protector -fno-pie -no-pie -o format_string format_string.c
nm -n ./format_string | grep unlocked
```

Il programma è volutamente vulnerabile a `printf(input)`. Per esercitarsi:

1. individuare l'indice degli argomenti controllati con probe `%p` e debugger;
2. ottenere l'indirizzo di `unlocked` con `nm`;
3. generare uno script `format-write` con l'indice e il valore `0xcafe` (granularità `short`);
4. verificare il risultato sul challenge locale.

Esempio (sostituire indice e indirizzo con quelli misurati nella propria build):

```bash
python -m pwntool ./format_string --generate format-write --offset 6 \
  --fmt-address 0x404040 --fmt-value 0xcafe --fmt-write-size short \
  --prompt "Inserisci una stringa di formato:" --exploit-out fmt.py
python fmt.py
```

## Heap UAF / double-free

```bash
gcc -O0 -g -fno-omit-frame-pointer -o heap_lab heap_lab.c
./heap_lab
./heap_lab double-free
```

Questo esempio permette di osservare UAF e double-free in GDB e con AddressSanitizer. Non esiste un payload heap generico: il comportamento varia con glibc, tcache, dimensione del chunk e controlli dell'allocatore.

Per una build di analisi con AddressSanitizer:

```bash
gcc -O0 -g -fsanitize=address -fno-omit-frame-pointer -o heap_lab_asan heap_lab.c
./heap_lab_asan
./heap_lab_asan double-free
```


## Esempi multi-architettura

Il template ret2win usa word size ed endianness lette dall'ELF, ma richiede che offset e registro di ritorno siano stati verificati nel debugger. Per costruire challenge ARM/AArch64/MIPS/RISC-V/PPC usare una toolchain cross compiler adatta, per esempio `aarch64-linux-gnu-gcc`, `arm-linux-gnueabihf-gcc`, `mips-linux-gnu-gcc` o `riscv64-linux-gnu-gcc`. Eseguire binari non nativi con QEMU user-mode e sysroot coerente.
