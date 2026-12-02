# Pwntool CTF Lab — versione 1.5.1

Laboratorio Python per **ricognizione ELF, studio delle vulnerabilità e Binary Exploitation didattico** su challenge CTF intenzionalmente vulnerabili. CLI e GUI condividono il core; nessun servizio AI/LLM è richiesto.

Il progetto distingue esplicitamente tra:

1. **Indizio statico**: import, simboli, stringhe e mitigazioni suggeriscono una superficie interessante.
2. **Prerequisiti verificati**: architettura, simboli, libc e protezioni sono sufficienti per un template specifico.
3. **Exploit generato**: viene prodotto uno script pwntools commentato e modificabile.
4. **Exploit verificato**: deve essere confermato dall'utente nella challenge locale o nel servizio CTF autorizzato.

Una confidenza del detector non è una probabilità né una prova di sfruttabilità.

## 1. Funzionalità

### Ricognizione e triage

- Parsing ELF tramite pyelftools: architettura, bitness, endianness, tipo, interprete, simboli e import.
- Catalogo ABI multi-architettura: registri argomento/risultato, stack pointer, link register, allineamento e note sul ritorno.
- Checksec essenziale: NX, PIE, RELRO, canary e import Fortify.
- Estrazione di stringhe e anteprima disassembly tramite Capstone, con mapping per x86, x86-64, ARM/Thumb, AArch64, MIPS, PowerPC, SPARC, SystemZ, m68k, RISC-V, SuperH ed eBPF. La disponibilità effettiva dipende dalla build Capstone installata.
- Detector euristici per stack overflow, format string, ret2win, contesto ret2libc/ROP, superficie GOT, UAF e double free.
- Knowledge base Markdown locale con contenuti base/intermedio/avanzato.
- **Cheat Sheet operativo**: per 13 argomenti propone teoria semplice, procedure numerate, comandi copiabili e azioni Automatico/Guidato/Manuale. Può invocare il core, lanciare strumenti statici in allowlist, cercare offset localmente con conferma e aprire l’Exploit Lab sulla tecnica scelta.

### Laboratorio di exploitation incluso

- **Ret2win x86/x86-64**: genera uno script pwntools specifico per la famiglia x86. Supporta target non-PIE e PIE con base runtime fornita dall'utente, prompt configurabile e gadget `ret` opzionale per allineamento stack amd64.
- **Ret2win multi-architettura**: per ARM/Thumb, AArch64, MIPS, PowerPC, SPARC, SystemZ, m68k, RISC-V e SuperH genera un harness locale che usa word size ed endianness del file ELF. L'offset deve essere misurato manualmente; bisogna verificare nel disassembly il salvataggio/ripristino di LR/RA/PR, delay slot, register window, PIC/GP e possibili function descriptor. Il template è locale e non supporta target remoti.
- **Esecuzione ELF non nativi**: il template multi-architettura accetta `--qemu` e `--sysroot` per QEMU user-mode. QEMU, sysroot, loader e librerie target devono essere installati e coerenti con il binario.
- **Ricerca locale dell'offset**: usa pattern `cyclic` di pwntools e core dump per stimare l'offset del return address su x86/x86-64. Avvia il binario selezionato esclusivamente in locale; richiede un crash raggiungibile e core dump disponibili. Sugli altri ISA lo studente legge PC/LR/RA/PR nel debugger e misura/verifica manualmente l'offset.
- **Ricerca simbolica opzionale**: con angr/claripy cerca stdin che raggiunga il simbolo obiettivo, includendo stati con instruction pointer simbolico.
- **Ret2libc x86-64 a due stadi**: genera un template basato sul leak di `puts@got` tramite `puts@plt`, ritorno a `main` e seconda catena `system("/bin/sh")`. Richiede binario non-PIE, assenza del canary, `puts`, `main`, gadget `pop rdi; ret` e una libc corrispondente.
- **Format-string write x86/x86-64**: usa `fmtstr_payload` di pwntools per generare una scrittura `%n` verso un indirizzo scelto dall'utente. Richiede un indice argomenti, indirizzo scrivibile e valore già verificati; il template rifiuta ELF PIE.
- **Heap UAF / double-free**: detector, schede KB e programma C dedicato per osservare gli errori con GDB/AddressSanitizer. Non viene promesso un payload heap generico perché tcache e controlli glibc dipendono da versione, binning e stato dell'allocatore.
- **Esecuzione interattiva**: la GUI avvia lo script in un processo separato, mostra stdout/stderr e consente di inviare input. Per modalità remota è necessario inserire esplicitamente `host:porta` e confermare la titolarità/autorizzazione del servizio CTF.
- **Editor e export**: lo script generato può essere modificato, salvato come `.py` ed eseguito dalla GUI o dalla CLI.
- **Interfaccia rinnovata**: tema scuro ad alto contrasto, intestazione con stato dell'analisi, pannelli distinti, tab leggibili, pulsante primario evidenziato e carattere monospaziato per codice e log.
- **Cheat Sheet in finestra indipendente**: si apre dal pulsante dedicato nell'intestazione della finestra principale. È non modale, ridimensionabile e resta separata dai pannelli di analisi. La teoria e la procedura hanno aree distinte; gli argomenti sono a sinistra, la spiegazione sopra e i passaggi/output sotto. La finestra principale resta disponibile per analizzare il binario o consultare Exploit Lab.

I template sono punti di partenza spiegati e ispezionabili, non exploit universali. I parametri dipendenti dal protocollo del challenge (prompt, framing della leak, libc e offset) vanno verificati.

## 2. Albero del progetto

```text
pwntool_ctf_analyzer/
├── README.md
├── setup.sh                 # setup Linux/macOS: crea .venv, installa e avvia la GUI
├── setup.ps1                # setup Windows PowerShell
├── setup.bat                # wrapper Windows
├── avvia_gui.sh / .bat      # avvio GUI dopo il setup
├── avvia_cli.sh / .bat      # avvio CLI dopo il setup
├── requirements.txt
├── requirements-full.txt    # runtime + angr/claripy
├── pyproject.toml
├── examples/
│   ├── README.md
│   ├── ret2win.c
│   ├── ret2libc.c
│   ├── format_string.c
│   └── heap_lab.c
├── pwntool/
│   ├── __init__.py
│   ├── architectures.py
│   ├── __main__.py
│   ├── cli.py
│   ├── core.py
│   ├── cheatsheet.py
│   ├── lab_procedures.py      # procedure, comandi in allowlist e runner locale
│   ├── detectors.py
│   ├── disasm.py
│   ├── gui.py
│   ├── gui_main.py
│   ├── knowledge.py
│   ├── models.py
│   ├── recon.py
│   ├── report.py
│   ├── solver.py
│   ├── symbolic.py
│   ├── templates.py
│   └── knowledge/
│       ├── generale.md
│       ├── format_string.md
│       ├── got_overwrite.md
│       ├── heap_double_free.md
│       ├── heap_uaf.md
│       ├── ret2libc_rop.md
│       ├── ret2win.md
│       └── stack_overflow.md
└── tests/
    ├── README.md
    ├── test_architectures.py
    ├── test_cheatsheet.py
    ├── test_lab_procedures.py
    ├── test_detectors.py
    ├── test_report.py
    ├── test_solver.py
    └── test_symbolic.py
```

## 3. Cheat Sheet e laboratori guidati

Nella GUI il pulsante **Apri Cheat Sheet** nell'intestazione apre una finestra didattica indipendente e ridimensionabile, senza occupare spazio nei tab dell'analisi. A sinistra si seleziona l'argomento; in alto si può cercare una parola o filtrare per categoria. Nella colonna destra la spiegazione teorica occupa il pannello superiore, mentre la procedura, i comandi e l'output hanno un pannello inferiore separato. La finestra principale resta utilizzabile mentre il Cheat Sheet è aperto. I passaggi sono contrassegnati come:

- **Automatico**: richiama funzioni già implementate nel core, per esempio la ricognizione ELF o l'apertura della vista ABI.
- **Guidato**: esegue un comando statico predefinito (`file`, `readelf`, `strings`, `nm`, `objdump`, GDB batch e ROPgadget se installato), oppure porta lo studente all'Exploit Lab con la tecnica selezionata.
- **Manuale**: visualizza comandi e istruzioni che lo studente deve copiare, adattare e verificare. Può essere contrassegnato come completato per tenere traccia dell'avanzamento nella sessione corrente.

Il manuale comprende stack/heap, stack overflow, ret2win, ret2libc, ROP, format string, GOT/RELRO, mitigazioni, ABI, GDB, metodo di lavoro e glossario. I contenuti teorici restano statici in `pwntool/cheatsheet.py`; procedure e azioni sono definite in `pwntool/lab_procedures.py`. Non viene utilizzato alcun servizio AI o LLM.

I comandi eseguibili sono una allowlist: la GUI non accetta stringhe shell arbitrarie, usa `subprocess` con `shell=False`, timeout e output limitato. I comandi statici analizzano il file e non avviano il binario. Il passaggio **Trova offset**, invece, esegue la challenge locale con un pattern cyclic e mostra una conferma esplicita: va usato soltanto con challenge fidate, preferibilmente in VM/sandbox. La ricerca offset automatica è disponibile solo per x86/x86-64.

Aprire l'Exploit Lab, generare uno script ed eseguire il codice sono azioni distinte con prerequisiti diversi: aprire il laboratorio non genera automaticamente uno script; generare uno script non significa aver verificato un exploit. Ogni risultato va controllato sulla challenge autorizzata.

Se `ROPgadget`, `gdb` o binutils non sono installati, il passaggio mostra un messaggio chiaro. Sono strumenti di sistema e non vengono installati da pip automaticamente. Su Kali/Debian, per esempio, installare gli strumenti di base con `sudo apt install binutils gdb file`; ROPgadget può essere installato nell'ambiente virtuale con `pip install ROPGadget`.

## 4. Installazione automatica (consigliata)

È incluso un setup che prepara l'ambiente Python, installa le dipendenze runtime e avvia la GUI al termine. Serve **Python 3.10 o superiore**.

### Linux / macOS

```bash
chmod +x setup.sh
./setup.sh
```

Il comando crea `.venv/`, aggiorna `pip`, installa il progetto in modalità editable con `pwntools`, `pyelftools`, `Capstone` e `PySide6`, tenta di installare anche `angr`/`claripy` e avvia `python -m pwntool.gui`.

Opzioni utili:

```bash
./setup.sh --no-launch       # installa senza aprire la GUI
./setup.sh --without-symbolic # salta angr/claripy (installazione più leggera)
./setup.sh --cli             # installa e mostra l'help della CLI
```

Dopo il setup si può avviare direttamente:

```bash
./avvia_gui.sh
./avvia_cli.sh ./challenge --level avanzato --out report.md
```

### Windows 10/11 (PowerShell)

Aprire PowerShell nella cartella estratta ed eseguire:

```powershell
.\setup.bat
```

Oppure, da una sessione PowerShell:

```powershell
.\setup.ps1
.\setup.ps1 -NoLaunch
.\setup.ps1 -WithoutSymbolic
.\setup.ps1 -Cli
```

Dopo l'installazione usare `avvia_gui.bat` per la GUI oppure `avvia_cli.bat .\challenge` per la CLI.
Se la policy PowerShell impedisce l'esecuzione diretta, `setup.bat` usa `-ExecutionPolicy Bypass` per il solo processo avviato.

### Installazione manuale

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e .
# Extra simbolico facoltativo
python -m pip install 'angr>=9.2'
```

Il setup tratta `angr` come extra facoltativo: se la sua installazione non riesce (per esempio per incompatibilità della versione Python o della piattaforma), la GUI e le altre funzioni restano installate; la ricerca simbolica non sarà disponibile finché non si installa angr.

Dipendenze principali:

- `pyelftools`: parsing ELF.
- `capstone`: disassembly.
- `pwntools`: cyclic, process, ROP e I/O locale/remoto degli script generati.
- `PySide6`: GUI.
- `angr` e `claripy`: dipendenze opzionali per ricerca simbolica su stdin (`.[symbolic]`).

I test unitari usano mock per il profilo ELF e non richiedono un challenge compilato; verificano la sintassi dei template, i prerequisiti e la protezione degli input da sovrascrittura. Per generare exploit da file reali serve installare tutte le dipendenze.

## 5. Uso CLI

### Solo analisi statica

```bash
python -m pwntool ./challenge --level base
python -m pwntool ./challenge --libc ./libc.so.6 --level avanzato --out report.md
python -m pwntool ./challenge --json analisi.json
# Elenco di tutte le machine ELF conosciute dal catalogo
python -m pwntool --list-architectures
```

### Ret2win: ricerca offset e generazione script

```bash
# Abilitare i core dump nella shell corrente (Linux)
ulimit -c unlimited

python -m pwntool ./challenge \
  --find-offset \
  --prompt "Input: " \
  --generate ret2win \
  --symbol win \
  --exploit-out exploit.py

# Ispezionare e modificare lo script, poi eseguirlo in locale
python exploit.py --debug
```

In alternativa, fornire manualmente un offset già verificato:

```bash
python -m pwntool ./challenge --generate ret2win --offset 72 \
  --symbol win --align-stack --exploit-out exploit.py
```

Per un ELF PIE locale la base viene rilevata da `/proc/PID/maps` (Linux). Per un target remoto, fornire una base runtime già ricavata nel laboratorio:

```bash
python -m pwntool ./challenge --generate ret2win --offset 72 \
  --symbol win --pie-base 0x555555554000 --exploit-out exploit.py
```

Se si omette `--pie-base`, in locale lo script rileva la base del processo; per un target remoto richiederà `--base 0x...`.

### Ricerca simbolica con angr (opzionale)

Se è installato l’extra `symbolic`, è possibile cercare un input stdin che raggiunga un simbolo locale (per esempio `win`):

```bash
python -m pwntool ./challenge --angr-target win --angr-max-input 128 \
  --angr-max-steps 1500 --angr-input-out win.input.bin --out report.md
```

Il risultato è un input candidato ricavato da un percorso simbolico, non un exploit automaticamente verificato. Il modello assume un flusso stdin lineare; protocolli complessi, input multipli, syscall non modellate o simboli stripped possono richiedere hooking e vincoli manuali.

### Format string: scrittura controllata

Il binario incluso `examples/format_string.c` usa intenzionalmente `printf(input)`. Compilarlo e individuare con `%p` l'indice degli argomenti controllati; ricavare poi l'indirizzo globale con `nm -n`.

```bash
gcc -O0 -g -fno-stack-protector -fno-pie -no-pie \
  -o format_string examples/format_string.c
nm -n ./format_string | grep unlocked

# Sostituire indice e indirizzo con i valori effettivamente misurati.
python -m pwntool ./format_string --generate format-write --offset 6 \
  --fmt-address 0x40405c --fmt-value 0xcafe --fmt-write-size short \
  --prompt "Inserisci una stringa di formato:" --exploit-out fmt.py
python fmt.py
```

`--offset` in modalità `format-write` indica l'indice dell'argomento, non l'offset di overflow. `--find-offset` non è applicabile a questa tecnica. Il target deve essere non-PIE e l'indirizzo va ricalcolato per ogni build.

### Heap: UAF e double-free

```bash
gcc -O0 -g -fno-omit-frame-pointer -o heap_lab examples/heap_lab.c
./heap_lab
./heap_lab double-free
```

Il progetto rileva superfici heap e offre esempi per osservare il comportamento dell'allocatore; la costruzione automatica di exploit tcache/fastbin non è inclusa, perché richiede una modellazione specifica di glibc e dello stato dell'heap.

### Ret2win su un ELF non x86

Per ARM, AArch64, MIPS, PowerPC, SPARC, SystemZ, m68k, RISC-V e SuperH il comando `--generate ret2win` produce un harness locale byte-order-aware. L'offset non viene indovinato; deve essere ricavato nel debugger controllando il registro di ritorno e il prologo/epilogo.

```bash
# Esempio AArch64: offset e simbolo sono valori verificati dal discente
python -m pwntool ./challenge-aarch64 --generate ret2win --offset 80 \
  --symbol win --address-adjustment 0 --exploit-out exploit_aarch64.py

# Su host x86-64, esecuzione tramite QEMU user-mode e sysroot ARM64
python -m pwntool ./challenge-aarch64 --generate ret2win --offset 80 \
  --symbol win --exploit-out exploit_aarch64.py --qemu qemu-aarch64 \
  --sysroot /usr/aarch64-linux-gnu --run
```

Il template multi-architettura è volutamente locale. Per alcune ABI l'indirizzo simbolico non coincide direttamente con un entry point richiamabile (per esempio PowerPC64 ELFv1); in tali casi occorre studiare il descrittore funzione e correggere manualmente lo script. SPARC richiede particolare attenzione a register window e stack bias.

### Ret2libc: template a due stadi

Il template è provabile anche con `examples/ret2libc.c`, che include un gadget `pop rdi; ret` esplicito per rendere il laboratorio riproducibile su amd64. La challenge è deliberatamente non-PIE e senza canary.

```bash
# Compilare il target didattico
gcc -O0 -g -fno-stack-protector -fno-pie -no-pie \
  -Wno-stringop-overflow -o ret2libc examples/ret2libc.c

# Individuare la libc usata localmente; copiare il percorso effettivo
ldd ./ret2libc

# Misurare l'offset sul processo locale (Linux, core dump abilitati)
ulimit -c unlimited
python -m pwntool ./ret2libc --find-offset --prompt "Send input:" \
  --libc /percorso/alla/libc.so.6 --generate ret2libc \
  --exploit-out exploit_ret2libc.py

# Ispezionare lo script generato e avviarlo localmente
python exploit_ret2libc.py --debug
```

In alternativa, passare un `--offset` già verificato. La challenge deve essere x86-64, non-PIE e senza canary, importare `puts` e conservare `main`. La libc locale deve corrispondere esattamente a quella usata dal challenge; per un target remoto non si deve presumere che la libc del proprio sistema sia quella del server. Se il formato della leak differisce, modificare la sezione `recvline()` dello script: il parser è volutamente visibile e commentato.

### Target remoto esplicitamente selezionato

Il tool non effettua scansioni, discovery o selezione autonoma di host. Per un endpoint CTF per il quale si dispone di autorizzazione, il target va indicato esplicitamente:

```bash
python exploit.py --remote ctf.example.org:31337
```

La CLI può anche generare e avviare lo script in un solo comando:

```bash
python -m pwntool ./challenge --generate ret2win --offset 72 \
  --symbol win --remote ctf.example.org:31337 --run
```

`--remote` è passato allo script generato; da solo non apre connessioni. `--find-offset` rifiuta esplicitamente l'opzione remota: la ricerca dell'offset viene svolta solo sul binario locale.

Argomenti principali:

| Argomento | Descrizione |
|---|---|
| `binary` | Percorso del binario ELF |
| `--libc` | libc del laboratorio; necessaria per ret2libc |
| `--level` | `base`, `intermedio`, `avanzato` |
| `--out` / `--json` | Report Markdown / JSON |
| `--find-offset` | Ricerca locale cyclic/corefile |
| `--offset` | Offset noto e verificato |
| `--generate` | `ret2win`, `ret2libc` oppure `format-write` |
| `--fmt-address` / `--fmt-value` | Indirizzo scrivibile e valore per `format-write` |
| `--fmt-write-size` | `byte`, `short`, `int` o `long` |
| `--symbol` | Simbolo obiettivo ret2win, default `win` |
| `--prompt` | Prompt testuale atteso prima dell'input |
| `--pie-base` | Base runtime per ELF PIE ret2win |
| `--align-stack` | Inserisce un `ret` per allineamento amd64 |
| `--exploit-out` | Percorso script `.py` |
| `--remote` | Endpoint CTF esplicito `host:porta` |
| `--run` | Avvia lo script generato nel terminale CLI |

## 6. Avvio GUI

Dopo il setup automatico: `./avvia_gui.sh` su Linux/macOS oppure `avvia_gui.bat` su Windows.

Avvio manuale (dall'ambiente virtuale attivo):

```bash
python -m pwntool.gui
# oppure, dopo pip install -e .
pwntool-gui
```

### Layout

- **Barra superiore**: binario e libc con selettori file e drag&drop, livello della knowledge base.
- **Azioni di analisi**: Analizza, Salva report Markdown, Esporta scheda di verifica.
- **Colonna sinistra**: detector ordinati per confidenza; selezionando una voce si apre la scheda KB.
- **Tab Ricognizione**: architettura, simboli, import e checksec.
- **Tab Knowledge base**: spiegazione statica, diagrammi, mitigazioni e limiti.
- **Tab Disassembly / Report / Appunti**: ispezione, esportazione e note manuali.
- **Tab Exploit Lab**: scelta tecnica ret2win/ret2libc/format-write, offset o indice argomenti, simbolo, indirizzo/valore format-string, prompt e base PIE; ricerca offset locale; ricerca input con angr (opzionale); editor Python; modalità locale/remota; terminale con stdout/stderr e input interattivo.
- **Log workflow**: eventi di analisi, generazione, export ed esecuzione.

La ricognizione e la ricerca offset sono eseguite in `QThread`; l'esecuzione dello script usa `QProcess` per mantenere reattiva la GUI. Prima di un avvio remoto viene chiesta una conferma esplicita sul target CTF.

## 7. Esempi C inclusi

Sono inclusi quattro piccoli programmi volutamente vulnerabili: `examples/ret2win.c`, `examples/ret2libc.c`, `examples/format_string.c` e `examples/heap_lab.c`. Permettono di lavorare su controllo del return address, ret2libc/leak, format string e bug UAF/double-free.

Il flusso ret2win:

```bash
cd examples
gcc -O0 -g -fno-stack-protector -fno-pie -no-pie \
  -Wno-stringop-overflow -o ret2win ret2win.c
ulimit -c unlimited
python -m pwntool ./ret2win --find-offset --prompt "Inserisci il payload:" \
  --generate ret2win --symbol win --exploit-out exploit.py
python exploit.py
```

Il programma `ret2libc.c` espone intenzionalmente `pop_rdi_ret` e `puts` per esercitare la catena leak → calcolo base libc → secondo stadio; resta necessario ricavare offset e usare la libc effettiva del processo locale. La documentazione e i comandi di compilazione sono in `examples/README.md`.

## 8. Knowledge base: formato ed estensione

Ogni tecnica ha un file `pwntool/knowledge/<chiave>.md`. Il testo prima della prima sezione di livello è sempre incluso; le sezioni aggiuntive si dichiarano così:

```markdown
<!-- livello: intermedio -->
## Approfondimento intermedio
Testo statico…

<!-- livello: avanzato -->
## Approfondimento avanzato
Testo statico…
```

Per estendere la KB:

1. Creare un Markdown con il nome della chiave del detector.
2. Aggiungere una funzione in `detectors.py` che restituisce `Finding`.
3. Registrare la funzione in `DETECTORS`.
4. Aggiungere esempi, prerequisiti e mitigazioni.

Per aggiungere un solver:

1. Implementare i controlli preliminari in `solver.py`.
2. Rifiutare i casi non supportati invece di inventare indirizzi o assumere primitive.
3. Generare codice commentato in cui offset, leak, simboli e parsing siano modificabili.
4. Aggiungere test di generazione, casi di errore e fixture ELF locali.
5. Collegare la funzione al CLI e alla GUI senza duplicare la logica.

## 9. Test

```bash
python -m unittest discover -s tests -v
python -m compileall -q pwntool tests
```

Per i test con challenge reali, compilare gli esempi C con GCC e seguire `examples/README.md`; `ret2libc` richiede inoltre una libc compatibile e la disponibilità di core dump per la ricerca offset.

## 10. Limiti tecnici attuali

- Parsing primario ELF; PE, Mach-O, firmware raw e formati proprietari non sono implementati. Non esiste un supporto letteralmente universale per ogni ISA: il catalogo riconosce le principali famiglie ELF e molte machine rare, mentre solo un sottoinsieme ha decoder Capstone configurati.
- Il template ret2win multi-architettura è disponibile per x86, x86-64, ARM, AArch64, MIPS, PowerPC, PowerPC64, SPARC/V9, SystemZ, m68k, RISC-V e SuperH. È un harness di input locale con packing corretto per word size/endianess, non un solver ABI: offset e slot PC/LR/RA/PR vanno verificati manualmente. eBPF non è trattato come processo userland e LoongArch/altre machine rare sono riconosciute senza template ret2win.
- Ricerca cyclic/corefile automatica, ret2libc e format-string write non sono ancora portati su tutte le ISA: restano rispettivamente x86/x86-64, x86-64 e x86/x86-64. La compatibilità Capstone effettiva dipende dalla versione installata e da quali costanti/mode espone.
- ARM/Thumb misti: la preview sceglie una modalità prevalente; non segmenta automaticamente le funzioni che alternano ARM e Thumb. Per ABI con function descriptor, register window, delay slot o link register occorre personalizzare lo script.
- Capstone viene configurato per le architetture elencate nella sezione funzionalità; una build o versione senza il decoder richiesto produce un messaggio di supporto non disponibile. ARM/Thumb misti vengono mostrati in una modalità prevalente, non segmentati funzione per funzione.
- I template exploit disponibili sono ret2win x86/x86-64, ret2win ABI generico locale sulle architetture elencate, ret2libc x86-64 e format-string write x86/x86-64. Il ret2win multi-architettura è un harness guidato, non uno solver ABI automatico. Il template format-string richiede offset argomenti e indirizzo già misurati; non esegue il probing automatico.
- La ricerca offset richiede un crash locale, un input raggiungibile e core dump accessibili; programmi interattivi complessi possono richiedere un prompt/framing personalizzato.
- Il template ret2libc presume una leak leggibile su una riga da `puts(puts@got)`. Alcuni challenge richiedono un parser diverso o una primitiva `write`.
- Non sono ancora implementati solver automatici generali per probing format string, GOT overwrite indipendente dalla primitive, UAF, double free, tcache poisoning o ROP multi-architettura.
- L'esecuzione di un ELF non nativo richiede QEMU user-mode con loader, librerie e sysroot corrispondenti; la presenza del parametro `--qemu` non installa né configura l'emulatore.
- La ricerca angr è opzionale e generica: modella stdin con un buffer simbolico limitato e cerca un simbolo nominato; non equivale a una prova formale e non sostituisce la modellazione manuale del protocollo. I detector restano statici/euristici e non provano da soli il flusso di dati dalla sorgente all'uso.
- I gadget vengono cercati da pwntools nel template ret2libc al momento dell'esecuzione; il tool non prova ogni chain né certifica il comportamento.
- Un binario PIE richiede una base runtime. Una libc non corrispondente causa leak e indirizzi errati.
- Il comportamento di `LD_PRELOAD`, loader, ASLR, core dump e mitigazioni dipende dal sistema operativo e dall'ambiente di laboratorio.

**Buona pratica:** utilizzare VM o container usa-e-getta, conservare il binario originale, verificare offset e registri con GDB/pwndbg, annotare le assunzioni e collegarsi solo a servizi CTF per cui si dispone di autorizzazione.


## Risoluzione problemi: `No module named 'pwntool.core'`

Il setup dalla versione 1.3.2 in poi controlla anche che i moduli interni `pwntool.core`, `pwntool.gui` e `pwntool.cli` siano importabili prima di avviare la GUI. Verifica inoltre che `pwntool/core.py` sia presente nella cartella estratta. Se compare questo errore con una versione precedente:

```bash
cd /percorso/pwntool_ctf_analyzer
ls -l pwntool/core.py
.venv/bin/python -c "import sys; sys.path.insert(0, '.'); import pwntool.core; print(pwntool.core.__file__)"
```

Se il file manca, estrarre nuovamente l'archivio ZIP della versione installata in una cartella nuova (non sovrapporlo a una vecchia estrazione). Se il file è presente ma l'import fallisce, reinstallare il progetto nell'ambiente virtuale:

```bash
.venv/bin/python -m pip install --no-deps --force-reinstall -e .
PYTHONPATH="$PWD" .venv/bin/python -c "import pwntool.core; print('CORE OK:', pwntool.core.__file__)"
./avvia_gui.sh
```



## 10. Novità della versione 1.5.1

- Il Cheat Sheet non occupa più un tab nella finestra principale: si apre con **Apri Cheat Sheet** in una finestra autonoma non modale.
- La finestra è ridimensionabile, ha dimensioni iniziali maggiori e separa visivamente argomenti, teoria, procedura, comandi e output.
- Si può lasciare il manuale aperto e tornare alla finestra principale per analizzare il binario o usare Exploit Lab.
- Le azioni e i worker restano condivisi con il core: non è stata duplicata la logica di analisi.
