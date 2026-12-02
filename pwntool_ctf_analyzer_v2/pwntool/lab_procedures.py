"""Procedure operative e comandi locali per il Cheat Sheet.

I comandi eseguibili sono una allowlist statica. Sono avviati senza shell,
solo sul file selezionato dall'utente, con timeout e limite dell'output.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any


# Ogni comando è definito qui: l'interfaccia non accetta stringhe shell arbitrarie.
_COMMAND_SPECS: dict[str, tuple[str, tuple[str, ...]]] = {
    "file": ("file", ("--", "{binary}")),
    "readelf_header": ("readelf", ("-h", "-l", "-W", "{binary}")),
    "readelf_symbols": ("readelf", ("-Ws", "{binary}")),
    "readelf_relocations": ("readelf", ("-rW", "{binary}")),
    "strings": ("strings", ("-a", "-n", "4", "{binary}")),
    "nm": ("nm", ("-an", "{binary}")),
    "nm_dynamic": ("nm", ("-D", "{binary}")),
    "objdump": ("objdump", ("-d", "-w", "{binary}")),
    # GDB carica il file ma non avvia il programma: info functions è non esecutivo.
    "gdb_functions": ("gdb", ("-nx", "-q", "-batch", "{binary}", "-ex", "info functions")),
    "ropgadget": ("ROPgadget", ("--binary", "{binary}")),
}

MAX_OUTPUT_CHARS = 180_000
DEFAULT_TIMEOUT_SECONDS = 35


def build_local_command(command_id: str, binary_path: str | Path) -> list[str]:
    """Costruisce argv per uno strumento statico in allowlist; non usa shell."""
    if command_id not in _COMMAND_SPECS:
        raise ValueError(f"Comando non consentito o sconosciuto: {command_id}")
    path = Path(binary_path).expanduser().resolve()
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Binario non trovato o non regolare: {path}")
    executable, template = _COMMAND_SPECS[command_id]
    resolved_executable = shutil.which(executable)
    if resolved_executable is None:
        raise FileNotFoundError(
            f"Strumento '{executable}' non installato. Installarlo dal gestore pacchetti del sistema."
        )
    args = [part.replace("{binary}", str(path)) for part in template]
    return [resolved_executable, *args]


def display_command(command_id: str, binary_path: str | Path | None) -> str:
    """Restituisce una rappresentazione da copiare nel terminale."""
    if command_id not in _COMMAND_SPECS:
        raise ValueError(f"Comando sconosciuto: {command_id}")
    executable, template = _COMMAND_SPECS[command_id]
    path = str(Path(binary_path).expanduser().resolve()) if binary_path else "./challenge"
    args = [executable, *(part.replace("{binary}", path) for part in template)]
    return shlex.join(args)


def run_local_command(
    command_id: str,
    binary_path: str | Path,
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[str, int]:
    """Esegue un comando statico autorizzato sul binario locale selezionato.

    La funzione non usa shell=True, non accetta opzioni arbitrarie e non avvia
    il binario CTF. Il comando ha un timeout e l'output viene troncato.
    """
    argv = build_local_command(command_id, binary_path)
    path = Path(binary_path).expanduser().resolve()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(path.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1, min(int(timeout), 120)),
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        output = ""
        if isinstance(exc.stdout, str):
            output += exc.stdout
        elif isinstance(exc.stdout, bytes):
            output += exc.stdout.decode("utf-8", errors="replace")
        if isinstance(exc.stderr, str):
            output += exc.stderr
        elif isinstance(exc.stderr, bytes):
            output += exc.stderr.decode("utf-8", errors="replace")
        output += f"\n[timeout] Il comando ha superato {timeout} secondi."
        return output[:MAX_OUTPUT_CHARS], 124

    output = completed.stdout
    if completed.stderr:
        output += ("\n" if output else "") + completed.stderr
    if not output.strip():
        output = "[nessun output]"
    if len(output) > MAX_OUTPUT_CHARS:
        output = output[:MAX_OUTPUT_CHARS] + "\n\n[output troncato dal laboratorio]"
    return output, completed.returncode


# Modalità visibili agli studenti: automatico, guidato o manuale.
# Le azioni disponibili sono dispatchate dalla GUI tramite una allowlist interna.
LAB_PROCEDURES: dict[str, list[dict[str, Any]]] = {
    "Da dove comincio?": [
        {"title": "Analizza la challenge", "description": "Il core legge l'ELF, raccoglie protezioni, simboli, stringhe e indizi. Il file non viene eseguito.", "mode": "automatico", "action": "analyze"},
        {"title": "Controlla il formato del file", "description": "Il comando file riconosce formato, architettura e tipo di eseguibile senza avviarlo.", "mode": "guidato", "action": "run_command", "command_id": "file"},
        {"title": "Leggi header e segmenti ELF", "description": "readelf mostra classe, endianness, macchina e segmenti caricabili.", "mode": "guidato", "action": "run_command", "command_id": "readelf_header"},
        {"title": "Cerca stringhe interessanti", "description": "Le stringhe possono rivelare prompt, messaggi, percorsi e nomi utili. Sono indizi, non prove.", "mode": "guidato", "action": "run_command", "command_id": "strings"},
    ],
    "Memoria: stack e heap": [
        {"title": "Analizza il binario", "description": "Ottieni prima architettura e protezioni, così gli esempi di memoria hanno un contesto reale.", "mode": "automatico", "action": "analyze"},
        {"title": "Elenca simboli e funzioni", "description": "nm mostra i simboli disponibili. Un eseguibile stripped può non mostrare i nomi delle funzioni.", "mode": "guidato", "action": "run_command", "command_id": "nm"},
        {"title": "Osserva il codice macchina", "description": "objdump disassembla il file. Confronta chiamate a malloc/free e funzioni che leggono input.", "mode": "guidato", "action": "run_command", "command_id": "objdump"},
        {"title": "Collega il codice al modello di memoria", "description": "Usa la scheda ABI e il disassembly. La disposizione esatta dello stack va verificata in esecuzione.", "mode": "manuale", "action": "show_abi"},
    ],
    "Stack overflow": [
        {"title": "Cerca funzioni di input", "description": "L'analisi e i simboli aiutano a trovare le funzioni che ricevono dati dall'utente.", "mode": "automatico", "action": "analyze"},
        {"title": "Apri l'elenco delle funzioni in GDB", "description": "GDB viene eseguito in modalità batch e non avvia il binario. Serve a orientarsi prima del debug interattivo.", "mode": "guidato", "action": "run_command", "command_id": "gdb_functions"},
        {"title": "Misura l'offset in locale (x86/x86-64)", "description": "Il laboratorio avvia il binario locale con un pattern cyclic. Fallo solo con una challenge fidata e in una VM/sandbox. L'offset è un candidato da confermare in GDB.", "mode": "guidato", "action": "find_offset"},
        {"title": "Apri il laboratorio ret2win", "description": "Prepara i campi del generatore. Prima di generare, controlla offset, simbolo, PIE e Canary.", "mode": "guidato", "action": "open_exploit", "technique": "ret2win"},
    ],
    "Ret2win": [
        {"title": "Trova i simboli candidati", "description": "nm cerca funzioni come win, print_flag o success. Se il binario è stripped, il nome potrebbe non essere disponibile.", "mode": "guidato", "action": "run_command", "command_id": "nm"},
        {"title": "Verifica il disassembly", "description": "Osserva la funzione obiettivo e il punto in cui viene letto l'input.", "mode": "guidato", "action": "run_command", "command_id": "objdump"},
        {"title": "Ricava l'offset locale", "description": "Disponibile automaticamente solo per x86 e x86-64; sulle altre architetture devi leggere PC/LR/RA nel debugger.", "mode": "guidato", "action": "find_offset"},
        {"title": "Apri il generatore ret2win", "description": "Il generatore verifica le sue assunzioni e prepara uno script locale. Inserisci il simbolo corretto e genera solo dopo aver verificato offset e protezioni.", "mode": "guidato", "action": "open_exploit", "technique": "ret2win"},
        {"title": "Prova la ricerca simbolica verso win", "description": "angr cerca un input che raggiunga il simbolo indicato. È opzionale e può non trovare una soluzione se il percorso è troppo complesso.", "mode": "guidato", "action": "symbolic", "symbol": "win"},
    ],
    "Ret2libc": [
        {"title": "Controlla import e simboli", "description": "Il template disponibile è per x86-64 non-PIE e richiede condizioni specifiche, tra cui puts e main.", "mode": "guidato", "action": "run_command", "command_id": "readelf_symbols"},
        {"title": "Controlla le relocation", "description": "Le relocation aiutano a capire se la funzione importata ha entry PLT/GOT utilizzabili nel caso di studio.", "mode": "guidato", "action": "run_command", "command_id": "readelf_relocations"},
        {"title": "Apri il generatore ret2libc", "description": "Seleziona la libc esatta del laboratorio e inserisci un offset verificato. Il template rifiuta i casi non coperti.", "mode": "guidato", "action": "open_exploit", "technique": "ret2libc"},
    ],
    "ROP e gadget": [
        {"title": "Controlla architettura e ABI", "description": "Un gadget ha senso solo nella modalità corretta del processore e con la calling convention corretta.", "mode": "automatico", "action": "show_abi"},
        {"title": "Cerca gadget con ROPgadget", "description": "ROPgadget analizza il file e mostra sequenze di istruzioni candidate. La presenza di gadget non dimostra che esista una catena utilizzabile.", "mode": "guidato", "action": "run_command", "command_id": "ropgadget"},
        {"title": "Apri il disassembly interno", "description": "Confronta i gadget con il codice e verifica gli effetti sui registri e sullo stack.", "mode": "automatico", "action": "show_disasm"},
    ],
    "Format string": [
        {"title": "Analizza chiamate e simboli", "description": "Cerca printf/fprintf e identifica dove l'input dell'utente viene passato alla funzione.", "mode": "automatico", "action": "analyze"},
        {"title": "Controlla il codice della funzione", "description": "Il disassembly aiuta a capire se l'input finisce nel parametro format oppure in un argomento dati.", "mode": "guidato", "action": "run_command", "command_id": "objdump"},
        {"title": "Apri il laboratorio format string", "description": "Inserisci l'indice dell'argomento, l'indirizzo e il valore solo dopo averli verificati sulla challenge locale.", "mode": "guidato", "action": "open_exploit", "technique": "format-write"},
    ],
    "GOT e RELRO": [
        {"title": "Leggi protezioni", "description": "Il core mostra il livello RELRO e le altre mitigazioni rilevate.", "mode": "automatico", "action": "analyze"},
        {"title": "Esamina le relocation", "description": "readelf -r elenca le relocation che coinvolgono simboli e tabelle dinamiche.", "mode": "guidato", "action": "run_command", "command_id": "readelf_relocations"},
        {"title": "Esamina simboli dinamici", "description": "I simboli dinamici aiutano a vedere quali funzioni esterne sono importate.", "mode": "guidato", "action": "run_command", "command_id": "nm_dynamic"},
    ],
    "Heap: use-after-free e double free": [
        {"title": "Cerca funzioni di allocazione", "description": "nm -D mostra i simboli dinamici, tra cui malloc/free quando sono importati.", "mode": "guidato", "action": "run_command", "command_id": "nm_dynamic"},
        {"title": "Cerca chiamate e stringhe rilevanti", "description": "L'analisi statica suggerisce dove osservare allocazioni, liberazioni e riutilizzo dei puntatori.", "mode": "automatico", "action": "analyze"},
        {"title": "Apri la vista disassembly", "description": "Segui il percorso che usa un puntatore prima e dopo free. La sequenza reale va ricostruita nel debugger.", "mode": "automatico", "action": "show_disasm"},
        {"title": "Apri GDB senza avviare il target", "description": "Il comando batch elenca le funzioni. Per l'esecuzione interattiva usa una VM e imposta breakpoint in base al sorgente o al disassembly.", "mode": "guidato", "action": "run_command", "command_id": "gdb_functions"},
    ],
    "Le protezioni: NX, PIE, Canary, ASLR": [
        {"title": "Esegui il controllo integrato", "description": "Il core raccoglie NX, PIE, RELRO, Canary e Fortify quando sono deducibili dal file.", "mode": "automatico", "action": "analyze"},
        {"title": "Verifica header e segmenti", "description": "readelf mostra i segmenti ELF, inclusi i permessi di caricamento. ASLR è una proprietà del sistema in esecuzione, non solo del file.", "mode": "guidato", "action": "run_command", "command_id": "readelf_header"},
    ],
    "Architetture e ABI": [
        {"title": "Rileva profilo architettura", "description": "Il report mostra macchina, bitness, endianness e note ABI.", "mode": "automatico", "action": "analyze"},
        {"title": "Apri la scheda ABI", "description": "Consulta registri degli argomenti, registro di ritorno, stack pointer e particolarità dell'architettura.", "mode": "automatico", "action": "show_abi"},
        {"title": "Confronta il disassembly", "description": "Il disassembler usa la configurazione disponibile per l'architettura rilevata.", "mode": "automatico", "action": "show_disasm"},
    ],
    "GDB: osservare il programma": [
        {"title": "Apri l'elenco delle funzioni", "description": "GDB viene avviato in batch, senza eseguire il binario. Verifica che il debugger riconosca il file.", "mode": "guidato", "action": "run_command", "command_id": "gdb_functions"},
        {"title": "Copia i comandi base per una sessione interattiva", "description": "Questi comandi sono mostrati e copiabili, ma non vengono lanciati automaticamente: run avvia il binario e va usato solo in ambiente isolato.", "mode": "manuale", "action": "manual", "command_text": "gdb -q ./challenge\n# dentro GDB\nbreak main\nrun\ninfo registers\nbt\ncontinue"},
    ],
    "Glossario rapido": [
        {"title": "Ripassa il metodo di analisi", "description": "Torna alla procedura iniziale per distinguere indizi, vulnerabilità dimostrate ed exploit verificati.", "mode": "automatico", "action": "show_report"},
        {"title": "Consulta il profilo ABI", "description": "Il glossario diventa più utile quando colleghi i termini a registri, memoria e architettura.", "mode": "automatico", "action": "show_abi"},
    ],
}


def get_procedure_steps(title: str) -> list[dict[str, Any]]:
    """Restituisce una copia dei passaggi per la scheda richiesta."""
    return [dict(step) for step in LAB_PROCEDURES.get(title, [])]


def get_command_ids() -> tuple[str, ...]:
    return tuple(sorted(_COMMAND_SPECS))
