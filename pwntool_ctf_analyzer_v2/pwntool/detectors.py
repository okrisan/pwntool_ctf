"""Detector euristici: identificano superfici da verificare, non exploitabilità."""

from __future__ import annotations

import re

from .models import Finding, ReconInfo


def detect_stack_overflow(info: ReconInfo) -> Finding:
    hits = sorted(set(info.imported_symbols) & {
        "gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf",
        "fscanf", "getwd", "realpath",
    })
    details = [f"Import potenzialmente insicuri: {', '.join(hits)}"] if hits else []
    confidence = 0.62 if hits else 0.0
    if hits:
        details.append("La presenza di una funzione non dimostra che esista un overflow raggiungibile.")
    return Finding("stack_overflow", "Possibile overflow su buffer", bool(hits), confidence, details,
                   "Il flusso dati, la dimensione del buffer e la raggiungibilità richiedono revisione del codice/disassemblato.")


def detect_format_string(info: ReconInfo) -> Finding:
    format_imports = sorted(set(info.imported_symbols) & {"printf", "fprintf", "sprintf", "snprintf", "syslog", "dprintf"})
    suspicious = [s for s in info.strings if "%n" in s or re.search(r"%(?:[0-9]+\$)?[0-9]*p", s)]
    details: list[str] = []
    if format_imports:
        details.append(f"API di formattazione importate: {', '.join(format_imports)}")
    if suspicious:
        details.append(f"Stringhe con specificatori sensibili (campione): {suspicious[:5]}")
    found = bool(format_imports or suspicious)
    confidence = 0.35 if format_imports else 0.0
    if suspicious:
        confidence = min(0.55, confidence + 0.2)
    if found:
        details.append("Non è possibile provare staticamente che dati controllati dall'utente siano usati come format string.")
    return Finding("format_string", "Possibile format string", found, confidence, details,
                   "Serve verificare gli argomenti effettivi delle chiamate printf-like e la provenienza dei dati.")


def detect_ret2win(info: ReconInfo) -> Finding:
    pattern = re.compile(r"(?:^|[_.$])(win|pwn|give_shell|shell|print_flag)(?:$|[_.$])", re.IGNORECASE)
    candidates = [s for s in info.symbols if pattern.search(s)]
    details = [f"Simboli con nomi compatibili: {', '.join(candidates[:12])}"] if candidates else []
    if candidates:
        details.append("Il nome del simbolo è solo un indizio: controllare corpo, visibilità e condizioni di accesso.")
    return Finding("ret2win", "Possibile funzione-obiettivo (ret2win)", bool(candidates),
                   0.48 if candidates else 0.0, details,
                   "Non vengono calcolati indirizzi, offset o trasferimenti di controllo.")


def detect_ret2libc_rop(info: ReconInfo) -> Finding:
    libc_apis = sorted(set(info.imported_symbols) & {"system", "execve", "puts", "printf", "write", "read"})
    nx = info.checksec.nx == "abilitato"
    details: list[str] = []
    if nx:
        details.append("NX risulta abilitato: l'esecuzione di codice direttamente sullo stack è normalmente impedita.")
    if libc_apis:
        details.append(f"API libc potenzialmente rilevanti: {', '.join(libc_apis)}")
    found = nx or bool(libc_apis)
    confidence = 0.30 if found else 0.0
    if nx and libc_apis:
        confidence = 0.42
    if found:
        details.append("Questi elementi descrivono il contesto di mitigazione/API, non provano una primitiva ROP o una vulnerabilità.")
    return Finding("ret2libc_rop", "Contesto NX / API libc (analisi ROP didattica)", found, confidence, details,
                   "Nessuna ricerca di gadget, leak, catene ROP o payload viene effettuata.")


def detect_got_overwrite(info: ReconInfo) -> Finding:
    relro = info.checksec.relro
    has_imports = bool(info.imported_symbols)
    possible = relro in {"assente", "partial"} and has_imports
    details: list[str] = []
    if relro in {"assente", "partial"}:
        details.append(f"RELRO: {relro}; alcune strutture di rilocazione potrebbero non essere completamente protette.")
    if has_imports:
        details.append(f"Sono presenti {len(info.imported_symbols)} simboli importati.")
    if possible:
        details.append("La configurazione non dimostra che esista una scrittura arbitraria o una GOT effettivamente sovrascrivibile.")
    return Finding("got_overwrite", "Superficie GOT potenzialmente meno protetta", possible,
                   0.28 if possible else 0.0, details,
                   "Non vengono estratti indirizzi GOT/PLT né predisposte scritture.")


def detect_heap_uaf(info: ReconInfo) -> Finding:
    apis = sorted(set(info.imported_symbols) & {"malloc", "calloc", "realloc", "free", "reallocarray"})
    has_alloc = bool(set(apis) & {"malloc", "calloc", "realloc", "reallocarray"})
    has_free = "free" in apis
    details = [f"API heap importate: {', '.join(apis)}"] if apis else []
    if has_alloc and has_free:
        details.append("La presenza di allocazione e rilascio non prova un use-after-free.")
    return Finding("heap_uaf", "Superficie heap: possibile UAF", has_alloc and has_free,
                   0.22 if has_alloc and has_free else 0.0, details,
                   "La durata dei puntatori e l'ordine degli accessi non sono deducibili dai soli import.")


def detect_heap_double_free(info: ReconInfo) -> Finding:
    apis = sorted(set(info.imported_symbols) & {"malloc", "calloc", "realloc", "free"})
    found = "free" in apis and bool(set(apis) & {"malloc", "calloc", "realloc"})
    details = [f"API heap importate: {', '.join(apis)}"] if apis else []
    if found:
        details.append("Nessuna prova di doppio free: servono analisi del flusso di controllo e delle ownership.")
    return Finding("heap_double_free", "Superficie heap: possibile double free", found,
                   0.18 if found else 0.0, details,
                   "Non vengono analizzati metadati allocator o costruite primitive tcache/fastbin.")


DETECTORS = (
    detect_stack_overflow,
    detect_format_string,
    detect_ret2win,
    detect_ret2libc_rop,
    detect_got_overwrite,
    detect_heap_uaf,
    detect_heap_double_free,
)


def run_detectors(info: ReconInfo) -> list[Finding]:
    """Esegue tutti i detector e ordina i risultati per confidenza decrescente."""
    findings = [detector(info) for detector in DETECTORS]
    return sorted(findings, key=lambda item: (item.trovata, item.confidenza), reverse=True)
