"""Ricognizione ELF con pyelftools; non esegue il binario analizzato."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from .models import ChecksecInfo, ReconInfo
from .architectures import architecture_profile


_MACHINE_NAMES = {
    "EM_386": "Intel 80386",
    "EM_X86_64": "AMD x86-64",
    "EM_ARM": "ARM",
    "EM_AARCH64": "AArch64",
    "EM_MIPS": "MIPS",
    "EM_PPC": "PowerPC",
    "EM_PPC64": "PowerPC64",
    "EM_SPARC": "SPARC",
    "EM_SPARCV9": "SPARC V9",
    "EM_RISCV": "RISC-V",
    "EM_68K": "Motorola 68000",
    "EM_390": "IBM S/390",
}

_UNSAFE_IMPORTS = {
    "gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf",
    "fscanf", "getwd", "realpath",
}


def _get_interpreter(elf: ELFFile) -> str | None:
    for segment in elf.iter_segments():
        if segment.header.p_type == "PT_INTERP":
            try:
                value = segment.get_interp_name()
                return value.decode(errors="replace") if isinstance(value, bytes) else str(value)
            except Exception:
                return "presente (lettura non disponibile)"
    return None


def _has_dynamic_tag(elf: ELFFile, wanted: str) -> bool:
    for section in elf.iter_sections():
        if isinstance(section, DynamicSection):
            for tag in section.iter_tags():
                if tag.entry.d_tag == wanted:
                    return True
    return False


def _has_dynamic_flag(elf: ELFFile, tag_name: str, bit: int) -> bool:
    for section in elf.iter_sections():
        if not isinstance(section, DynamicSection):
            continue
        for tag in section.iter_tags():
            if tag.entry.d_tag == tag_name:
                value = getattr(tag.entry, "d_val", 0)
                if int(value) & bit:
                    return True
    return False


def _extract_symbols(elf: ELFFile) -> tuple[list[str], list[str]]:
    all_symbols: set[str] = set()
    imports: set[str] = set()
    for section_name in (".symtab", ".dynsym"):
        section = elf.get_section_by_name(section_name)
        if section is None:
            continue
        for symbol in section.iter_symbols():
            name = symbol.name
            if not name:
                continue
            all_symbols.add(name)
            if symbol.entry.st_shndx in ("SHN_UNDEF", 0):
                imports.add(name.split("@", 1)[0])
    return sorted(all_symbols), sorted(imports)


def _extract_strings(path: Path, limit_bytes: int = 64 * 1024 * 1024) -> tuple[list[str], bool]:
    """Estrae stringhe ASCII stampabili; limita la lettura per file enormi."""
    with path.open("rb") as stream:
        data = stream.read(limit_bytes)
    values = re.findall(rb"[\x20-\x7e]{4,}", data)
    strings = [item.decode("ascii", errors="replace") for item in values[:1500]]
    return strings, path.stat().st_size > limit_bytes


def _libc_versions(path: Path) -> list[str]:
    with path.open("rb") as stream:
        raw = stream.read(128 * 1024 * 1024)
    found = {item.decode("ascii", errors="ignore") for item in re.findall(rb"GLIBC_[0-9]+(?:\.[0-9]+)+", raw)}
    return sorted(found, key=lambda x: tuple(int(p) for p in x.split("_")[1].split(".")))


def _checksec(elf: ELFFile, imports: Iterable[str]) -> ChecksecInfo:
    import_set = set(imports)

    stack_executable = False
    has_gnu_stack = False
    has_gnu_relro = False
    for segment in elf.iter_segments():
        p_type = segment.header.p_type
        if p_type == "PT_GNU_STACK":
            has_gnu_stack = True
            stack_executable = bool(segment.header.p_flags & 0x1)
        elif p_type == "PT_GNU_RELRO":
            has_gnu_relro = True

    nx = "abilitato" if has_gnu_stack and not stack_executable else "disabilitato/assente"
    if not has_gnu_stack:
        nx = "sconosciuto (PT_GNU_STACK assente)"

    has_now = _has_dynamic_tag(elf, "DT_BIND_NOW")
    # Valori ABI ELF: DF_BIND_NOW=0x8, DF_1_NOW=0x1.
    has_now = has_now or _has_dynamic_flag(elf, "DT_FLAGS", 0x8)
    has_now = has_now or _has_dynamic_flag(elf, "DT_FLAGS_1", 0x1)
    if not has_gnu_relro:
        relro = "assente"
    else:
        relro = "full" if has_now else "partial"

    has_interp = any(seg.header.p_type == "PT_INTERP" for seg in elf.iter_segments())
    is_pie = elf.header.e_type == "ET_DYN" and has_interp
    pie = "abilitato" if is_pie else ("disabilitato" if elf.header.e_type == "ET_EXEC" else "non determinabile")

    canary = "presente" if "__stack_chk_fail" in import_set else "non rilevato"
    fortify_hits = sorted(name for name in import_set if name.endswith("_chk"))
    fortify = "rilevato: " + ", ".join(fortify_hits[:8]) if fortify_hits else "non rilevato"

    return ChecksecInfo(nx=nx, pie=pie, relro=relro, canary=canary, fortify=fortify)


def analyze_binary(binary_path: str | Path, libc_path: str | Path | None = None) -> ReconInfo:
    """Analizza un ELF senza caricarlo o eseguirlo."""
    path = Path(binary_path).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"Binario non trovato: {path}")
    if not path.is_file():
        raise ValueError(f"Il percorso non è un file: {path}")

    try:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            machine = str(elf.header.e_machine)
            bits = int(elf.elfclass)
            profile = architecture_profile(machine, bits, bool(elf.little_endian))
            architecture = str(profile["name"])
            endian = "little-endian" if elf.little_endian else "big-endian"
            interpreter = _get_interpreter(elf)
            file_type = str(elf.header.e_type)
            is_dynamic = interpreter is not None
            symbols, imports = _extract_symbols(elf)
            checksec = _checksec(elf, imports)
    except Exception as exc:
        raise ValueError(f"Impossibile leggere un ELF valido ({path.name}): {exc}") from exc

    strings, truncated = _extract_strings(path)
    warnings: list[str] = []
    if truncated:
        warnings.append("Estrazione stringhe limitata ai primi 64 MiB del file.")
    if not symbols:
        warnings.append("Nessun simbolo leggibile: il binario potrebbe essere stripped.")

    libc_resolved: str | None = None
    libc_versions: list[str] = []
    if libc_path:
        libc = Path(libc_path).expanduser().resolve()
        if not libc.exists() or not libc.is_file():
            warnings.append(f"Libc indicata ma non trovata: {libc}")
        else:
            libc_resolved = str(libc)
            try:
                libc_versions = _libc_versions(libc)
                if not libc_versions:
                    warnings.append("Nessuna stringa GLIBC_x.y rilevata nella libc fornita.")
            except OSError as exc:
                warnings.append(f"Lettura libc non riuscita: {exc}")

    if not is_dynamic:
        warnings.append("Nessun interprete PT_INTERP: il file appare statico o non è un eseguibile dinamico.")
    if not profile["recognized"]:
        warnings.append(f"Machine ELF {machine} non catalogata: ricognizione generica, ABI non deducibile.")
    elif profile["recognised_only"]:
        warnings.append(f"Architettura {architecture} riconosciuta, ma decoder/ABI non configurati nel catalogo.")
    else:
        warnings.append("ABI indicata come riferimento: confermare ABI, endianess, ISA e calling convention con la toolchain del challenge.")

    return ReconInfo(
        path=str(path),
        file_size=path.stat().st_size,
        file_type=file_type,
        architecture=architecture,
        bits=bits,
        endian=endian,
        is_dynamic=is_dynamic,
        interpreter=interpreter,
        checksec=checksec,
        imported_symbols=imports,
        symbols=symbols,
        strings=strings,
        libc_path=libc_resolved,
        libc_versions=libc_versions,
        warnings=warnings,
        machine=machine,
        abi=str(profile["abi"]),
        argument_registers=list(profile["argument_registers"]),
        return_register=str(profile["return_register"]),
        stack_pointer=str(profile["stack_pointer"]),
        link_register=profile["link_register"],
        stack_alignment=profile["stack_alignment"],
        control_flow_note=str(profile["control_flow_note"]),
        architecture_support=("ricognizione ELF + mapping Capstone configurato (dipendenza/runtime da verificare)"
                              if profile["decoder_configured"]
                              else "ricognizione ELF; decoder specifico non configurato"),
    )
