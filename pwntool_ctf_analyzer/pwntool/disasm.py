"""Disassembly multi-architettura ELF tramite Capstone (se installato)."""

from __future__ import annotations

from pathlib import Path

from elftools.elf.elffile import ELFFile

from .architectures import capstone_configuration, architecture_profile


def _arm_thumb_hint(elf: ELFFile, text_start: int, text_end: int) -> bool:
    """Stima lo stato Thumb dalla bit 0 dei simboli funzione ARM.

    ARM ELF può contenere codice ARM e Thumb nello stesso .text. Questa semplice
    anteprima sceglie la modalità prevalente, non effettua disassembly misto.
    """
    thumb_count = 0
    arm_count = 0
    for section_name in (".symtab", ".dynsym"):
        section = elf.get_section_by_name(section_name)
        if section is None:
            continue
        for symbol in section.iter_symbols():
            try:
                if str(symbol.entry.st_info.type) != "STT_FUNC":
                    continue
                raw = int(symbol.entry.st_value)
                address = raw & ~1
                if text_start <= address < text_end:
                    if raw & 1:
                        thumb_count += 1
                    else:
                        arm_count += 1
            except (TypeError, ValueError):
                continue
    return thumb_count > arm_count and thumb_count > 0


def disassembly_preview(
    binary_path: str | Path,
    max_instructions: int = 100,
    mode_hint: str = "auto",
) -> list[str]:
    """Decodifica un campione di .text per le architetture note a Capstone.

    mode_hint è utile per ARM: ``auto``, ``arm`` o ``thumb``. Per binari ARM/Thumb
    misti il risultato è un'anteprima della modalità prevalente, non del mix.
    """
    try:
        import capstone
    except ImportError:
        return ["Capstone non installato: anteprima disassembly non disponibile."]

    path = Path(binary_path)
    try:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            text = elf.get_section_by_name(".text")
            if text is None:
                return ["Sezione .text non presente: disassembly non disponibile."]

            machine = str(elf.header.e_machine)
            bits = int(elf.elfclass)
            little = bool(elf.little_endian)
            code = text.data()[:128 * 1024]
            address = int(text.header.sh_addr)
            mode_description = ""
            thumb = False
            rvc = False
            if machine == "EM_ARM":
                if mode_hint not in {"auto", "arm", "thumb"}:
                    return ["mode_hint ARM non valido: usare auto, arm o thumb."]
                thumb = mode_hint == "thumb" or (
                    mode_hint == "auto" and _arm_thumb_hint(
                        elf, address, address + len(code)
                    )
                )
                mode_description = "Thumb" if thumb else "ARM"
            if machine == "EM_RISCV":
                # EF_RISCV_RVC: bit 0 di e_flags; Capstone può non esporre il flag.
                rvc = bool(int(elf.header.e_flags) & 0x1)
                mode_description = "con estensione C" if rvc else "base"

            try:
                arch, mode, capstone_mode = capstone_configuration(
                    machine, bits, little, thumb=thumb, riscv_compressed=rvc,
                    capstone_module=capstone,
                )
            except RuntimeError as exc:
                profile = architecture_profile(machine, bits, little)
                return [
                    f"Disassembly non disponibile per {profile['name']}: {exc}",
                    f"Machine ELF: {machine}, {bits} bit, {'little' if little else 'big'}-endian.",
                ]

            decoder = capstone.Cs(arch, mode)
            decoder.skipdata = True
            lines = [
                f"; Architettura: {architecture_profile(machine, bits, little)['name']} ({bits} bit)",
                f"; Capstone mode: {capstone_mode}" + (f"; modalità {mode_description}" if mode_description else ""),
            ]
            for insn in decoder.disasm(code, address):
                lines.append(
                    f"0x{insn.address:016x}: {insn.mnemonic:<10} {insn.op_str}".rstrip()
                )
                if len(lines) - 2 >= max_instructions:
                    break
            if len(lines) == 2:
                lines.append("Nessuna istruzione decodificata nella sezione .text.")
            if machine == "EM_ARM" and mode_hint == "auto":
                lines.append("; Nota: ARM/Thumb misti non vengono segmentati; forzare mode_hint='arm'/'thumb' per l'altra modalità.")
            if machine == "EM_PPC64":
                lines.append("; Nota: verificare ABI ELFv1/ELFv2 prima di interpretare i simboli funzione.")
            return lines
    except Exception as exc:
        return [f"Errore durante il disassembly: {exc}"]
