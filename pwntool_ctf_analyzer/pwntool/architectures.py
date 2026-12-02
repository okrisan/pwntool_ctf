"""Profili statici multi-architettura per ELF e Capstone.

Il riconoscimento dell'architettura non implica che ogni tecnica di exploitation
sia automatizzabile: i dettagli ABI sono indicativi e vanno verificati sul target.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ArchitectureSpec:
    machine: str
    name: str
    family: str
    abi: str
    argument_registers: tuple[str, ...]
    return_register: str
    stack_pointer: str
    link_register: str | None
    stack_alignment: int | None
    control_flow_note: str
    capstone_arch: str | None = None
    capstone_mode_32: str | None = None
    capstone_mode_64: str | None = None
    capstone_mode_common: tuple[str, ...] = ()
    capstone_v9_for_64: bool = False
    capstone_thumb_capable: bool = False
    recognised_only: bool = False


# L'elenco copre le architetture ELF più comuni in CTF, embedded e reverse
# engineering. Alcune macchine ELF rare sono riconosciute ma senza decoder ABI.
_SPECS = [
    ArchitectureSpec(
        "EM_386", "Intel 80386", "x86", "System V i386 / cdecl", (), "EAX", "ESP", None, 16,
        "Argomenti normalmente passati sullo stack; return address sullo stack.",
        "CS_ARCH_X86", "CS_MODE_32",
    ),
    ArchitectureSpec(
        "EM_X86_64", "AMD x86-64", "x86", "System V AMD64", ("RDI", "RSI", "RDX", "RCX", "R8", "R9"),
        "RAX", "RSP", None, 16, "Return address sullo stack; allineamento ABI di 16 byte.",
        "CS_ARCH_X86", None, "CS_MODE_64",
    ),
    ArchitectureSpec(
        "EM_ARM", "ARM 32-bit", "ARM", "AAPCS / EABI (verificare hard-float/soft-float)",
        ("R0", "R1", "R2", "R3"), "R0", "SP", "LR", 8,
        "Il ritorno usa normalmente LR; il prologo può salvarlo nello stack. Stato ARM/Thumb da verificare.",
        "CS_ARCH_ARM", None, None, ("CS_MODE_ARM",), capstone_thumb_capable=True,
    ),
    ArchitectureSpec(
        "EM_AARCH64", "AArch64", "ARM", "AAPCS64", tuple(f"X{i}" for i in range(8)),
        "X0", "SP", "X30 (LR)", 16, "Il ritorno usa X30; i prologhi spesso salvano X29/X30 sullo stack.",
        "CS_ARCH_ARM64",
    ),
    ArchitectureSpec(
        "EM_MIPS", "MIPS", "MIPS", "O32/N32/N64: ABI da determinare dal binario/toolchain",
        ("A0", "A1", "A2", "A3"), "V0", "SP", "RA", 8,
        "Branch delay slot; RA è un registro e può essere salvato sullo stack dal prologo.",
        "CS_ARCH_MIPS", "CS_MODE_MIPS32", "CS_MODE_MIPS64",
    ),
    ArchitectureSpec(
        "EM_PPC", "PowerPC 32-bit", "PowerPC", "System V PowerPC", tuple(f"R{i}" for i in range(3, 11)),
        "R3", "R1", "LR", 16, "Il link register LR è spesso salvato nel frame di stack.",
        "CS_ARCH_PPC", "CS_MODE_32", "CS_MODE_64",
    ),
    ArchitectureSpec(
        "EM_PPC64", "PowerPC 64-bit", "PowerPC", "ELFv1/ELFv2 (verificare e_flags e ABI)",
        tuple(f"R{i}" for i in range(3, 11)), "R3", "R1", "LR", 16,
        "LR salvato nel frame; ELFv1 può usare function descriptor invece di entry point diretto.",
        "CS_ARCH_PPC", "CS_MODE_32", "CS_MODE_64",
    ),
    ArchitectureSpec(
        "EM_SPARC", "SPARC", "SPARC", "SPARC V8 ABI", tuple(f"O{i}" for i in range(0, 6)),
        "O0", "SP/O6", "O7/I7", 8,
        "Register window e semantica ret/restore: il semplice overwrite di uno slot non è universale.",
        "CS_ARCH_SPARC",
    ),
    ArchitectureSpec(
        "EM_SPARCV9", "SPARC V9", "SPARC", "SPARC V9 ABI", tuple(f"O{i}" for i in range(0, 6)),
        "O0", "SP", "O7/I7", 16,
        "Register window, stack bias e semantica di ritorno specifica di SPARC V9.",
        "CS_ARCH_SPARC", capstone_v9_for_64=True,
    ),
    ArchitectureSpec(
        "EM_S390", "IBM S/390 e s390x", "SystemZ", "Linux SystemZ ABI (bitness da ELF)",
        ("R2", "R3", "R4", "R5", "R6"), "R2", "R15", "R14", 8,
        "Return address convenzionalmente in R14; stack frame e linkage area ABI-specifici.",
        "CS_ARCH_SYSZ",
    ),
    ArchitectureSpec(
        "EM_68K", "Motorola 68000", "m68k", "System V m68k", (), "D0", "A7/SP", "A6/FP", 4,
        "Argomenti normalmente sullo stack; return address sullo stack.",
        "CS_ARCH_M68K",
    ),
    ArchitectureSpec(
        "EM_RISCV", "RISC-V", "RISC-V", "RISC-V psABI", tuple(f"A{i}" for i in range(8)),
        "A0", "SP", "RA", 16, "RA è un registro; il prologo può salvarlo sullo stack. Possibili istruzioni compresse.",
        "CS_ARCH_RISCV", "CS_MODE_RISCV32", "CS_MODE_RISCV64",
    ),
    ArchitectureSpec(
        "EM_SH", "SuperH", "SuperH", "SuperH ABI Linux (toolchain-specific)",
        ("R4", "R5", "R6", "R7"), "R0", "R15", "PR", 4,
        "Il procedure register PR contiene il return address e può essere salvato dal prologo.",
        "CS_ARCH_SH", "CS_MODE_SH4", "CS_MODE_SH4",
    ),
    ArchitectureSpec(
        "EM_BPF", "eBPF", "BPF", "Linux eBPF calling convention", tuple(f"R{i}" for i in range(1, 6)),
        "R0", "R10 (frame pointer)", "R0 (exit value)", 8,
        "Bytecode eBPF: non è un normale eseguibile userland con stack di ritorno tradizionale.",
        "CS_ARCH_BPF",
    ),
    ArchitectureSpec(
        "EM_LOONGARCH", "LoongArch", "LoongArch", "LoongArch psABI", tuple(f"A{i}" for i in range(0, 8)),
        "A0", "SP", "RA", 16, "RA è un registro; verificare modello ABI e decoder disponibili.",
        recognised_only=True,
    ),
]

# Macchine ELF note ma non coperte da un decoder Capstone portabile in tutte le
# versioni supportate dal progetto. Restano comunque correttamente etichettate.
_RECOGNISED_ONLY = {
    "EM_IA_64": ("Intel Itanium", "IA-64", "Itanium ABI"),
    "EM_ALPHA": ("DEC Alpha", "Alpha", "Alpha ELF ABI"),
    "EM_PARISC": ("HP PA-RISC", "PA-RISC", "HP-UX/Linux PA-RISC ABI"),
    "EM_NIOS2": ("Altera Nios II", "Nios II", "Nios II ABI"),
    "EM_MICROBLAZE": ("Xilinx MicroBlaze", "MicroBlaze", "MicroBlaze ABI"),
    "EM_AVR": ("Atmel AVR", "AVR", "AVR-GCC ABI"),
    "EM_MSP430": ("TI MSP430", "MSP430", "MSP430 ABI"),
    "EM_ARC_COMPACT": ("ARC", "ARC", "ARC ABI"),
    "EM_ARC_COMPACT2": ("ARCv2", "ARC", "ARCv2 ABI"),
    "EM_CSKY": ("C-SKY", "C-SKY", "C-SKY ABI"),
    "EM_OPENRISC": ("OpenRISC", "OpenRISC", "OpenRISC ABI"),
    "EM_M32R": ("Renesas M32R", "M32R", "M32R ABI"),
    "EM_CRIS": ("Axis CRIS", "CRIS", "CRIS ABI"),
    "EM_XTENSA": ("Cadence Xtensa", "Xtensa", "Xtensa ABI"),
    "EM_TILEGX": ("Tilera TILE-Gx", "TILE-Gx", "TILE-Gx ABI"),
    "EM_TILEPRO": ("Tilera TILEPro", "TILEPro", "TILEPro ABI"),
    "EM_V850": ("Renesas V850", "V850", "V850 ABI"),
    "EM_MMIX": ("MMIX", "MMIX", "MMIX ABI"),
    "EM_MN10300": ("Matsushita MN10300", "MN10300", "MN10300 ABI"),
}

ARCHITECTURES: dict[str, ArchitectureSpec] = {spec.machine: spec for spec in _SPECS}

# Harness ret2win generico con indirizzo già noto e offset verificato.
# Non significa che cyclic, ROP o ret2libc siano disponibili per queste ISA.
RET2WIN_TEMPLATE_MACHINES = {
    "EM_386", "EM_X86_64", "EM_ARM", "EM_AARCH64", "EM_MIPS",
    "EM_PPC", "EM_PPC64", "EM_SPARC", "EM_SPARCV9", "EM_S390",
    "EM_68K", "EM_RISCV", "EM_SH",
}


def architecture_profile(machine: str, bits: int, little_endian: bool) -> dict[str, Any]:
    """Restituisce metadati ABI per la machine ELF, senza importare librerie esterne."""
    spec = ARCHITECTURES.get(machine)
    if spec is not None:
        result = asdict(spec)
        result.update({
            "bits": bits,
            "endianness": "little" if little_endian else "big",
            "recognized": True,
            "decoder_configured": spec.capstone_arch is not None,
            "argument_registers": list(spec.argument_registers),
        })
        return result
    recognised = _RECOGNISED_ONLY.get(machine)
    if recognised:
        name, family, abi = recognised
        return {
            "machine": machine, "name": name, "family": family, "abi": abi,
            "argument_registers": [], "return_register": "da verificare",
            "stack_pointer": "da verificare", "link_register": None,
            "stack_alignment": None,
            "control_flow_note": "Machine ELF riconosciuta; calling convention e disassembler non configurati.",
            "capstone_arch": None, "capstone_mode_32": None, "capstone_mode_64": None,
            "capstone_mode_common": (), "capstone_v9_for_64": False,
            "capstone_thumb_capable": False, "recognised_only": True,
            "bits": bits, "endianness": "little" if little_endian else "big",
            "recognized": True, "decoder_configured": False,
        }
    return {
        "machine": machine, "name": f"Machine ELF non catalogata ({machine})", "family": "sconosciuta",
        "abi": "non identificato", "argument_registers": [], "return_register": "non identificato",
        "stack_pointer": "non identificato", "link_register": None, "stack_alignment": None,
        "control_flow_note": "Machine ELF non presente nel catalogo; non assumere ABI o layout dello stack.",
        "capstone_arch": None, "capstone_mode_32": None, "capstone_mode_64": None,
        "capstone_mode_common": (), "capstone_v9_for_64": False,
        "capstone_thumb_capable": False, "recognised_only": True,
        "bits": bits, "endianness": "little" if little_endian else "big",
        "recognized": False, "decoder_configured": False,
    }


def capstone_configuration(
    machine: str,
    bits: int,
    little_endian: bool,
    *,
    thumb: bool = False,
    riscv_compressed: bool = False,
    capstone_module: Any | None = None,
) -> tuple[int, int, str]:
    """Restituisce (arch, mode, descrizione) usando i simboli disponibili di Capstone.

    Il modulo è iniettabile nei test; se una build Capstone non espone una costante
    necessaria, viene sollevato RuntimeError con una spiegazione leggibile.
    """
    spec = ARCHITECTURES.get(machine)
    if spec is None or spec.capstone_arch is None:
        raise RuntimeError(f"Nessun decoder Capstone configurato per {machine}.")
    if capstone_module is None:
        try:
            import capstone as capstone_module  # type: ignore[no-redef]
        except ImportError as exc:
            raise RuntimeError("Capstone non installato: pip install capstone>=5.0.1") from exc

    arch_value = getattr(capstone_module, spec.capstone_arch, None)
    if arch_value is None and machine == "EM_AARCH64":
        arch_value = getattr(capstone_module, "CS_ARCH_AARCH64", None)
    if arch_value is None:
        raise RuntimeError(f"La build Capstone installata non espone {spec.capstone_arch}.")

    mode = 0
    mode_names: list[str] = []
    if spec.capstone_thumb_capable:
        selected = "CS_MODE_THUMB" if thumb else "CS_MODE_ARM"
        mode_names.append(selected)
    else:
        mode_name = spec.capstone_mode_32 if bits == 32 else spec.capstone_mode_64
        if mode_name:
            mode_names.append(mode_name)
        mode_names.extend(spec.capstone_mode_common)
        if spec.capstone_v9_for_64 and bits == 64:
            mode_names.append("CS_MODE_V9")
    if machine == "EM_RISCV" and riscv_compressed:
        mode_names.append("CS_MODE_RISCVC")

    # RISC-V e MIPS possono usare nomi mode diversi tra release Capstone.
    aliases = {
        "CS_MODE_MIPS32": ("CS_MODE_MIPS32", "CS_MODE_32"),
        "CS_MODE_MIPS64": ("CS_MODE_MIPS64", "CS_MODE_64"),
        "CS_MODE_RISCV32": ("CS_MODE_RISCV32", "CS_MODE_32"),
        "CS_MODE_RISCV64": ("CS_MODE_RISCV64", "CS_MODE_64"),
    }
    used: list[str] = []
    for name in mode_names:
        candidates = aliases.get(name, (name,))
        value = next((getattr(capstone_module, candidate) for candidate in candidates
                      if hasattr(capstone_module, candidate)), None)
        if value is None:
            # I mode base x86/PPC sono obbligatori; una feature opzionale può
            # essere omessa con un avviso nella descrizione.
            if name == "CS_MODE_RISCVC":
                continue
            raise RuntimeError(f"La build Capstone non espone il mode richiesto {name}.")
        mode |= int(value)
        used.append(name)

    if not little_endian:
        big_endian = getattr(capstone_module, "CS_MODE_BIG_ENDIAN", None)
        if big_endian is None:
            raise RuntimeError("La build Capstone non espone CS_MODE_BIG_ENDIAN.")
        mode |= int(big_endian)
        used.append("big-endian")
    elif hasattr(capstone_module, "CS_MODE_LITTLE_ENDIAN"):
        mode |= int(getattr(capstone_module, "CS_MODE_LITTLE_ENDIAN"))

    description = ", ".join(used) if used else "mode predefinito"
    return int(arch_value), mode, description


def supported_architectures() -> list[dict[str, Any]]:
    """Matrice sintetica utile per CLI, GUI e report."""
    result = []
    for machine in sorted(set(ARCHITECTURES) | set(_RECOGNISED_ONLY)):
        if machine in ARCHITECTURES:
            spec = ARCHITECTURES[machine]
            result.append({
                "machine": machine, "name": spec.name, "abi": spec.abi,
                "capstone": spec.capstone_arch is not None,
                "exploit_template": machine in RET2WIN_TEMPLATE_MACHINES,
            })
        else:
            name, _family, abi = _RECOGNISED_ONLY[machine]
            result.append({"machine": machine, "name": name, "abi": abi,
                           "capstone": False, "exploit_template": False})
    return result
