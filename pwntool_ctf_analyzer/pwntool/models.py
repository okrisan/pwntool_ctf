"""Modelli condivisi tra CLI, GUI e moduli di analisi."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class ChecksecInfo:
    nx: str = "sconosciuto"
    pie: str = "sconosciuto"
    relro: str = "sconosciuto"
    canary: str = "sconosciuto"
    fortify: str = "sconosciuto"


@dataclass(slots=True)
class ReconInfo:
    path: str
    file_size: int
    file_type: str
    architecture: str
    bits: int
    endian: str
    is_dynamic: bool
    interpreter: str | None
    checksec: ChecksecInfo
    imported_symbols: list[str] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    libc_path: str | None = None
    libc_versions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    machine: str = "unknown"
    abi: str = "non identificato"
    argument_registers: list[str] = field(default_factory=list)
    return_register: str | None = None
    stack_pointer: str | None = None
    link_register: str | None = None
    stack_alignment: int | None = None
    control_flow_note: str = ""
    architecture_support: str = "ricognizione parziale"


@dataclass(slots=True)
class Finding:
    key: str
    title: str
    trovata: bool
    confidenza: float
    dettagli: list[str] = field(default_factory=list)
    limitazione: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AnalysisResult:
    recon: ReconInfo
    findings: list[Finding]
    disassembly: list[str] = field(default_factory=list)
    level: str = "base"
    report_markdown: str = ""
    exploit_technique: str | None = None
    exploit_script: str | None = None
    symbolic_target: str | None = None
    symbolic_input_hex: str | None = None
    symbolic_steps: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "recon": asdict(self.recon),
            "findings": [item.to_dict() for item in self.findings],
            "disassembly": self.disassembly,
            "level": self.level,
            "report_markdown": self.report_markdown,
            "exploit_technique": self.exploit_technique,
            "exploit_script": self.exploit_script,
            "symbolic_target": self.symbolic_target,
            "symbolic_input_hex": self.symbolic_input_hex,
            "symbolic_steps": self.symbolic_steps,
        }
