"""Orchestrazione del core condiviso da CLI e GUI."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from .detectors import run_detectors
from .disasm import disassembly_preview
from .models import AnalysisResult
from .recon import analyze_binary
from .report import render_markdown


def analyze(binary_path: str | Path, libc_path: str | Path | None = None,
            level: str = "base", log: Callable[[str], None] | None = None) -> AnalysisResult:
    if level not in {"base", "intermedio", "avanzato"}:
        raise ValueError("Il livello deve essere base, intermedio o avanzato.")
    emit = log or (lambda _message: None)
    emit("[1/4] Ricognizione ELF…")
    recon = analyze_binary(binary_path, libc_path)
    emit("[2/4] Esecuzione detector euristici…")
    findings = run_detectors(recon)
    emit("[3/4] Anteprima disassembly…")
    disassembly = disassembly_preview(recon.path)
    emit("[4/4] Composizione report e knowledge base…")
    result = AnalysisResult(recon=recon, findings=findings, disassembly=disassembly, level=level)
    result.report_markdown = render_markdown(result)
    emit("Analisi completata.")
    return result
