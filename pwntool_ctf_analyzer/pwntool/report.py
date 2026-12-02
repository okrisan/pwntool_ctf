"""Creazione report Markdown e JSON."""

from __future__ import annotations

import json
from pathlib import Path

from .knowledge import get_knowledge, knowledge_for_findings
from .models import AnalysisResult
from .templates import build_validation_worksheet


def render_markdown(result: AnalysisResult) -> str:
    r = result.recon
    lines = [
        "# Report Pwntool CTF Triage",
        "",
        "> I detector sono euristici. Un eventuale script incluso è un template didattico, non una prova di exploitabilità né una verifica di successo.",
        "",
        "## Ricognizione",
        "",
        f"- **File:** `{r.path}`",
        f"- **Dimensione:** {r.file_size:,} byte",
        f"- **Tipo ELF:** {r.file_type}",
        f"- **Architettura:** {r.architecture} ({r.bits} bit, {r.endian})",
        f"- **Machine ELF:** `{r.machine}`",
        f"- **ABI di riferimento:** {r.abi}",
        f"- **Registri argomento:** {', '.join(r.argument_registers) or 'ABI-specific / stack'}",
        f"- **Registro risultato:** {r.return_register or 'n/d'}",
        f"- **Stack pointer:** {r.stack_pointer or 'n/d'}",
        f"- **Link/return register:** {r.link_register or 'non specificato'}",
        f"- **Allineamento stack ABI:** {r.stack_alignment if r.stack_alignment is not None else 'da verificare'}",
        f"- **Supporto tool:** {r.architecture_support}",
        f"- **Nota control-flow:** {r.control_flow_note}",
        f"- **Dinamico:** {'sì' if r.is_dynamic else 'no/non rilevato'}",
        f"- **Interprete:** `{r.interpreter or 'non presente'}`",
        "",
        "### Checksec",
        "",
        "| Protezione | Stato |",
        "|---|---|",
        f"| NX | {r.checksec.nx} |",
        f"| PIE | {r.checksec.pie} |",
        f"| RELRO | {r.checksec.relro} |",
        f"| Canary | {r.checksec.canary} |",
        f"| Fortify | {r.checksec.fortify} |",
        "",
        "## Detector",
        "",
    ]
    active = [item for item in result.findings if item.trovata]
    if not active:
        lines.append("Nessun indizio rilevato dai detector correnti.")
    else:
        lines.append("| Detector | Confidenza euristica | Esito |")
        lines.append("|---|---:|---|")
        for item in result.findings:
            lines.append(f"| {item.title} | {item.confidenza:.0%} | {'indizio' if item.trovata else 'non rilevato'} |")
        lines.append("")
        for item in active:
            lines.append(f"### {item.title}")
            for detail in item.dettagli:
                lines.append(f"- {detail}")
            lines.append(f"- **Limite:** {item.limitazione}")
            lines.append("")

    if r.warnings:
        lines += ["## Avvertenze", ""] + [f"- {warning}" for warning in r.warnings] + [""]

    if r.imported_symbols:
        lines += ["## Simboli importati (campione)", "", ", ".join(f"`{x}`" for x in r.imported_symbols[:100]), ""]
    if r.symbols:
        lines += ["## Simboli (campione)", "", ", ".join(f"`{x}`" for x in r.symbols[:100]), ""]
    if r.libc_path:
        lines += ["## Libc fornita", "", f"- Percorso: `{r.libc_path}`", f"- Versioni GLIBC rilevate: {', '.join(r.libc_versions) or 'non rilevate'}", ""]

    lines += ["## Riferimenti ABI multi-architettura", "", get_knowledge("architecture_abi", result.level), ""]
    lines += ["## Knowledge base", ""]
    kb = knowledge_for_findings(result.findings, result.level)
    for key, content in kb.items():
        lines += [f"### Scheda: {key}", "", content, ""]

    if result.symbolic_target and result.symbolic_input_hex:
        lines += [
            "## Risultato esecuzione simbolica (angr)",
            "",
            f"- **Target:** `{result.symbolic_target}`",
            f"- **Step:** {result.symbolic_steps if result.symbolic_steps is not None else 'n/d'}",
            "- **Input candidato (hex):**",
            "",
            f"`{result.symbolic_input_hex}`",
            "",
            "> Input candidato, non verificato sul processo reale; controllare byte consumati e framing.",
            "",
        ]

    if result.exploit_script:
        lines += [
            "## Script pwntools generato",
            "",
            f"- **Tecnica:** {result.exploit_technique or 'non specificata'}",
            "- **Stato:** generato da template; non verificato automaticamente.",
            "",
            "```python",
            result.exploit_script.rstrip(),
            "```",
            "",
        ]

    lines += ["## Scheda di verifica manuale", "", build_validation_worksheet(result), ""]
    return "\n".join(lines)



def ensure_output_not_source(result: AnalysisResult, output_path: str | Path) -> Path:
    """Evita che un export sovrascriva il binario ELF o la libc analizzati."""
    target = Path(output_path).expanduser().resolve()
    protected = {Path(result.recon.path).expanduser().resolve()}
    if result.recon.libc_path:
        protected.add(Path(result.recon.libc_path).expanduser().resolve())
    if target in protected:
        raise ValueError(f"Il file di output coincide con un input protetto: {target}")
    return target


def save_markdown(result: AnalysisResult, output_path: str | Path) -> Path:
    target = ensure_output_not_source(result, output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result.report_markdown or render_markdown(result), encoding="utf-8")
    return target


def save_json(result: AnalysisResult, output_path: str | Path) -> Path:
    target = ensure_output_not_source(result, output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return target
