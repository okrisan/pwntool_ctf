"""Knowledge base Markdown locale, statica e selezionata per livello."""

from __future__ import annotations

from pathlib import Path

from .models import Finding

_KB_DIR = Path(__file__).with_name("knowledge")


def get_knowledge(key: str, level: str = "base") -> str:
    """Carica la scheda statica per tecnica e livello; nessun testo generativo."""
    path = _KB_DIR / f"{key}.md"
    if not path.exists():
        path = _KB_DIR / "generale.md"
    content = path.read_text(encoding="utf-8")
    if level not in {"base", "intermedio", "avanzato"}:
        level = "base"
    return _filter_level(content, level)


def _filter_level(content: str, level: str) -> str:
    """Mantiene introduzione e sezioni fino al livello selezionato."""
    rank = {"base": 1, "intermedio": 2, "avanzato": 3}
    lines = content.splitlines()
    output: list[str] = []
    include = True
    current_rank = 0
    for line in lines:
        if line.startswith("<!-- livello:"):
            marker = line.removeprefix("<!-- livello:").removesuffix(" -->").strip()
            current_rank = rank.get(marker, 0)
            include = current_rank <= rank[level]
            continue
        if include:
            output.append(line)
    return "\n".join(output).strip()


def knowledge_for_findings(findings: list[Finding], level: str) -> dict[str, str]:
    return {item.key: get_knowledge(item.key, level) for item in findings if item.trovata}
