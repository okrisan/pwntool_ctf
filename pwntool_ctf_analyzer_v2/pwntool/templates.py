"""Genera una scheda di verifica manuale, non codice di exploit."""

from __future__ import annotations

import shlex

from .models import AnalysisResult


def build_validation_worksheet(result: AnalysisResult) -> str:
    quoted_path = shlex.quote(result.recon.path)
    lines = [
        "# Scheda di verifica manuale (CTF/laboratorio)",
        "",
        f"- Binario: `{result.recon.path}`",
        f"- Architettura: {result.recon.architecture}, {result.recon.bits} bit, {result.recon.endian}",
        "",
        "## Evidenze da verificare",
    ]
    active = [item for item in result.findings if item.trovata]
    if not active:
        lines.append("Nessun detector ha rilevato indizi con le euristiche attuali.")
    for item in active:
        lines.append(f"### {item.title} — confidenza euristica {item.confidenza:.0%}")
        for detail in item.dettagli:
            lines.append(f"- {detail}")
        lines.append(f"- Limite: {item.limitazione}")
    lines += [
        "",
        "## Comandi di ispezione non distruttiva",
        "",
        "```bash",
        f"file -- {quoted_path}",
        f"readelf -h -l -S -d -- {quoted_path}",
        f"readelf -Ws -- {quoted_path}",
        f"strings -a -- {quoted_path} | less",
        f"objdump -d -M intel -- {quoted_path} | less",
        "```",
        "",
        "> I comandi sopra ispezionano il file. Non avviano il binario e non generano payload.",
        "",
        "## Appunti del revisore",
        "",
        "- Punto d'ingresso dei dati:",
        "- Dimensione/limite del buffer o dell'oggetto:",
        "- Provenienza dei dati:",
        "- Condizioni di raggiungibilità:",
        "- Mitigazioni confermate nell'ambiente runtime:",
        "- Ipotesi ancora da verificare:",
        "",
    ]
    return "\n".join(lines)
