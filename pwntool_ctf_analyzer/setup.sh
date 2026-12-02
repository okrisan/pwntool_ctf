#!/usr/bin/env bash
# Setup guidato di Pwntool CTF Lab per Linux e macOS.
# Installa il progetto nell'ambiente virtuale .venv e, per default, avvia la GUI.
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${ROOT_DIR}/.venv"
LAUNCH_MODE="gui"
LAUNCH_APP=1
INSTALL_SYMBOLIC=1

usage() {
  cat <<'USAGE'
Uso: ./setup.sh [opzioni]

Opzioni:
  --no-launch          Installa le dipendenze ma non avvia l'applicazione
  --cli                Mostra l'help della CLI al termine invece di avviare la GUI
  --without-symbolic   Non installa angr/claripy; analisi, CLI e GUI restano disponibili
  -h, --help           Mostra questo messaggio

Comportamento predefinito: crea .venv, installa le dipendenze runtime e tenta
l'installazione dell'extra simbolico, quindi avvia la GUI.
USAGE
}

while (($#)); do
  case "$1" in
    --no-launch) LAUNCH_APP=0 ;;
    --cli) LAUNCH_MODE="cli" ;;
    --without-symbolic) INSTALL_SYMBOLIC=0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opzione sconosciuta: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

find_python() {
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

PYTHON_BIN="$(find_python)" || {
  echo "Errore: serve Python 3.10 o superiore. Installare Python e ripetere." >&2
  exit 1
}

cd "$ROOT_DIR"

# Interrompe subito se l'archivio è stato estratto in modo incompleto.
REQUIRED_FILES=(
  "pwntool/__init__.py" "pwntool/core.py" "pwntool/gui.py"
  "pwntool/cli.py" "pwntool/models.py" "pyproject.toml"
)
for relpath in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${ROOT_DIR}/${relpath}" ]]; then
    echo "ERRORE: file del progetto mancante: ${relpath}" >&2
    echo "Estrarre nuovamente lo ZIP completo in una cartella nuova e ripetere ./setup.sh" >&2
    exit 2
  fi
done

# Priorità ai moduli contenuti nella cartella del progetto, non a copie omonime.
export PYTHONPATH="${ROOT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
printf '\n== Pwntool CTF Lab setup ==\n' 
printf 'Directory: %s\n' "$ROOT_DIR"
printf 'Python:    %s\n' "$($PYTHON_BIN --version 2>&1)"

if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
  echo "[1/5] Creazione ambiente virtuale ${VENV_DIR}"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
else
  echo "[1/5] Ambiente virtuale esistente: ${VENV_DIR}"
fi

VENV_PY="${VENV_DIR}/bin/python"
echo "[2/5] Aggiornamento strumenti di installazione"
"$VENV_PY" -m pip install --upgrade pip setuptools wheel

echo "[3/5] Installazione dipendenze runtime e applicazione (pwntools, Capstone, pyelftools, PySide6)"
"$VENV_PY" -m pip install -e .

if (( INSTALL_SYMBOLIC )); then
  echo "[4/5] Installazione supporto simbolico opzionale (angr + claripy)"
  if ! "$VENV_PY" -m pip install 'angr>=9.2'; then
    echo "AVVISO: angr non è stato installato. Il resto dell'applicazione è disponibile;" >&2
    echo "         per riprovare usare: .venv/bin/python -m pip install 'angr>=9.2'" >&2
  fi
else
  echo "[4/5] Supporto simbolico saltato su richiesta (--without-symbolic)"
fi

# Controllo import essenziali prima di avviare l'interfaccia.
echo "[5/5] Verifica dipendenze principali"
"$VENV_PY" - <<'PY'
import importlib
import sys
modules = ("elftools", "capstone", "pwn", "PySide6")
missing = []
for module in modules:
    try:
        importlib.import_module(module)
    except Exception as exc:
        missing.append(f"{module}: {exc}")
if missing:
    print("Dipendenze mancanti o non caricabili:", file=sys.stderr)
    print("\n".join(f"  - {item}" for item in missing), file=sys.stderr)
    raise SystemExit(1)
print("Dipendenze runtime principali: OK")
# Controlla anche i moduli dell'applicazione: il setup non deve dire "completato"
# se il package è incompleto o Python sta caricando una copia diversa.
for module in ("pwntool.core", "pwntool.gui", "pwntool.cli"):
    importlib.import_module(module)
import pwntool
print(f"Package applicazione: {pwntool.__file__}")
print("Moduli core/GUI/CLI: OK")
try:
    importlib.import_module("angr")
    print("angr/claripy: disponibili")
except Exception:
    print("angr/claripy: non installati (funzioni simboliche disabilitate)")
PY

cat <<'EOF_INFO'

Setup completato.

Strumenti di sistema facoltativi per i laboratori:
  - GDB + binutils (readelf, objdump, strings): debugging e ispezione approfondita
  - GCC/Clang: compilazione degli esempi C
  - QEMU user-mode: esecuzione locale di ELF non nativi
  - pwndbg/GEF: estensioni GDB facoltative
Questi strumenti non sono installati da pip. Installarli dal gestore pacchetti
proprio sistema operativo; gli script di analisi base e la GUI non li richiedono.
EOF_INFO

if (( LAUNCH_APP )); then
  if [[ "$LAUNCH_MODE" == "gui" ]]; then
    echo "Avvio GUI…"
    exec env PYTHONPATH="$ROOT_DIR${PYTHONPATH:+:$PYTHONPATH}" "$VENV_PY" -m pwntool.gui
  else
    echo "Avvio help CLI…"
    exec env PYTHONPATH="$ROOT_DIR${PYTHONPATH:+:$PYTHONPATH}" "$VENV_PY" -m pwntool --help
  fi
else
  echo "GUI non avviata (--no-launch). Per avviarla: ./avvia_gui.sh"
fi
