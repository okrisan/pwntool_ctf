#!/usr/bin/env bash
# Avvia la GUI usando l'ambiente virtuale del progetto.
set -Eeuo pipefail
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  echo "Ambiente virtuale non trovato. Eseguire prima: ./setup.sh --no-launch" >&2
  exit 1
fi
export PYTHONPATH="${ROOT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
exec "$PYTHON" -m pwntool.gui "$@"
