"""Ricerca simbolica opzionale con angr/claripy.

La routine cerca un percorso verso un simbolo nominato nel binario locale.
Gestisce anche stati con instruction pointer simbolico, imponendo IP == target
solo nello stato candidato. Non effettua connessioni di rete.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from threading import Event


class SymbolicExecutionError(RuntimeError):
    """Errore o limite della ricerca simbolica."""


@dataclass(slots=True)
class SymbolicInputResult:
    target_symbol: str
    target_address: int
    steps: int
    payload: bytes
    note: str


def find_input_to_symbol(
    binary_path: str | Path,
    target_symbol: str,
    max_input: int = 128,
    max_steps: int = 1500,
    cancel_event: Event | None = None,
) -> SymbolicInputResult:
    """Cerca input stdin che raggiunga una funzione locale per nome.

    angr è una dipendenza opzionale perché è voluminosa. La ricerca è limitata
    da max_input e max_steps; programmi con protocolli complessi o molte
    dipendenze esterne possono richiedere hooking e modellazione manuale.
    """
    if cancel_event is not None and cancel_event.is_set():
        raise SymbolicExecutionError("Ricerca simbolica annullata.")
    if max_input < 1 or max_input > 4096:
        raise SymbolicExecutionError("max_input deve essere compreso tra 1 e 4096 byte.")
    if max_steps < 1 or max_steps > 100_000:
        raise SymbolicExecutionError("max_steps deve essere compreso tra 1 e 100000.")

    path = Path(binary_path).expanduser().resolve()
    if not path.is_file():
        raise SymbolicExecutionError(f"Binario non trovato: {path}")
    if not target_symbol.strip():
        raise SymbolicExecutionError("Specificare un simbolo obiettivo, ad esempio win.")

    try:
        import angr
        import claripy
    except ImportError as exc:  # pragma: no cover - dipendenza opzionale
        raise SymbolicExecutionError(
            "angr/claripy non sono installati. Installarli con: pip install -e '.[symbolic]'"
        ) from exc

    try:
        project = angr.Project(str(path), auto_load_libs=False)
        symbol = project.loader.find_symbol(target_symbol)
        if symbol is None:
            symbol = project.loader.main_object.get_symbol(target_symbol)
        if symbol is None:
            raise SymbolicExecutionError(
                f"Simbolo '{target_symbol}' non trovato. Il binario potrebbe essere stripped."
            )
        target_address = int(symbol.rebased_addr)

        symbolic_stdin = claripy.BVS("pwntool_stdin", max_input * 8)
        stdin_stream = angr.SimFileStream(
            name="stdin", content=symbolic_stdin, has_end=True
        )
        state = project.factory.full_init_state(
            args=[str(path)],
            stdin=stdin_stream,
            add_options={angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY},
        )
        manager = project.factory.simgr(state, save_unconstrained=True)

        found_state = None
        steps = 0
        for steps in range(1, max_steps + 1):
            if cancel_event is not None and cancel_event.is_set():
                raise SymbolicExecutionError("Ricerca simbolica annullata.")
            # Stato già arrivato al simbolo obiettivo.
            for candidate in manager.active:
                if candidate.addr == target_address:
                    found_state = candidate
                    break
            if found_state is not None:
                break

            # Un overwrite del return address può produrre un IP simbolico.
            # Lo vincoliamo al simbolo richiesto solo in una copia del candidato.
            for candidate in manager.stashes.get("unconstrained", []):
                try:
                    instruction_pointer = candidate.regs.ip
                    if candidate.solver.symbolic(instruction_pointer):
                        constrained = candidate.copy()
                        constrained.add_constraints(constrained.regs.ip == target_address)
                        if constrained.solver.satisfiable():
                            found_state = constrained
                            break
                except Exception:
                    continue
            if found_state is not None:
                break

            if not manager.active:
                break
            manager.step()

        if found_state is None:
            active_count = len(manager.active)
            unconstrained_count = len(manager.stashes.get("unconstrained", []))
            raise SymbolicExecutionError(
                f"Nessun percorso al simbolo '{target_symbol}' entro {steps} step. "
                f"Stati attivi: {active_count}; unconstrained: {unconstrained_count}. "
                "Aumentare max_input/max_steps oppure modellare manualmente gli input e le librerie."
            )

        payload = found_state.solver.eval(symbolic_stdin, cast_to=bytes)
        return SymbolicInputResult(
            target_symbol=target_symbol,
            target_address=target_address,
            steps=steps,
            payload=payload,
            note=(
                "Input stdin simbolico candidato. Verificare il framing e ridurre eventuali "
                "byte finali non consumati prima dell'uso nel challenge."
            ),
        )
    except SymbolicExecutionError:
        raise
    except Exception as exc:
        raise SymbolicExecutionError(f"Esecuzione simbolica non riuscita: {exc}") from exc
