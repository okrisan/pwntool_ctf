"""CLI per analisi ELF e generazione di exploit didattici CTF."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from .core import analyze
from .architectures import supported_architectures
from .report import render_markdown, save_json, save_markdown
from .symbolic import SymbolicExecutionError, find_input_to_symbol
from .solver import (
    ExploitGenerationError,
    build_ret2libc_script,
    build_ret2win_script,
    build_format_string_write_script,
    discover_offset_local,
    save_exploit_script,
)


def _positive_int(value: str) -> int:
    try:
        parsed = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Inserire un intero (decimale o 0x...) ") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("Il valore deve essere positivo")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwntool",
        description="Analisi ELF e laboratorio di Binary Exploitation per challenge CTF autorizzate.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("binary", nargs="?", help="Percorso del binario ELF da analizzare")
    parser.add_argument("--list-architectures", action="store_true",
                        help="Mostra le architetture ELF riconosciute e le capacità configurate")
    parser.add_argument("--libc", help="Percorso della libc del laboratorio (necessaria per ret2libc)")
    parser.add_argument("--level", choices=("base", "intermedio", "avanzato"), default="base",
                        help="Livello dei contenuti della knowledge base")
    parser.add_argument("--out", help="Salva un report Markdown nel percorso indicato")
    parser.add_argument("--json", dest="json_out", help="Salva anche il risultato strutturato in JSON")

    exploit = parser.add_argument_group("Generazione exploit didattico")
    exploit.add_argument("--generate", choices=("ret2win", "ret2libc", "format-write"),
                         help="Genera uno script pwntools per ret2win, ret2libc o format-string write")
    exploit.add_argument("--offset", type=_positive_int,
                         help="Offset fino al return address; in alternativa usare --find-offset")
    exploit.add_argument("--find-offset", action="store_true",
                         help="Cerca l'offset con cyclic/corefile eseguendo una volta il binario in locale")
    exploit.add_argument("--pattern-length", type=_positive_int, default=4096,
                         help="Lunghezza del pattern cyclic per la ricerca offset")
    exploit.add_argument("--symbol", default="win", help="Simbolo obiettivo per ret2win")
    exploit.add_argument("--prompt", default="", help="Prompt testuale prima dell'input, ad esempio 'Input: '")
    exploit.add_argument("--pie-base", type=lambda value: int(value, 0),
                         help="Base runtime verificata per un ELF PIE (ret2win)")
    exploit.add_argument("--align-stack", action="store_true",
                         help="Inserisce un gadget ret per l'allineamento stack amd64")
    exploit.add_argument("--address-adjustment", type=lambda value: int(value, 0), default=0,
                         help="Aggiustamento manuale dell'indirizzo obiettivo per ABI non x86 (verificare nel debugger)")
    exploit.add_argument("--fmt-address", type=lambda value: int(value, 0),
                         help="Indirizzo scrivibile assoluto per format-write (ELF non-PIE)")
    exploit.add_argument("--fmt-value", type=lambda value: int(value, 0),
                         help="Valore da scrivere con format-write")
    exploit.add_argument("--fmt-write-size", choices=("byte", "short", "int", "long"), default="short",
                         help="Granularità della scrittura format-string")
    exploit.add_argument("--exploit-out", help="Percorso dello script .py generato")
    exploit.add_argument("--remote", metavar="HOST:PORT",
                         help="Target CTF remoto esplicitamente autorizzato; passato allo script generato")
    exploit.add_argument("--qemu", help="Emulatore user-mode locale per eseguire ELF di altra architettura")
    exploit.add_argument("--sysroot", help="Sysroot locale passato a QEMU user-mode con -L")
    exploit.add_argument("--run", action="store_true",
                         help="Esegue lo script generato; locale se --remote non è specificato")
    symbolic = parser.add_argument_group("Esecuzione simbolica opzionale (angr)")
    symbolic.add_argument("--angr-target", help="Cerca input stdin che raggiunga il simbolo indicato")
    symbolic.add_argument("--angr-input-out", help="Salva l'input simbolico candidato in un file binario")
    symbolic.add_argument("--angr-max-input", type=_positive_int, default=128,
                          help="Numero massimo di byte simbolici stdin")
    symbolic.add_argument("--angr-max-steps", type=_positive_int, default=1500,
                          help="Numero massimo di step simbolici")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_architectures:
        print("Architetture ELF nel catalogo:")
        print(f"{'Machine':18} {'Nome':22} {'Capstone':10} {'Ret2win lab':12} ABI")
        for item in supported_architectures():
            capstone_status = "sì" if item["capstone"] else "no"
            exploit_status = "sì" if item["exploit_template"] else "no"
            print(f"{item['machine']:18} {item['name'][:22]:22} {capstone_status:10} {exploit_status:12} {item['abi']}")
        print("\nNota: riconoscimento, disassembly e generazione exploit sono capacità separate.")
        return 0
    if not args.binary:
        parser.error("specificare un binario ELF oppure usare --list-architectures")
    if args.find_offset and args.generate == "format-write":
        parser.error("Per format-write --offset è l'indice degli argomenti; non usare --find-offset")
    if args.run and not args.generate:
        parser.error("--run richiede --generate nello stesso comando")
    try:
        result = analyze(
            args.binary, args.libc, args.level,
            log=lambda message: print(message, file=sys.stderr),
        )
        recon = result.recon
        print(f"\nFile: {recon.path}")
        print(f"Architettura: {recon.architecture}, {recon.bits} bit, {recon.endian} ({recon.machine})")
        print(f"ABI: {recon.abi}")
        print(f"Registri argomento: {', '.join(recon.argument_registers) or 'ABI-specific / stack'}")
        print(f"Return register: {recon.return_register}; SP: {recon.stack_pointer}; LR: {recon.link_register or 'n/d'}")
        print(f"Allineamento stack: {recon.stack_alignment or 'da verificare'}")
        print(f"Supporto: {recon.architecture_support}")
        print(f"Control flow: {recon.control_flow_note}")
        print("Checksec:")
        for name in ("nx", "pie", "relro", "canary", "fortify"):
            print(f"  {name.upper():8} {getattr(recon.checksec, name)}")
        print("\nDetector (confidenza euristica):")
        for item in result.findings:
            status = "INDIZIO" if item.trovata else "non rilevato"
            print(f"  {item.confidenza:5.0%}  {status:12} {item.title}")
            for detail in item.dettagli:
                print(f"         - {detail}")
        if recon.warnings:
            print("\nAvvertenze:")
            for warning in recon.warnings:
                print(f"  - {warning}")
        if args.angr_input_out and not args.angr_target:
            parser.error("--angr-input-out richiede --angr-target")
        if args.angr_target:
            if args.remote:
                parser.error("La ricerca angr è locale e non invia input a target remoti")
            symbolic_result = find_input_to_symbol(
                recon.path, args.angr_target,
                max_input=args.angr_max_input, max_steps=args.angr_max_steps,
            )
            symbolic_output = Path(args.angr_input_out or f"{Path(recon.path).stem}_{args.angr_target}.input.bin")
            symbolic_output = symbolic_output.expanduser().resolve()
            protected_inputs = {Path(recon.path).resolve()}
            if recon.libc_path:
                protected_inputs.add(Path(recon.libc_path).resolve())
            if symbolic_output in protected_inputs:
                raise SymbolicExecutionError("Il file input simbolico non può sovrascrivere binario o libc analizzati.")
            symbolic_output.parent.mkdir(parents=True, exist_ok=True)
            symbolic_output.write_bytes(symbolic_result.payload)
            result.symbolic_target = symbolic_result.target_symbol
            result.symbolic_input_hex = symbolic_result.payload.hex()
            result.symbolic_steps = symbolic_result.steps
            result.report_markdown = render_markdown(result)
            print(f"\n[+] Input simbolico candidato: {symbolic_output}")
            print(f"    Target {symbolic_result.target_symbol} @ {hex(symbolic_result.target_address)}; "
                  f"{len(symbolic_result.payload)} byte; {symbolic_result.steps} step.")
            print(f"    Nota: {symbolic_result.note}")

        offset = args.offset
        if args.find_offset:
            if args.remote:
                parser.error("--find-offset è solo locale: non invia pattern a servizi remoti")
            if recon.bits not in {32, 64} or recon.architecture not in {"Intel 80386", "AMD x86-64"}:
                raise ExploitGenerationError(
                    "Ricerca cyclic/corefile automatica attualmente disponibile solo per x86/x86-64. "
                    "Su ARM/MIPS/PPC/RISC-V ricavare il valore del registro di ritorno dal debugger "
                    "e verificare manualmente l'offset con il pattern cyclic."
                )
            print("\n[+] Ricerca offset locale: avvio controllato del binario e pattern cyclic…")
            offset = discover_offset_local(
                recon.path, recon.bits, prompt=args.prompt, pattern_length=args.pattern_length,
            )
            print(f"[+] Offset candidato: {offset} byte (verificare nel debugger prima dell'uso).")

        exploit_path: Path | None = None
        if args.generate:
            if offset is None:
                parser.error("Per --generate specificare --offset oppure --find-offset")
            if args.generate == "ret2win":
                script = build_ret2win_script(
                    recon.path, offset, symbol=args.symbol, prompt=args.prompt,
                    pie_base=args.pie_base, align_stack=args.align_stack,
                    address_adjustment=args.address_adjustment,
                )
            elif args.generate == "ret2libc":
                if not args.libc:
                    parser.error("--generate ret2libc richiede --libc con la libc esatta del laboratorio")
                script = build_ret2libc_script(recon.path, args.libc, offset, prompt=args.prompt)
            else:
                if args.fmt_address is None or args.fmt_value is None:
                    parser.error("format-write richiede --fmt-address e --fmt-value")
                script = build_format_string_write_script(
                    recon.path, offset, args.fmt_address, args.fmt_value,
                    write_size=args.fmt_write_size, prompt=args.prompt,
                )
            default_name = f"exploit_{args.generate}.py"
            protected = (recon.path, args.libc) if args.libc else (recon.path,)
            if "LOCAL_ONLY_TEMPLATE = True" in script and args.remote:
                parser.error("Il template ret2win multi-architettura è locale: non accetta target remoti.")
            exploit_path = save_exploit_script(script, args.exploit_out or default_name, protected_paths=protected)
            result.exploit_technique = args.generate
            result.exploit_script = script
            result.report_markdown = render_markdown(result)
            print(f"\n[+] Script pwntools generato: {exploit_path}")
            print("    Rivedere offset, prompt, simboli, libc e assunzioni prima dell'esecuzione.")
            if args.remote and not args.run:
                print(f"    Per usare il target esplicito: python {exploit_path} --remote {args.remote}")

        if (args.qemu or args.sysroot) and not args.generate:
            parser.error("--qemu/--sysroot richiedono la generazione di un template ret2win multi-architettura")
        if (args.qemu or args.sysroot) and result.exploit_script and "LOCAL_ONLY_TEMPLATE = True" not in result.exploit_script:
            parser.error("--qemu/--sysroot sono supportati solo dal template ret2win ABI multi-architettura")
        if args.run:
            if exploit_path is None:
                parser.error("--run richiede --generate nello stesso comando")
            if args.remote:
                print(f"\n[!] Esecuzione verso il target esplicitamente indicato: {args.remote}")
                command = [sys.executable, str(exploit_path), "--remote", args.remote]
            else:
                print("\n[+] Esecuzione locale del challenge selezionato…")
                command = [sys.executable, str(exploit_path)]
                if args.qemu:
                    command.extend(["--qemu", args.qemu])
                if args.sysroot:
                    command.extend(["--sysroot", args.sysroot])
            run_code = subprocess.call(command, cwd=str(exploit_path.parent))
        else:
            run_code = 0

        if args.remote and not args.generate:
            print("\nNota: --remote da solo non apre connessioni; è usato solo dallo script exploit generato.")
        if args.out:
            output = save_markdown(result, args.out)
            print(f"\nReport Markdown salvato: {output}")
        if args.json_out:
            output = save_json(result, args.json_out)
            print(f"JSON salvato: {output}")
        print("\nAnalisi completata. Le percentuali sono punteggi euristici, non probabilità statistiche.")
        return run_code
    except (OSError, ValueError, ExploitGenerationError, SymbolicExecutionError) as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # protezione dell'entrypoint
        print(f"Errore inatteso: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
