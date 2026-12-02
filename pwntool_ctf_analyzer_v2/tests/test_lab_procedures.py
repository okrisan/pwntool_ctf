from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pwntool.cheatsheet import get_cheatsheet_entries
from pwntool.lab_procedures import (
    LAB_PROCEDURES,
    build_local_command,
    display_command,
    get_command_ids,
)


class LabProcedureTests(unittest.TestCase):
    def test_every_cheatsheet_entry_has_guided_steps(self) -> None:
        entries = get_cheatsheet_entries()
        self.assertGreaterEqual(len(entries), 10)
        for entry in entries:
            self.assertTrue(entry.get("steps"), entry["title"])
            for step in entry["steps"]:
                self.assertIn(step["mode"], {"automatico", "guidato", "manuale"})
                if step["action"] == "run_command":
                    self.assertIn(step.get("command_id"), get_command_ids())
                self.assertIn(step["action"], {
                    "analyze", "run_command", "find_offset", "open_exploit",
                    "show_abi", "show_disasm", "symbolic", "show_report", "manual",
                })

    def test_procedure_titles_match_cheatsheet(self) -> None:
        titles = {entry["title"] for entry in get_cheatsheet_entries()}
        self.assertEqual(titles, set(LAB_PROCEDURES))

    def test_command_allowlist_is_known_and_formats_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "challenge with spaces"
            binary.write_bytes(b"not actually executed")
            displayed = display_command("readelf_header", binary)
            self.assertIn("readelf", displayed)
            self.assertIn(str(binary.resolve()), displayed)
            self.assertIn("-h", displayed)
            with self.assertRaises(ValueError):
                build_local_command("arbitrary_shell", binary)

    def test_build_command_requires_existing_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.elf"
            with self.assertRaises(FileNotFoundError):
                build_local_command("file", missing)

    def test_only_fixed_command_ids_are_exported(self) -> None:
        ids = get_command_ids()
        self.assertIn("readelf_header", ids)
        self.assertIn("gdb_functions", ids)
        self.assertIn("ropgadget", ids)
        self.assertNotIn("bash", ids)


if __name__ == "__main__":
    unittest.main()
