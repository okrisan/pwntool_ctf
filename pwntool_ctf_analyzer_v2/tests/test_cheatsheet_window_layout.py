from __future__ import annotations

import ast
import unittest
from pathlib import Path


class CheatSheetWindowLayoutTests(unittest.TestCase):
    def test_gui_declares_a_separate_non_modal_cheatsheet_window(self) -> None:
        source_path = Path(__file__).parents[1] / "pwntool" / "gui.py"
        source = source_path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        main_window = next(
            node for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == "MainWindow"
        )
        methods = {
            node.name: node for node in main_window.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("_build_cheatsheet_window", methods)
        self.assertIn("_open_cheatsheet_window", methods)
        self.assertIn("QDialog(self, Qt.Window)", source)
        self.assertIn("dialog.setWindowModality(Qt.NonModal)", source)
        self.assertIn('QPushButton("Apri Cheat Sheet")', source)

    def test_cheatsheet_is_not_embedded_as_a_main_tab(self) -> None:
        source_path = Path(__file__).parents[1] / "pwntool" / "gui.py"
        source = source_path.read_text(encoding="utf-8")
        self.assertNotIn('self.tabs.addTab(tab, "Cheat Sheet")', source)


if __name__ == "__main__":
    unittest.main()
