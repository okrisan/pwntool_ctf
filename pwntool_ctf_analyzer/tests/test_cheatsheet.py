from __future__ import annotations

import unittest

from pwntool.cheatsheet import get_cheatsheet_entries


class CheatSheetTests(unittest.TestCase):
    def test_entries_have_required_fields(self) -> None:
        entries = get_cheatsheet_entries()
        self.assertGreaterEqual(len(entries), 10)
        for entry in entries:
            self.assertTrue(entry["title"].strip())
            self.assertTrue(entry["category"].strip())
            self.assertIn("# ", entry["content"])

    def test_titles_are_unique(self) -> None:
        titles = [entry["title"] for entry in get_cheatsheet_entries()]
        self.assertEqual(len(titles), len(set(titles)))

    def test_copy_does_not_modify_source_entries(self) -> None:
        first = get_cheatsheet_entries()
        first[0]["title"] = "modificato"
        second = get_cheatsheet_entries()
        self.assertNotEqual(second[0]["title"], "modificato")


if __name__ == "__main__":
    unittest.main()
