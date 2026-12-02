import tempfile
import threading
import unittest
from pathlib import Path

from pwntool.symbolic import SymbolicExecutionError, find_input_to_symbol


class SymbolicCancellationTests(unittest.TestCase):
    def test_cancelled_before_start(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "dummy"
            binary.write_bytes(b"not actually loaded because cancellation is immediate")
            cancel = threading.Event()
            cancel.set()
            with self.assertRaisesRegex(SymbolicExecutionError, "annullata"):
                find_input_to_symbol(binary, "win", cancel_event=cancel)


if __name__ == "__main__":
    unittest.main()
