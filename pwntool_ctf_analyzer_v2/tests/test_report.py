import tempfile
import unittest
from pathlib import Path

from pwntool.models import AnalysisResult, ChecksecInfo, Finding, ReconInfo
from pwntool.report import save_json, save_markdown


class ReportSafetyTests(unittest.TestCase):
    def make_result(self, binary: Path, libc: Path | None = None) -> AnalysisResult:
        recon = ReconInfo(
            path=str(binary), file_size=1, file_type="ET_EXEC", architecture="AMD x86-64",
            bits=64, endian="little-endian", is_dynamic=True, interpreter="/lib64/ld-linux",
            checksec=ChecksecInfo(), libc_path=str(libc) if libc else None,
        )
        return AnalysisResult(recon=recon, findings=[Finding("stack_overflow", "Stack overflow", False, 0.0)])

    def test_markdown_and_json_cannot_overwrite_binary(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "challenge"
            binary.write_bytes(b"ELF")
            result = self.make_result(binary)
            with self.assertRaises(ValueError):
                save_markdown(result, binary)
            with self.assertRaises(ValueError):
                save_json(result, binary)
            self.assertEqual(binary.read_bytes(), b"ELF")

    def test_markdown_cannot_overwrite_libc(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "challenge"
            libc = Path(folder) / "libc.so.6"
            binary.write_bytes(b"ELF")
            libc.write_bytes(b"LIBC")
            result = self.make_result(binary, libc)
            with self.assertRaises(ValueError):
                save_markdown(result, libc)
            self.assertEqual(libc.read_bytes(), b"LIBC")


if __name__ == "__main__":
    unittest.main()
