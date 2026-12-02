import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pwntool.solver import (
    ExploitGenerationError,
    build_ret2libc_script,
    build_ret2win_script,
    build_format_string_write_script,
    save_exploit_script,
)


BASE_PROFILE = {
    "path": "/tmp/ctf-challenge",
    "machine": "EM_X86_64",
    "bits": 64,
    "little_endian": True,
    "pie": False,
    "symbols": {"win": 0x401234, "main": 0x401100},
    "functions": {"win", "main"},
    "imports": {"puts"},
    "canary": False,
}


class SolverTests(unittest.TestCase):
    def test_ret2win_template_compiles(self):
        with patch("pwntool.solver._elf_profile", return_value=BASE_PROFILE):
            code = build_ret2win_script("/tmp/ctf-challenge", 72, prompt="Input: ", align_stack=True)
        compile(code, "generated_ret2win.py", "exec")
        self.assertIn("OFFSET = 72", code)
        self.assertIn("TARGET_SYMBOL = 'win'", code)
        self.assertIn("--remote", code)
        self.assertIn("ALIGN_STACK = True", code)

    def test_ret2win_refuses_canary(self):
        profile = dict(BASE_PROFILE, canary=True)
        with patch("pwntool.solver._elf_profile", return_value=profile):
            with self.assertRaises(ExploitGenerationError):
                build_ret2win_script("/tmp/ctf-challenge", 72)

    def test_ret2win_pie_requires_runtime_base_in_generated_script(self):
        profile = dict(BASE_PROFILE, pie=True)
        with patch("pwntool.solver._elf_profile", return_value=profile):
            code = build_ret2win_script("/tmp/ctf-challenge", 72)
        self.assertIn("per un target remoto specificare --base verificata", code)
        self.assertIn("local_pie_base", code)

    def test_ret2libc_template_compiles(self):
        with tempfile.TemporaryDirectory() as folder:
            libc = Path(folder) / "libc.so.6"
            libc.write_bytes(b"placeholder: the generated script resolves it at runtime")
            libc_profile = dict(BASE_PROFILE, symbols={"puts": 0x700010, "system": 0x700020, "exit": 0x700030},
                                functions={"puts", "system", "exit"})
            with patch("pwntool.solver._elf_profile", side_effect=[BASE_PROFILE, libc_profile]):
                code = build_ret2libc_script("/tmp/ctf-challenge", libc, 72)
            compile(code, "generated_ret2libc.py", "exec")
            self.assertIn("stage1", code)
            self.assertIn("stage2", code)
            self.assertIn("libc.address = puts_leak - puts_offset", code)

    def test_output_cannot_overwrite_protected_binary(self):
        with tempfile.TemporaryDirectory() as folder:
            protected = Path(folder) / "challenge"
            protected.write_bytes(b"original")
            with self.assertRaises(ExploitGenerationError):
                save_exploit_script("print('x')", protected, protected_paths=(protected,))
            self.assertEqual(protected.read_bytes(), b"original")

    def test_ret2libc_rejects_pie(self):
        profile = dict(BASE_PROFILE, pie=True)
        with tempfile.TemporaryDirectory() as folder:
            libc = Path(folder) / "libc.so.6"
            libc.write_bytes(b"placeholder")
            libc_profile = dict(BASE_PROFILE, symbols={"puts": 0x700010, "system": 0x700020, "exit": 0x700030},
                                functions={"puts", "system", "exit"})
            with patch("pwntool.solver._elf_profile", side_effect=[profile, libc_profile]):
                with self.assertRaises(ExploitGenerationError):
                    build_ret2libc_script("/tmp/ctf-challenge", libc, 72)

    def test_format_string_template_compiles(self):
        with patch("pwntool.solver._elf_profile", return_value=BASE_PROFILE):
            code = build_format_string_write_script(
                "/tmp/ctf-challenge", 6, 0x404040, 0xCAFE, write_size="short",
                prompt="Input: ",
            )
        compile(code, "generated_format_write.py", "exec")
        self.assertIn("FORMAT_OFFSET = 6", code)
        self.assertIn("TARGET_ADDRESS = 0x404040", code)
        self.assertIn("VALUE = 0xcafe", code)
        self.assertIn("fmtstr_payload", code)

    def test_format_string_refuses_pie(self):
        profile = dict(BASE_PROFILE, pie=True)
        with patch("pwntool.solver._elf_profile", return_value=profile):
            with self.assertRaises(ExploitGenerationError):
                build_format_string_write_script("/tmp/ctf-challenge", 6, 0x404040, 0xCAFE)

    def test_format_string_value_must_fit_write_size(self):
        with patch("pwntool.solver._elf_profile", return_value=BASE_PROFILE):
            with self.assertRaises(ExploitGenerationError):
                build_format_string_write_script(
                    "/tmp/ctf-challenge", 6, 0x404040, 0x10000, write_size="short"
                )


if __name__ == "__main__":
    unittest.main()
