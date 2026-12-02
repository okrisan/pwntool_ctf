import types
import unittest
from unittest.mock import patch

from pwntool.architectures import architecture_profile, capstone_configuration, supported_architectures
from pwntool.solver import build_abi_ret2win_script, ExploitGenerationError


class ArchitectureProfileTests(unittest.TestCase):
    def test_major_elf_architectures_are_recognised(self):
        cases = [
            ("EM_386", 32, True, "System V i386 / cdecl"),
            ("EM_X86_64", 64, True, "System V AMD64"),
            ("EM_ARM", 32, True, "AAPCS / EABI"),
            ("EM_AARCH64", 64, True, "AAPCS64"),
            ("EM_MIPS", 32, False, "O32/N32/N64"),
            ("EM_PPC", 32, True, "System V PowerPC"),
            ("EM_PPC64", 64, False, "ELFv1/ELFv2"),
            ("EM_SPARC", 32, False, "SPARC V8 ABI"),
            ("EM_SPARCV9", 64, False, "SPARC V9 ABI"),
            ("EM_S390", 64, False, "Linux SystemZ ABI"),
            ("EM_68K", 32, False, "System V m68k"),
            ("EM_RISCV", 64, True, "RISC-V psABI"),
            ("EM_SH", 32, True, "SuperH ABI"),
            ("EM_BPF", 64, True, "Linux eBPF"),
        ]
        for machine, bits, little, abi_fragment in cases:
            with self.subTest(machine=machine):
                profile = architecture_profile(machine, bits, little)
                self.assertTrue(profile["recognized"])
                self.assertIn(abi_fragment, profile["abi"])
                self.assertEqual(profile["bits"], bits)
                self.assertEqual(profile["endianness"], "little" if little else "big")

    def test_rare_machine_is_recognised_without_claiming_decoder(self):
        profile = architecture_profile("EM_XTENSA", 32, True)
        self.assertTrue(profile["recognized"])
        self.assertFalse(profile["decoder_configured"])
        self.assertEqual(profile["name"], "Cadence Xtensa")

    def test_unknown_machine_is_not_misclassified(self):
        profile = architecture_profile("EM_FUTURE_CPU", 64, True)
        self.assertFalse(profile["recognized"])
        self.assertEqual(profile["abi"], "non identificato")

    def test_catalog_lists_decoder_and_template_capabilities_separately(self):
        catalog = {item["machine"]: item for item in supported_architectures()}
        self.assertTrue(catalog["EM_AARCH64"]["capstone"])
        self.assertTrue(catalog["EM_AARCH64"]["exploit_template"])
        self.assertFalse(catalog["EM_LOONGARCH"]["capstone"])

    def test_capstone_configuration_supports_endianness_and_modes(self):
        fake = types.SimpleNamespace(
            CS_ARCH_X86=3, CS_MODE_32=4, CS_MODE_64=8,
            CS_ARCH_MIPS=2, CS_MODE_MIPS32=4, CS_MODE_MIPS64=8,
            CS_MODE_BIG_ENDIAN=0x80000000,
            CS_ARCH_ARM=0, CS_MODE_ARM=0, CS_MODE_THUMB=16,
            CS_ARCH_RISCV=15, CS_MODE_RISCV64=2, CS_MODE_RISCVC=4,
        )
        arch, mode, description = capstone_configuration(
            "EM_MIPS", 32, False, capstone_module=fake
        )
        self.assertEqual(arch, 2)
        self.assertEqual(mode, 4 | 0x80000000)
        self.assertIn("big-endian", description)

        arch, mode, description = capstone_configuration(
            "EM_ARM", 32, True, thumb=True, capstone_module=fake
        )
        self.assertEqual(arch, 0)
        self.assertEqual(mode, 16)
        self.assertIn("CS_MODE_THUMB", description)

        arch, mode, description = capstone_configuration(
            "EM_RISCV", 64, True, riscv_compressed=True, capstone_module=fake
        )
        self.assertEqual(arch, 15)
        self.assertEqual(mode, 2 | 4)

    def test_generic_ret2win_template_compiles_and_is_local_only(self):
        profile = {
            "machine": "EM_AARCH64", "bits": 64, "little_endian": True,
            "path": "/tmp/aarch64-challenge", "pie": False, "canary": False,
            "symbols": {"win": 0x400800}, "functions": {"win"},
        }
        code = build_abi_ret2win_script(profile, 80, prompt="Input: ", address_adjustment=-4)
        compile(code, "generated_aarch64.py", "exec")
        self.assertIn("LOCAL_ONLY_TEMPLATE = True", code)
        self.assertIn("ENDIANNESS = 'little'", code)
        self.assertIn("ADDRESS_ADJUSTMENT = -4", code)
        self.assertIn("AAPCS64", code)
        self.assertIn("process(launch)", code)
        self.assertNotIn("remote(", code)
        self.assertIn("--qemu", code)
        self.assertIn("--sysroot", code)

    def test_generic_ret2win_uses_big_endian_packing(self):
        profile = {
            "machine": "EM_MIPS", "bits": 32, "little_endian": False,
            "path": "/tmp/mips-challenge", "pie": False, "canary": False,
            "symbols": {"win": 0x00400800}, "functions": {"win"},
        }
        code = build_abi_ret2win_script(profile, 44)
        compile(code, "generated_mips.py", "exec")
        self.assertIn("ENDIANNESS = 'big'", code)
        self.assertIn("struct.pack((\"<\" if ENDIANNESS == \"little\" else \">\") + 'I', value)", code)

    def test_generic_ret2win_refuses_pie_and_bpf(self):
        base = {
            "machine": "EM_RISCV", "bits": 64, "little_endian": True,
            "path": "/tmp/riscv", "pie": True, "canary": False,
            "symbols": {"win": 0x1000}, "functions": {"win"},
        }
        with self.assertRaises(ExploitGenerationError):
            build_abi_ret2win_script(base, 64)
        base["machine"] = "EM_BPF"
        base["pie"] = False
        with self.assertRaises(ExploitGenerationError):
            build_abi_ret2win_script(base, 64)
        base["machine"] = "EM_LOONGARCH"
        with self.assertRaises(ExploitGenerationError):
            build_abi_ret2win_script(base, 64)

    def test_public_ret2win_builder_dispatches_to_non_x86_harness(self):
        from pwntool.solver import build_ret2win_script
        profile = {
            "machine": "EM_MIPS", "bits": 32, "little_endian": False,
            "path": "/tmp/mips", "pie": False, "canary": False,
            "symbols": {"win": 0x00400800}, "functions": {"win"},
        }
        with patch("pwntool.solver._elf_profile", return_value=profile):
            code = build_ret2win_script("/tmp/mips", 44, symbol="win")
        self.assertIn("MIPS", code)
        self.assertIn("ENDIANNESS = 'big'", code)
        self.assertIn("LOCAL_ONLY_TEMPLATE = True", code)


if __name__ == "__main__":
    unittest.main()
