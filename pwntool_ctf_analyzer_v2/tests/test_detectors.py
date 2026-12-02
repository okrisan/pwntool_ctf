import unittest

from pwntool.detectors import run_detectors
from pwntool.models import ChecksecInfo, ReconInfo
from pwntool.knowledge import get_knowledge


class DetectorTests(unittest.TestCase):
    def make_info(self):
        return ReconInfo(
            path="/tmp/fixture", file_size=123, file_type="ET_EXEC",
            architecture="AMD x86-64", bits=64, endian="little-endian",
            is_dynamic=True, interpreter="/lib64/ld-linux-x86-64.so.2",
            checksec=ChecksecInfo(nx="abilitato", pie="disabilitato", relro="partial",
                                  canary="presente", fortify="non rilevato"),
            imported_symbols=["gets", "free", "malloc", "puts", "system", "__stack_chk_fail"],
            symbols=["main", "win"], strings=["/bin/sh"],
        )

    def test_findings_sorted_and_heuristic(self):
        findings = run_detectors(self.make_info())
        self.assertTrue(any(item.key == "stack_overflow" and item.trovata for item in findings))
        self.assertEqual(findings, sorted(findings, key=lambda x: (x.trovata, x.confidenza), reverse=True))
        heap = next(item for item in findings if item.key == "heap_uaf")
        self.assertIn("non prova", " ".join(heap.dettagli))

    def test_knowledge_level_filter(self):
        base = get_knowledge("ret2libc_rop", "base")
        advanced = get_knowledge("ret2libc_rop", "avanzato")
        self.assertIn("Contesto ret2libc", base)
        self.assertNotIn("Avanzato: limiti", base)
        self.assertIn("Avanzato: limiti", advanced)


if __name__ == "__main__":
    unittest.main()
