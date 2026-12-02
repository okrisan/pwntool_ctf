# Test

Eseguire i test unitari dalla directory principale del progetto:

```bash
python -m unittest discover -s tests -v
```

Per uno smoke test end-to-end dopo aver installato le dipendenze su Linux:

```bash
python -m pwntool /bin/ls --out /tmp/ls-report.md
```

Su sistemi non Linux sostituire `/bin/ls` con un ELF disponibile.

Sono inclusi test per il catalogo ABI multi-architettura, configurazione Capstone (con moduli mock), packing big/little-endian, dispatch del template ret2win per ISA non x86, template ret2libc e format-string write, rifiuto dei casi PIE/canary non coperti, protezione dei file sorgente e cancellazione della ricerca simbolica. I test unitari non sostituiscono uno smoke test con Capstone, pwntools, PySide6 e QEMU installati.
