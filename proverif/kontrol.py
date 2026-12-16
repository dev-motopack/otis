#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Her ProVerif modelini çalıştırır ve sonuçları modelin "BEKLENEN:" satırıyla karşılaştırır.
Beklenen saldırılar da (false) birebir tutmalıdır: böylece model boş değildir."""
import pathlib
import re
import subprocess
import sys

basarili = True
for model in sorted(pathlib.Path(__file__).parent.glob("*.pv")):
    beklenen = re.search(r"BEKLENEN:\s*([a-z ]+)", model.read_text(encoding="utf-8")).group(1).split()
    cikti = subprocess.run(["proverif", str(model)], capture_output=True, text=True).stdout
    sonuclar = re.findall(r"^RESULT (.*?) (is true|is false|cannot be proved)\.$", cikti, re.M)
    elde = [{"is true": "true", "is false": "false"}.get(s, "belirsiz") for _, s in sonuclar]
    print(f"{model.name}:")
    for (sorgu, _), e in zip(sonuclar, elde):
        print(f"  {sorgu} -> {e}")
    if elde != beklenen:
        basarili = False
        print(f"  BEKLENEN {beklenen}, ELDE EDİLEN {elde}")
        print(cikti[-2000:])
sys.exit(0 if basarili else 1)
