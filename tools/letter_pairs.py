"""Writes crates/phishlint/src/letter_pairs.bin from a list of ordinary sites.

Usage: python3 tools/letter_pairs.py popular.txt

Each byte says how rare one letter is after another: -16 * log2(probability).
Anything that is not a letter counts as the edge of a word.
Only every second line is used, so the others can still measure false alarms.
"""

import math
import re
import sys
from pathlib import Path

counts = [[0.5] * 27 for _ in range(27)]
for line in Path(sys.argv[1]).read_text().splitlines()[::2]:
    host = re.sub(r"^\w+://(www\.)?", "", line.strip().lower())
    name = host.split("/")[0].split(".")[0]
    if name.startswith("xn--"):
        continue
    word = " " + " ".join(re.sub("[^a-z]", " ", name).split()) + " "
    codes = [0 if c == " " else ord(c) - 96 for c in word]
    for a, b in zip(codes, codes[1:]):
        counts[a][b] += 1

table = bytes(min(255, round(-16 * math.log2(n / sum(row)))) for row in counts for n in row)
out = Path(__file__).parent.parent / "crates/phishlint/src/letter_pairs.bin"
out.write_bytes(table)
print(f"wrote {len(table)} bytes to {out}")
