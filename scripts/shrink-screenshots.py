"""Before screenshots of a test run are committed: 256 colours instead of 16 million make them 60 % smaller, with no difference to be seen.
Only pictures that git does not have yet are touched; those with transparency (what "Copy image" put on the clipboard) stay as they are.

usage: python scripts/shrink-screenshots.py
"""
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]


def shrink(name):
    p = ROOT / name
    before = p.stat().st_size
    im = Image.open(p)
    if im.mode != "RGB" or before < 40_000:
        return before, before
    tmp = p.with_suffix(".tmp")
    im.quantize(256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(tmp, "PNG", optimize=True)
    im.close()
    if tmp.stat().st_size < before:
        os.replace(tmp, p)
    else:
        tmp.unlink()
    return before, p.stat().st_size


names = subprocess.run(["git", "ls-files", "-m", "-o", "--exclude-standard", "-z", "reports/screenshots"], cwd=ROOT, capture_output=True, check=True).stdout.decode().split("\0")
names = [n for n in names if n.endswith(".png") and (ROOT / n).exists()]
with ThreadPoolExecutor(3) as pool:
    sizes = list(pool.map(shrink, names))
print(f"{len(sizes)} pictures, {sum(a for a, _ in sizes) / 1e6:.1f} MB -> {sum(b for _, b in sizes) / 1e6:.1f} MB")
