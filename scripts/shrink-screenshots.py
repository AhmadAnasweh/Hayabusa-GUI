"""Before screenshots of a test run are committed: 256 colours instead of 16 million make them 60 % smaller.
Small coloured things (the dot of a severity, a line of a chart) get colours of their own in the palette; without that the large grey
areas take nearly all of it, and "critical" turns from magenta to red. A picture in which one of its vivid colours would still shift stays as it is.
Only pictures that git does not have yet are touched; those with transparency (what "Copy image" put on the clipboard) stay as they are.

usage: python scripts/shrink-screenshots.py [picture ...]
"""
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
VIVID = 40  # how far the channels of a colour lie apart at least
FAR = 10  # colours that differ less in every channel count as one


def reduced(im):
    """The picture with 256 colours, or None when that would change a colour that somebody looks at."""
    vivid = sorted(((n, c) for n, c in im.getcolors(1 << 24) if max(c) - min(c) > VIVID and n >= 12), reverse=True)
    own = []
    for _, c in vivid:
        if len(own) == 128:
            break
        if all(max(abs(a - b) for a, b in zip(c, o)) > FAR for o in own):
            own.append(c)
    rest = im.quantize(256 - len(own), method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).getpalette()[: 3 * (256 - len(own))]
    flat = [x for c in own for x in c] + rest
    pal = Image.new("P", (1, 1))
    pal.putpalette(flat + flat[-3:] * (256 - len(flat) // 3))
    out = im.quantize(palette=pal, dither=Image.Dither.NONE)
    after = out.convert("RGB")
    a, b = im.tobytes(), after.tobytes()
    seen = {}
    for i in range(0, len(a), 3 * 7):  # every seventh pixel: enough to meet each thing of a few pixels
        p = a[i : i + 3]
        if p not in seen:
            seen[p] = max(abs(x - y) for x, y in zip(p, b[i : i + 3]))
    frequent = {bytes(c) for n, c in vivid if n >= 60}
    return out if all(d <= 2 * FAR for p, d in seen.items() if p in frequent) else None


def shrink(name):
    p = ROOT / name
    before = p.stat().st_size
    with Image.open(p) as im:
        if im.mode != "RGB" or before < 40_000:
            return before, before
        small = reduced(im.copy())
    if small is not None:
        tmp = p.with_suffix(".tmp")
        small.save(tmp, "PNG", optimize=True)
        if tmp.stat().st_size < before:
            os.replace(tmp, p)
        else:
            tmp.unlink()
    return before, p.stat().st_size


if __name__ == "__main__":
    names = sys.argv[1:]
    if not names:
        listed = subprocess.run(["git", "ls-files", "-m", "-o", "--exclude-standard", "-z", "reports/screenshots"], cwd=ROOT, capture_output=True, check=True).stdout.decode()
        names = [n for n in listed.split("\0") if n.endswith(".png") and (ROOT / n).exists()]
    with ThreadPoolExecutor(3) as pool:
        sizes = list(pool.map(shrink, names))
    print(f"{len(sizes)} pictures, {sum(a for a, _ in sizes) / 1e6:.1f} MB -> {sum(b for _, b in sizes) / 1e6:.1f} MB")
