"""Some pictures of each moving picture of the help on one sheet, to look at them by eye.

usage: python scripts/demo/gifsheet.py out.png id[:n] ...     n pictures of each, evenly spread (3)
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw

GUIDES = Path(__file__).resolve().parents[2] / "frontend" / "public" / "assets" / "guide"
W, H = 480, 300

out, ids = sys.argv[1], sys.argv[2:]
rows = []
for x in ids:
    name, _, n = x.partition(":")
    n = int(n or 3)
    im = Image.open(GUIDES / f"{name}.gif")
    picks = sorted({round(i * (im.n_frames - 1) / max(1, n - 1)) for i in range(n)})
    row = []
    for p in picks:
        im.seek(p)
        row.append(im.convert("RGB").resize((W, H), Image.LANCZOS))
    rows.append((name, picks, row))
if not rows:
    sys.exit(__doc__)
sheet = Image.new("RGB", (max(len(r[2]) for r in rows) * W, len(rows) * (H + 16)), "white")
d = ImageDraw.Draw(sheet)
for y, (name, picks, row) in enumerate(rows):
    for c, im in enumerate(row):
        d.text((c * W + 4, y * (H + 16) + 2), f"{name} #{picks[c]}", fill="black")
        sheet.paste(im, (c * W, y * (H + 16) + 16))
sheet.save(out)
print(out, sheet.size)
