"""docs/media/hayabusa-gui.gif from the frames of record.cjs (needs Pillow).

usage: python scripts/demo/make_gif.py [width] [colours]
"""
import json
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
FRAMES = ROOT / "work" / "demo" / "frames"
OUT = ROOT / "docs" / "media" / "hayabusa-gui.gif"
WIDTH = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
COLOURS = int(sys.argv[2]) if len(sys.argv) > 2 else 224
BAR, STEPS = 58, 7

frames = json.loads((FRAMES / "frames.json").read_text(encoding="utf-8"))
font = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", 21)
small = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", 17)


def picture(f):
    shot = Image.open(FRAMES / f["f"]).convert("RGB")
    im = Image.new("RGB", (shot.width, shot.height + BAR), "#0b1220")
    im.paste(shot, (0, BAR))
    d = ImageDraw.Draw(im)
    d.ellipse((16, 13, 48, 45), fill="#4aa3ff")
    d.text((32, 29), str(f["step"]), font=small, fill="#06121f", anchor="mm")
    d.text((62, 29), f["caption"], font=font, fill="#ffffff", anchor="lm")
    for i in range(STEPS):  # progress
        x = shot.width - 16 - (STEPS - i) * 16
        d.ellipse((x, 24, x + 9, 33), fill="#4aa3ff" if i < f["step"] else "#33415a")
    return im.resize((WIDTH, round(im.height * WIDTH / im.width)), Image.LANCZOS)


pics = [picture(f) for f in frames]
# one palette for the whole film: unchanged areas stay identical from frame to frame and cost nothing
sample = pics[:: max(1, len(pics) // 24)]
strip = Image.new("RGB", (WIDTH, sum(p.height for p in sample)))
y = 0
for p in sample:
    strip.paste(p, (0, y))
    y += p.height
# the colours that carry meaning (phases, severities, accents) are reserved: median cut alone turns the small green, orange
# and pink badges into their large neighbours
KEY = """ec4647 257de0 f47230 00b894 f2a600 ee7fac 008a17 6a4ce2 d08a00 0a8f9e a83cc9 5d8f00 2f6fd6 cf47a8 ea4a2a c9a400 338ced
8b95a7 4aa3ff b4123a ff8aa5 c43c5c 9fe6b8 12301f ffffff 111111 0f141b 151c25 1a2230 202a3a 1d3a5f e4e9f0 ffb020""".split()
key = [tuple(int(k[i : i + 2], 16) for i in (0, 2, 4)) for k in KEY]
rest = strip.quantize(COLOURS - len(key), method=Image.Quantize.MEDIANCUT).getpalette()[: 3 * (COLOURS - len(key))]
flat = [c for k in key for c in k] + rest
palette = Image.new("P", (1, 1))
palette.putpalette(flat + flat[:3] * (256 - len(flat) // 3))
quant = [p.quantize(palette=palette, dither=Image.Dither.NONE) for p in pics]
durations = [f["ms"] for f in frames]
durations[-1] = 3500
OUT.parent.mkdir(parents=True, exist_ok=True)
quant[0].save(OUT, save_all=True, append_images=quant[1:], duration=durations, loop=0, optimize=False, disposal=1)
print(f"{OUT} {OUT.stat().st_size / 1e6:.1f} MB, {len(quant)} frames, {sum(durations) / 1000:.0f} s, {quant[0].size}")
