"""frontend/public/assets/guide/<id>.gif from the frames of guides.cjs, and one still picture of each, <id>.webp, for somebody who
switched animations off (needs Pillow).

usage: python scripts/demo/make_guides.py [id ...]
"""
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFile, ImageFont

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "work" / "demo" / "guides"
OUT = ROOT / "frontend" / "public" / "assets" / "guide"
W, H, BAR = 720, 450, 36  # the screenshot is 720 x 414 below a caption of 36: together 720 x 450 like the card expects
# colours with a meaning (severities, phases, accents): kept exactly, median cut alone turns small badges into their neighbours
KEY = """ffb020 ffffff 111111 0b1220 4aa3ff 60cdff ec4647 257de0 f47230 00b894 f2a600 ee7fac 008a17 6a4ce2 d08a00 0a8f9e a83cc9 5d8f00
2f6fd6 cf47a8 ea4a2a c9a400 338ced 8b95a7 1e2230 2b2b2b 202020 f3f3f3""".split()


def caption(d, x, y, text, font, signs):
    """Text with the signs of the buttons in it (arrows, stars): Segoe UI Bold has boxes for them."""
    for ch in text:
        g = signs if ord(ch) > 0x2BFF or 0x2190 <= ord(ch) <= 0x2BFF else font
        d.text((x, y), ch, font=g, fill="#ffffff", anchor="lm")
        x += g.getlength(ch)


def picture(folder, f, font, signs):
    shot = Image.open(folder / "frames" / f["f"]).convert("RGB")
    k = W / shot.width
    shot = shot.resize((W, round(shot.height * k)), Image.LANCZOS).crop((0, 0, W, H - BAR))
    im = Image.new("RGB", (W, H), "#0b1220")
    im.paste(shot, (0, BAR))
    caption(ImageDraw.Draw(im), 14, BAR // 2, f["caption"], font, signs)
    return im


def film(name):
    folder = SRC / name
    frames = json.loads((folder / "frames.json").read_text(encoding="utf-8"))
    if len(frames) < 8:
        return f"{name}: SKIPPED, only {len(frames)} frames (the film was not finished)"
    font, signs = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", 17), ImageFont.truetype("C:/Windows/Fonts/seguisym.ttf", 17)
    pics, ms = [], []
    for f in frames:
        p = picture(folder, f, font, signs)
        if pics and ImageChops.difference(pics[-1], p).getbbox() is None:
            ms[-1] += f["ms"]  # nothing changed: one longer frame
            continue
        pics.append(p)
        ms.append(f["ms"])
    # one palette for the whole film: what does not change costs nothing
    sample = pics[:: max(1, len(pics) // 16)]
    strip = Image.new("RGB", (W, H * len(sample)))
    for i, p in enumerate(sample):
        strip.paste(p, (0, i * H))
    key = [tuple(int(k[i : i + 2], 16) for i in (0, 2, 4)) for k in KEY]
    n = 254 - len(key) - 1  # one index stays free: "as in the picture before"
    flat = [c for k in key for c in k] + strip.quantize(n, method=Image.Quantize.MEDIANCUT).getpalette()[: 3 * n]
    pal = Image.new("P", (1, 1))
    pal.putpalette(flat + flat[:3] * (256 - len(flat) // 3))
    used = len(flat) // 3
    quant = [p.quantize(palette=pal, dither=Image.Dither.NONE).point(lambda v: v if v < used else 0) for p in pics]  # (the places behind the last colour repeat the first one)
    ms[-1] = max(ms[-1], 2600)
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / f"{name}.gif"
    # what has not changed since the picture before is written as transparent: long runs of one index, which cost almost nothing
    FREE = 255
    thin = [quant[0]]
    for a, b in zip(quant, quant[1:]):
        same = ImageChops.difference(Image.frombytes("L", a.size, a.tobytes()), Image.frombytes("L", b.size, b.tobytes())).point(lambda v: 255 if v == 0 else 0)
        t = b.copy()
        t.paste(FREE, mask=same)
        thin.append(t)
    write_gif(out, thin, ms, FREE)
    # the still: the picture that was shown longest in the second half, where something has happened already
    half = len(pics) // 2
    pics[max(range(half, len(pics)), key=lambda i: ms[i])].save(OUT / f"{name}.webp", quality=78, method=6)
    return f"{name}: {out.stat().st_size / 1024:.0f} KB, {len(quant)} frames, {sum(ms) / 1000:.1f} s, still {(OUT / (name + '.webp')).stat().st_size / 1024:.0f} KB"


def write_gif(out, frames, ms, free):
    """The frames as they are, each cropped to what changed (Pillow would compare the transparent pixels with the picture before again)."""
    with open(out, "wb") as fp:
        first = frames[0]
        fp.write(b"GIF89a" + first.width.to_bytes(2, "little") + first.height.to_bytes(2, "little") + bytes((0xF7, 0, 0)))
        fp.write(bytes((first.getpalette() + [0] * 768)[:768]))
        fp.write(b"!\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\x00")
        for i, f in enumerate(frames):
            box = (0, 0, f.width, f.height)
            if i:
                box = Image.frombytes("L", f.size, f.tobytes()).point(lambda v: 0 if v == free else 255).getbbox() or (0, 0, 1, 1)
            part = f.crop(box)
            part.encoderconfig = (8, 0)
            fp.write(b"!\xf9\x04" + bytes((0b0000_0101 if i else 0b0000_0100,)) + round(ms[i] / 10).to_bytes(2, "little") + bytes((free, 0)))
            fp.write(b"," + box[0].to_bytes(2, "little") + box[1].to_bytes(2, "little") + part.width.to_bytes(2, "little") + part.height.to_bytes(2, "little") + b"\0\x08")
            ImageFile._save(part, fp, [ImageFile._Tile("gif", (0, 0) + part.size, 0, "P")])
            fp.write(b"\0")
        fp.write(b";")


if __name__ == "__main__":
    names = sys.argv[1:] or sorted(p.name for p in SRC.iterdir() if (p / "frames.json").exists())
    with ProcessPoolExecutor(4) as ex:
        for line in ex.map(film, names):
            print(line)
