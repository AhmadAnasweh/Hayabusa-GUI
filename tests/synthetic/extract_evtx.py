"""Extract only the .evtx files of a .zip or .tgz into a new, empty folder (no path may leave it).
usage: python -I extract_evtx.py <archive> <new folder>"""
import pathlib
import sys
import tarfile
import zipfile

src, dst = sys.argv[1], pathlib.Path(sys.argv[2])
dst.mkdir(exist_ok=False)


def safe(name: str):
    p = pathlib.PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or p.suffix.lower() != ".evtx":
        return None
    return dst.joinpath(*p.parts)


n = size = 0
if src.endswith(".zip"):
    with zipfile.ZipFile(src) as z:
        for i in z.infolist():
            t = None if i.is_dir() else safe(i.filename)
            if t:
                t.parent.mkdir(parents=True, exist_ok=True)
                t.write_bytes(z.read(i))
                n, size = n + 1, size + i.file_size
else:
    with tarfile.open(src) as tf:
        for m in tf.getmembers():
            t = safe(m.name) if m.isfile() else None
            if t:
                t.parent.mkdir(parents=True, exist_ok=True)
                t.write_bytes(tf.extractfile(m).read())
                n, size = n + 1, size + m.size
print(f"{dst.name}: {n} .evtx files, {size / 2**20:,.0f} MB")
