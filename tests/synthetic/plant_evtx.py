"""Make synthetic EVTX test files with planted indicators, and record the ground truth.

Real sample logs are copied and specific strings inside their event records are replaced by planted values of
the SAME length (UTF-16LE, as Windows stores them), so the binary XML structure stays valid. Both checksums of
every changed chunk are recomputed (header CRC32 over bytes 0-119 and 128-511, event-records CRC32 over bytes
512 to the free-space offset). The planted values are fake by design: TEST-NET addresses (RFC 5737), invented
user / file / host names and an invented SHA-256.

usage: python -I plant_evtx.py <plan.json> <out_dir>
plan.json: [{"src": "...evtx", "out": "name.evtx", "replace": {"old": "new", ...}}, ...]
writes <out_dir>/<out> for each item and <out_dir>/ground-truth.json:
  {planted value: [{"file", "record_id", "ts"}...]} - every event record that contains the planted value.
"""
import json
import struct
import sys
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

CHUNK = 65536


def filetime(ft: int) -> str:
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)).isoformat()


def records(chunk: bytes):
    """(start, end, record id, timestamp) of every event record in a chunk."""
    free = struct.unpack_from("<I", chunk, 0x30)[0]
    pos = 512
    while pos + 24 <= min(free, len(chunk)):
        if chunk[pos:pos + 4] != b"\x2a\x2a\x00\x00":
            break
        size = struct.unpack_from("<I", chunk, pos + 4)[0]
        if size < 24 or pos + size > len(chunk):
            break
        rid = struct.unpack_from("<Q", chunk, pos + 8)[0]
        ts = struct.unpack_from("<Q", chunk, pos + 16)[0]
        yield pos, pos + size, rid, ts
        pos += size


def fix_checksums(chunk: bytearray) -> None:
    free = struct.unpack_from("<I", chunk, 0x30)[0]
    struct.pack_into("<I", chunk, 0x34, zlib.crc32(bytes(chunk[512:free])) & 0xFFFFFFFF)
    struct.pack_into("<I", chunk, 0x7C, zlib.crc32(bytes(chunk[0:120]) + bytes(chunk[128:512])) & 0xFFFFFFFF)


def plant(src: Path, dst: Path, repl: dict, truth: dict) -> dict:
    data = bytearray(src.read_bytes())
    if data[:8] != b"ElfFile\x00":
        raise SystemExit(f"{src}: not an EVTX file")
    pairs = []
    for old, new in repl.items():
        if len(old) != len(new):
            raise SystemExit(f"{src}: '{old}' and '{new}' differ in length")
        pairs.append((old.encode("utf-16-le"), new.encode("utf-16-le"), new))
    counts = {new: 0 for _, _, new in pairs}
    off = 4096
    while off + CHUNK <= len(data):
        if data[off:off + 8] != b"ElfChnk\x00":
            off += CHUNK
            continue
        chunk = bytearray(data[off:off + CHUNK])
        changed = False
        for old, new, label in pairs:
            n = chunk.count(old)
            if n:
                chunk = bytearray(bytes(chunk).replace(old, new))
                counts[label] += n
                changed = True
        if changed:
            fix_checksums(chunk)
            data[off:off + CHUNK] = chunk
        # ground truth: every record that now holds a planted value
        for start, end, rid, ts in records(bytes(chunk)):
            body = bytes(chunk[start:end])
            for _, new, label in pairs:
                if new in body:
                    truth.setdefault(label, []).append({"file": dst.name, "record_id": rid, "ts": filetime(ts)})
        off += CHUNK
    dst.write_bytes(bytes(data))
    return counts


def main():
    plan = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    truth: dict = {}
    for item in plan:
        counts = plant(Path(item["src"]), out / item["out"], item["replace"], truth)
        print(f"{item['out']}: " + ", ".join(f"{k} x{v}" for k, v in counts.items()))
    (out / "ground-truth.json").write_text(json.dumps(truth, indent=1), encoding="utf-8")
    for k, v in truth.items():
        print(f"ground truth: {k} in {len(v)} record(s) across {len({x['file'] for x in v})} file(s)")


if __name__ == "__main__":
    main()
