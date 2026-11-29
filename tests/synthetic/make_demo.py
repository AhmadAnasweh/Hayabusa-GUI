"""Build the ACME demo dataset: synthetic EVTX over six days, for the threat-intel and first-seen tests and
for the manual's screenshots. No real data: one public attack sample (EVTX-ATTACK-SAMPLES, WMI lateral
movement: network logons followed by WmiPrvSE / calc) is copied once per "episode" with

* the computer name replaced by a fictional ACME host name (same length, as plant_evtx.py does),
* the source address replaced by a documentation address (RFC 5737, 192.0.2.x),
* every record's time moved to the episode's day and hour (record header and the SystemTime value).

The story: a corporate VPN address (192.0.2.1, "US") manages all four servers every morning; a partner
(192.0.2.2, "DE") connects on day 0 and again on day 4; on day 3 an address in Russia (192.0.2.3) reaches
the web server at night and then the domain controller; on day 4 an address in the Netherlands
(192.0.2.4) reaches the file server; on day 5 an address in China (192.0.2.5) reaches the web server and a
new US address (192.0.2.6) the laptop. The mock threat-intel service (tests/intel/mock_ti.py) answers with
these countries, so the expected first-seen findings are known (written to expected-first-seen.json).

usage: python -I make_demo.py <EVTX-ATTACK-SAMPLES dir> <out_dir>
"""
import json
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plant_evtx import CHUNK, fix_checksums, records  # noqa: E402

SRC = "Lateral Movement/LM_WMI_4624_4688_TargetHost.evtx"
HOST = "WIN-77LTAPHIQ1R"
IP = "10.0.2.17"
BASE = datetime(2026, 11, 2, tzinfo=timezone.utc)  # day 0 (a Monday)
HOSTS = ["ACME-DC01-SRV01", "ACME-WEB-SRV-02", "ACME-FILE-SRV03", "ACME-HR-LAPTOP4"]
DC, WEB, FILE, LAPTOP = HOSTS


def ft(dt: datetime) -> int:
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


def episodes():
    e = []
    for day in range(6):
        for i, h in enumerate(HOSTS):
            # the VPN: every morning, a little earlier each day so consecutive visits are < 24 h apart
            e.append((h, day, 9, 5 * i - day, "192.0.2.1"))
    e += [
        (WEB, 0, 14, 0, "192.0.2.2"),
        (WEB, 3, 2, 13, "192.0.2.3"),
        (DC, 3, 2, 40, "192.0.2.3"),
        (WEB, 4, 14, 0, "192.0.2.2"),
        (FILE, 4, 3, 30, "192.0.2.4"),
        (WEB, 5, 23, 10, "192.0.2.5"),
        (LAPTOP, 5, 12, 0, "192.0.2.6"),
    ]
    return e


def make(src: Path, dst: Path, host: str, ip: str, start: datetime):
    data = bytearray(src.read_bytes())
    assert data[:8] == b"ElfFile\x00", src
    repl = [(HOST.encode("utf-16-le"), host.encode("utf-16-le")), (IP.encode("utf-16-le"), ip.encode("utf-16-le"))]
    for a, b in repl:
        assert len(a) == len(b)
    valid = ft(datetime(1990, 1, 1, tzinfo=timezone.utc))
    chunks = [o for o in range(4096, len(data) - CHUNK + 1, CHUNK) if data[o:o + 8] == b"ElfChnk\x00"]
    times = [ts for o in chunks for _, _, _, ts in records(bytes(data[o:o + CHUNK])) if ts >= valid]
    first, last = min(times), max(times)
    delta = ft(start) - first
    lo, hi = first - 864_000_000_000, last + 864_000_000_000  # +-1 day around the sample's times
    for off in chunks:
        chunk = bytearray(data[off:off + CHUNK])
        for a, b in repl:
            chunk = bytearray(bytes(chunk).replace(a, b))
        for s, e, rid, ts in list(records(bytes(chunk))):
            # the record header time (when it is set) ...
            if ts >= valid:
                chunk[s + 16:s + 24] = struct.pack("<Q", ts + delta)
            # ... and every FILETIME inside the event (TimeCreated/SystemTime, a few ms off the header)
            i = s + 24
            while i + 8 <= e:
                v = struct.unpack_from("<Q", chunk, i)[0]
                if lo <= v <= hi:
                    struct.pack_into("<Q", chunk, i, v + delta)
                    i += 8
                else:
                    i += 1
        fix_checksums(chunk)
        data[off:off + CHUNK] = chunk
    dst.write_bytes(bytes(data))


def main():
    samples, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    src = samples / SRC
    rows = []
    for n, (host, day, hour, minute, ip) in enumerate(episodes()):
        start = BASE + timedelta(days=day, hours=hour, minutes=minute)
        name = f"{host}_{start:%Y%m%d-%H%M}_{ip.split('.')[-1]}.evtx"
        d = out / host
        d.mkdir(exist_ok=True)
        make(src, d / name, host, ip, start)
        rows.append({"file": f"{host}/{name}", "host": host, "ip": ip, "start": start.isoformat()})
    (out / "episodes.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    # what the first-seen rules must find with the mock countries, window 1 day
    expected = {
        "window_days": 1,
        "BA-015": [
            {"host": WEB, "ip": "192.0.2.3", "level": 4},
            {"host": DC, "ip": "192.0.2.3", "level": 4},
            {"host": WEB, "ip": "192.0.2.2", "level": 3},
            {"host": FILE, "ip": "192.0.2.4", "level": 4},
            {"host": WEB, "ip": "192.0.2.5", "level": 4},
            {"host": LAPTOP, "ip": "192.0.2.6", "level": 2},
        ],
        "BA-016": [
            {"ip": "192.0.2.3", "level": 4},
            {"ip": "192.0.2.2", "level": 3},
            {"ip": "192.0.2.4", "level": 4},
            {"ip": "192.0.2.5", "level": 4},
            {"ip": "192.0.2.6", "level": 2},
        ],
        "not": ["192.0.2.1"],
    }
    (out / "expected-first-seen.json").write_text(json.dumps(expected, indent=1), encoding="utf-8")
    print(f"{len(rows)} files in {out}")


if __name__ == "__main__":
    main()
