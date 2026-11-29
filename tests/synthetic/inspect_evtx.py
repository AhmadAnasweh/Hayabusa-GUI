"""List what a set of EVTX files contain: computer names, event IDs, IPs, users, Sysmon images and hashes.
usage: python -I inspect_evtx.py <pylib dir> <file.evtx> [...]"""
import re
import sys
from collections import Counter

sys.path.insert(0, sys.argv[1])
import Evtx.Evtx as evtx  # noqa: E402

FIELDS = ("IpAddress", "SourceIp", "DestinationIp", "TargetUserName", "SubjectUserName", "User", "Image", "Hashes", "WorkstationName")
for path in sys.argv[2:]:
    comp, eids, vals = Counter(), Counter(), {f: Counter() for f in FIELDS}
    n = 0
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                x = rec.xml()
            except Exception:
                continue
            n += 1
            m = re.search(r"<Computer>([^<]*)</Computer>", x)
            if m:
                comp[m.group(1)] += 1
            m = re.search(r"<EventID[^>]*>(\d+)</EventID>", x)
            if m:
                eids[m.group(1)] += 1
            for f in FIELDS:
                for v in re.findall(rf'<Data Name="{f}">([^<]*)</Data>', x):
                    if v and v != "-":
                        vals[f][v] += 1
    print(f"\n== {path.split(chr(92))[-1].split('/')[-1]}  ({n} records)")
    print("   computers:", dict(comp.most_common(4)))
    print("   event ids:", dict(eids.most_common(8)))
    for f in FIELDS:
        if vals[f]:
            print(f"   {f}:", dict(vals[f].most_common(4)))
