"""Same data, two database layouts: call the same API methods on both cases and compare the answers.

usage: python -I compare_cases.py <soc-server.exe> <caseA> <caseB>
Every method is called through `soc-server call` (the same dispatcher the app uses). Fields that differ by
design (timings, folder paths, case names, creation times) are removed before comparing.
"""
import json
import subprocess
import sys

exe, case_a, case_b = sys.argv[1:4]
VOLATILE = {"took_ms", "elapsed_ms", "generated", "dir", "path", "output_path", "created", "updated", "name", "case", "started", "finished",
            "args", "stderr_tail", "inputs", "manifest", "hayabusa_runs", "runs", "raw_off", "raw_len", "raw_line", "secs", "output_sha256", "rule_path"}


def call(case, method, params=None):
    cmd = [exe, "call", "--case", case, "--method", method]
    if params is not None:
        cmd += ["--params", json.dumps(params)]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", creationflags=0x08000000)
    if r.returncode != 0:
        return {"__error__": (r.stderr or r.stdout).strip()[-300:]}
    return json.loads(r.stdout)


def clean(v):
    if isinstance(v, dict):
        return {k: clean(x) for k, x in v.items() if k not in VOLATILE}
    if isinstance(v, list):
        return [clean(x) for x in v]
    return v


def diff(a, b, path="", out=None, limit=8):
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if type(a) is not type(b):
        out.append(f"{path}: {str(a)[:80]} != {str(b)[:80]}")
    elif isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append(f"{path}.{k}: only in {'A' if k in a else 'B'}")
            else:
                diff(a[k], b[k], f"{path}.{k}", out, limit)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append(f"{path}: {len(a)} items != {len(b)} items")
        for i, (x, y) in enumerate(zip(a, b)):
            diff(x, y, f"{path}[{i}]", out, limit)
    elif a != b:
        out.append(f"{path}: {str(a)[:80]} != {str(b)[:80]}")
    return out


ov = call(case_a, "case.overview")
lo, hi = ov["counts"]["first_alert"], ov["counts"]["last_alert"]
feed = call(case_a, "alerts.feed")
sample_ids = sorted({g["sample_id"] for g in feed.get("groups", []) if g.get("kind") == "alert"})[:40]
checks = [
    ("case.overview counts", "case.overview", None, lambda r: r["counts"]),
    ("alerts.feed", "alerts.feed", None, None),
    ("alerts.feed (time range)", "alerts.feed", {"from_ts": lo, "to_ts": lo + (hi - lo) // 3}, None),
    ("alerts.list", "alerts.list", {"from_ts": lo, "to_ts": hi, "min_level": 3, "limit": 3000}, None),
    ("timeline", "timeline", {"from_ts": None, "to_ts": None, "min_level": 0, "lane": "host", "max_items": 3000, "bins": 300}, None),
    ("summary (attack summary)", "summary", {"from_ts": None, "to_ts": None, "min_level": 2, "max_sentences": 600}, None),
    ("net.topology", "net.topology", {}, None),
    ("devices.list", "devices.list", None, None),
    ("anomaly.dashboard", "anomaly.dashboard", None, None),
    ("skew.report", "skew.report", None, None),
    ("process.hosts", "process.hosts", None, None),
    ("verify.parity", "verify.parity", None, None),
]
for i in sample_ids:
    checks.append((f"alert.get {i}", "alert.get", {"id": i}, None))
    checks.append((f"alert.raw {i}", "alert.raw", {"id": i}, lambda r: {"line": r["line"], "verified": r["verified"], "sha256": r["sha256"]}))
bad = 0
for label, method, params, pick in checks:
    ra, rb = call(case_a, method, params), call(case_b, method, params)
    if "__error__" in ra or "__error__" in rb:
        print(f"ERROR {label}: A={ra.get('__error__', 'ok')[:150]} | B={rb.get('__error__', 'ok')[:150]}")
        bad += 1
        continue
    if pick:
        ra, rb = pick(ra), pick(rb)
    d = diff(clean(ra), clean(rb))
    if d:
        bad += 1
        print(f"DIFF  {label}:")
        for x in d:
            print("        " + x)
    else:
        print(f"same  {label}")
print(f"\n{len(checks) - bad}/{len(checks)} identical")
