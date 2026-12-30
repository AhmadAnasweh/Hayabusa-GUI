"""Every relative link and picture of the documents must exist, also the headings that links jump to.

usage: python scripts/demo/check_links.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def slug(h):
    h = re.sub(r"[`*]|\[([^\]]*)\]\([^)]*\)", lambda m: m.group(1) or "", h)
    return re.sub(r"\s", "-", re.sub(r"[^\w\s-]", "", h.strip().lower()))


def headings(p):
    text = re.sub(r"```.*?```", "", p.read_text(encoding="utf-8"), flags=re.S)
    return {slug(m.group(1)) for m in re.finditer(r"^#{1,6} (.+)$", text, re.M)}


bad = n = 0
for doc in [ROOT / "README.md", ROOT / "CHANGELOG.md", *sorted((ROOT / "docs").glob("*.md")), ROOT / "reports" / "TEST_REPORT.md"]:
    text = re.sub(r"```.*?```", "", doc.read_text(encoding="utf-8"), flags=re.S)
    for m in re.finditer(r"\]\(([^)\s]+)\)", text):
        url = m.group(1)
        if re.match(r"[a-z]+:", url):
            continue
        n += 1
        path, _, anchor = url.partition("#")
        target = (doc.parent / path).resolve() if path else doc
        if not target.exists():
            print(f"{doc.relative_to(ROOT)}: {url} does not exist")
            bad += 1
        elif anchor and target.suffix == ".md" and anchor not in headings(target):
            print(f"{doc.relative_to(ROOT)}: {url}: no such heading")
            bad += 1
print(f"{n} links, {bad} broken")
sys.exit(bool(bad))
