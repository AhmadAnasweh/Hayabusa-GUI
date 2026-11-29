"""Remove the threat-intel results and the first-seen findings from a case (to test a lookup from scratch).
usage: python -I reset_case_intel.py <case dir>"""
import sqlite3
import sys
from pathlib import Path

c = sqlite3.connect(Path(sys.argv[1]) / "case.sqlite")
c.execute("DELETE FROM ti_ip")
c.execute("DELETE FROM anomalies WHERE rule_id IN ('BA-015','BA-016')")
c.execute("DELETE FROM meta WHERE key = 'first_seen'")
c.commit()
print("lookups:", c.execute("SELECT COUNT(*) FROM ti_ip").fetchone()[0], "| findings left:", c.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0])
