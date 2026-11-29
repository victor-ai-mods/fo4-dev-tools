"""Summarize a perfmon.py + PresentMon capture: python analyze.py <log_dir>"""
import csv, os, statistics as st, sys
from collections import Counter

d = sys.argv[1]
rows = list(csv.DictReader(open(os.path.join(d, "frames.csv"), encoding="utf-8-sig")))
f = lambda r, k: float(r[k]) if r[k] not in ("NA", "") else None
print("frames:", len(rows), "| SyncInterval:", Counter(r["SyncInterval"] for r in rows).most_common(),
      "| PresentMode:", Counter(r["PresentMode"] for r in rows).most_common(), "| Hybrid:", Counter(r["HybridPresent"] for r in rows).most_common())
def pct(vals, p): vals = sorted(vals); return vals[min(len(vals) - 1, int(p / 100 * len(vals)))]
for k in ("MsBetweenPresents", "MsBetweenDisplayChange", "MsCPUBusy", "MsCPUWait", "MsGPUTime", "MsGPUBusy", "MsInPresentAPI", "MsUntilDisplayed", "MsAnimationError"):
    v = [x for x in (f(r, k) for r in rows) if x is not None]
    if v:
        print("%-24s n=%5d mean=%7.2f p50=%7.2f p95=%7.2f p99=%7.2f max=%8.2f" % (k, len(v), st.mean(v), pct(v, 50), pct(v, 95), pct(v, 99), max(v)))
disp = [f(r, "MsBetweenDisplayChange") for r in rows]
nd = sum(1 for r in rows if r["MsUntilDisplayed"] in ("NA", ""))
print("not displayed (dropped):", nd)
bp = [f(r, "MsBetweenPresents") for r in rows]
print("present intervals > 50 ms:", sum(1 for x in bp if x and x > 50), "> 100 ms:", sum(1 for x in bp if x and x > 100))
# per-10-second timeline
buckets = {}
for r in rows:
    t = r["TimeInDateTime"][11:18]  # HH:MM:S (10 s buckets)
    buckets.setdefault(t, []).append(r)
print("\n10s bucket  fps  p99ms  cpuBusy gpuBusy gpuTime  sync")
for t, rs in buckets.items():
    bpv = [f(r, "MsBetweenPresents") for r in rs]
    dur = sum(x for x in bpv if x) / 1000
    print("%s0  %5.1f %6.1f %7.1f %7.1f %7.1f  %s" % (t, len(rs) / dur if dur else 0, pct([x for x in bpv if x], 99),
          st.mean([f(r, "MsCPUBusy") for r in rs if f(r, "MsCPUBusy") is not None] or [0]),
          st.mean([f(r, "MsGPUBusy") for r in rs if f(r, "MsGPUBusy") is not None] or [0]),
          st.mean([f(r, "MsGPUTime") for r in rs if f(r, "MsGPUTime") is not None] or [0]),
          Counter(r["SyncInterval"] for r in rs).most_common(1)[0][0]))
