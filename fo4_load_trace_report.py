"""Report of load_trace.py output: python trace_report.py trace.jsonl [from_s to_s]  (seconds of the launch.py clock ~ wall)"""
import json
import os
import sys
from collections import defaultdict

path = sys.argv[1]
t_from = float(sys.argv[2]) if len(sys.argv) > 2 else 0
t_to = float(sys.argv[3]) if len(sys.argv) > 3 else 1e9
rows = [json.loads(line) for line in open(path, encoding='utf-8')]
per_bucket = []
tot = defaultdict(lambda: [0, 0, 0, 0])
ext = defaultdict(lambda: [0, 0, 0, 0])
opens_all = []
for r in rows:
    if 'agg' not in r:
        continue
    w = r['wall']
    if not (t_from <= w <= t_to):
        continue
    n_open = sum(a[1] for a in r['agg'])
    rb = sum(a[2] for a in r['agg'])
    rms = sum(a[3] for a in r['agg'])
    per_bucket.append((w, n_open, rb, rms))
    for p, o, b, ms, oms in r['agg']:
        k = p.lower()
        t = tot[k]
        t[0] += o; t[1] += b; t[2] += ms; t[3] += oms
        e = ext[os.path.splitext(k)[1] or os.path.basename(k)[:12]]
        e[0] += o; e[1] += b; e[2] += ms; e[3] += oms
    opens_all += r['opens']
print('window %.0f..%.0f s: %d buckets, opens %d, read %.1f MB, read ms %d, open ms %d' % (
    t_from, t_to, len(per_bucket), sum(b[1] for b in per_bucket), sum(b[2] for b in per_bucket) / 1e6,
    sum(b[3] for b in per_bucket), sum(v[3] for v in tot.values())))
print('\n-- per 2 s: opens / MB read / read ms')
acc = defaultdict(lambda: [0, 0, 0])
for w, o, b, ms in per_bucket:
    k = int(w // 2) * 2
    acc[k][0] += o; acc[k][1] += b; acc[k][2] += ms
for k in sorted(acc):
    o, b, ms = acc[k]
    print('%5d s  %5d  %7.1f  %6d %s' % (k, o, b / 1e6, ms, '#' * min(60, int(b / 2e6))))
print('\n-- by extension: opens, MB, read ms, open ms')
for k, v in sorted(ext.items(), key=lambda kv: -(kv[1][2] + kv[1][3]))[:15]:
    print('%-14s %6d %8.1f %7d %7d' % (k, v[0], v[1] / 1e6, v[2], v[3]))
print('\n-- top files by read + open ms')
for k, v in sorted(tot.items(), key=lambda kv: -(kv[1][2] + kv[1][3]))[:25]:
    print('%7d ms read %7d ms open %6d opens %8.1f MB  %s' % (v[2], v[3], v[0], v[1] / 1e6, k[-110:]))
print('\n-- slowest single opens')
for o in sorted(opens_all, key=lambda o: -o[2])[:15]:
    print('%8.1f s  thread %6d  %5d ms  %s' % (o[0] / 1000, o[1], o[2], o[3][-110:]))
