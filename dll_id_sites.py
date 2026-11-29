"""Address Library IDs used by a dumpbin /disasm listing of the OG/NG DLL (alandtse CommonLibF4).

For each call to IDDB::id2offset (REL::ID, inlined) or RelocationID::address/offset: the enclosing function
label, the ID immediates loaded just before, the global the result is stored to (static initializers).
Usage: python id_sites.py <disasm.txt> <ng.bin> <og.bin>
"""
import re
import struct
import sys

import numpy as np


def load_db(path, swap=False):
    a = np.fromfile(path, dtype="<u8")
    n = int(a[0])
    a = a[1:1 + 2 * n].reshape(n, 2)
    if swap:
        return {int(i): int(r) for r, i in a}
    return {int(i): int(r) for i, r in a}


lines = open(sys.argv[1], encoding="mbcs", errors="replace").read().splitlines()
ng = load_db(sys.argv[2])
label = "?"
out = []
for k, line in enumerate(lines):
    if line and not line.startswith(" ") and line.endswith(":"):
        label = line[:-1]
        continue
    m = re.search(r"call\s+(\?id2offset@IDDB|\?address@RelocationID|\?offset@RelocationID)", line)
    if not m:
        continue
    kind = "ID" if "id2offset" in m.group(1) else "RID"
    imms = []
    for j in range(k - 1, max(k - 10, 0), -1):
        prev = lines[j]
        if "call" in prev or (prev and not prev.startswith(" ")):
            break
        mm = re.search(r"mov\s+(edx|rdx|qword ptr \[r[bs]p[+-]\w+\]),(\w+)h?$", prev.strip())
        if mm:
            v = mm.group(2)
            try:
                imms.append(int(v.rstrip("h"), 16))
            except ValueError:
                pass
    imms.reverse()
    store = ""
    for j in range(k - 1, max(k - 12, 0), -1):
        tm = re.search(r"\[\?\$TSS0@\?1\?\?(\w+@\w+)", lines[j])
        if tm:
            store = "static in " + tm.group(1)
            break
    for j in range(k + 1, min(k + 8, len(lines))):
        sm = re.search(r"mov\s+qword ptr \[(\?[^\]]+)\],rax", lines[j])
        if sm:
            store = sm.group(1)
            break
    out.append((label, kind, imms, store, line.split(":")[0].strip()))

for label, kind, imms, store, addr in out:
    if kind == "ID":
        ids = imms[-1:] if imms else []
        status = "OG-only" + ("" if not ids else (" (in NG db)" if ids[0] in ng else " (NOT in NG db)"))
    else:
        ids = imms[-2:]
        status = "OG+NG" + ("" if len(ids) < 2 else (" ng ok" if ids[1] in ng else " ng MISSING"))
    print("%s  %-3s %-20s %-22s %s %s" % (addr, kind, ",".join(str(i) for i in ids), status, label[:110],
                                          ("-> " + store[:110]) if store else ""))
