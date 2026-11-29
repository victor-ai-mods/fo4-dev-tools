"""Fallout 4 AE (1.11.191) explorer: the AE counterpart of fo4_pdb.py (there is no PDB for AE).

Names: libxse/commonlibf4 include/RE/IDs.h (functions/globals, ~1100) and IDs_VTABLE.h (vtables), resolved
through the AE Address Library. Function bounds: the exe's .pdata (chained unwind entries folded into
their parent), so every function has a start even without a name ("sub_<rva>").

Usage:
  python fo4_ae.py sym <regex>            named addresses: RVA, Address Library ID, name
  python fo4_ae.py dis <name|hexrva|id:n> [n]
                                          disassemble from the function start (or the RVA), n instructions
                                          (default: to the function end), calls/refs annotated with names
  python fo4_ae.py id <hexrva>|id:<n>     RVA -> Address Library ID, or ID -> RVA
  python fo4_ae.py at <hexrva>            function containing an RVA (+ name)
  python fo4_ae.py xref <name|hexrva|id:n> call/jmp sites and RIP-relative refs, with the calling function
  python fo4_ae.py calls <name|hexrva|id:n>
                                          direct call targets of a function, in order
  python fo4_ae.py str <text>             ASCII/UTF-16 strings containing text (exact case) + code refs + data pointers
  python fo4_ae.py ptr <name|hexrva>      8-byte absolute pointers to an RVA in .rdata/.data (tables)
  python fo4_ae.py q <hexrva> [n]          n raw qwords at an RVA, pointers annotated

Paths: AE game D:\\Games\\F4_AE, Address Library from the AE MO2 mod, libxse headers from the NQT submodule.
"""
import bisect
import os
import re
import struct
import sys

GAME = r"D:/Games/F4_AE"
EXE = GAME + "/Fallout4.exe"
ADDRLIB = r"D:/Games/MO2 Fallout 4 AE/mods/Address Library 1.11.191/F4SE/Plugins/version-1-11-191-0.bin"
LIBXSE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "fo4-nearest-quest-tracker", "f4se_plugin", "extern", "commonlibf4-ae", "include", "RE")
IMAGE_BASE = 0x140000000


class Image:
    def __init__(self, exe=None):
        import pefile
        pe = pefile.PE(exe or EXE, fast_load=True)
        self.data = pe.get_memory_mapped_image()
        self.sections = {s.Name.rstrip(b"\0").decode(): (s.VirtualAddress, s.Misc_VirtualSize) for s in pe.sections}
        self._load_pdata()

    def _load_pdata(self):
        """.pdata entries; a chained entry (cold part, split prologue) belongs to its root function."""
        va, size = self.sections[".pdata"]
        raw = self.data[va:va + size]
        entries = [e for e in (struct.unpack_from("<III", raw, i) for i in range(0, len(raw) - 11, 12)) if e[0]]
        parent = {}
        for begin, end, unwind in entries:
            u = unwind & ~1
            if (self.data[u] >> 3) & 4:  # UNW_FLAG_CHAININFO: the parent RUNTIME_FUNCTION follows the codes
                count = self.data[u + 2]
                parent[begin] = struct.unpack_from("<I", self.data, u + 4 + ((count + 1) & ~1) * 2)[0]
        self.parts = []      # (begin, end, root), sorted by begin
        self.parts_of = {}   # root -> [(begin, end)]
        for begin, end, _ in sorted(entries):
            root = begin
            while root in parent:
                root = parent[root]
            self.parts.append((begin, end, root))
            self.parts_of.setdefault(root, []).append((begin, end))
        self.part_starts = [p[0] for p in self.parts]

    def func_at(self, rva):
        """(root start, end of the part holding rva) or None for a leaf function without unwind data."""
        i = bisect.bisect_right(self.part_starts, rva) - 1
        if i >= 0 and self.parts[i][0] <= rva < self.parts[i][1]:
            return self.parts[i][2], self.parts[i][1]
        return None

    def ranges(self, root):
        """All code ranges of a function, root part first."""
        parts = self.parts_of.get(root, [])
        return sorted(parts, key=lambda p: p[0] != root)


def addrlib(path=None):
    import numpy as np
    a = np.fromfile(path or ADDRLIB, dtype="<u8")
    n = int(a[0])
    a = a[1:1 + 2 * n].reshape(n, 2)
    return {int(i): int(r) for i, r in a}


def names(ids):
    """rva -> name from libxse IDs.h (nested namespaces) and IDs_VTABLE.h."""
    out = {}
    stack = []
    for line in open(os.path.join(LIBXSE, "IDs.h"), encoding="utf-8"):
        m = re.match(r"\s*namespace ([\w:]+)", line)
        if m:
            stack.append(m.group(1))
            continue
        if line.strip() == "}" and stack:
            stack.pop()
            continue
        m = re.search(r"REL::ID (\w+)\{ (\d+) \}", line)
        if m and int(m.group(2)) in ids:
            path = [s for s in stack if s != "RE::ID"]
            out.setdefault(ids[int(m.group(2))], "::".join(path + [m.group(1)]))
    for line in open(os.path.join(LIBXSE, "IDs_VTABLE.h"), encoding="utf-8"):
        m = re.search(r"(\w+)\{ REL::ID\((\d+)\)", line)
        if m and int(m.group(2)) in ids:
            out.setdefault(ids[int(m.group(2))], "vtable " + m.group(1))
    return out


class Names:
    def __init__(self, img, named):
        self.img = img
        self.named = named

    def label(self, rva):
        if rva in self.named:
            return self.named[rva]
        f = self.img.func_at(rva)
        if f:
            base = self.named.get(f[0], "sub_%X" % f[0])
            return base + ("+%X" % (rva - f[0]) if rva != f[0] else "")
        return None


def resolve(arg, ids, named):
    if arg.startswith("id:"):
        return ids[int(arg[3:])]
    if re.fullmatch(r"[0-9A-Fa-f]{5,8}", arg):
        return int(arg, 16)
    rx = re.compile(arg)
    hits = sorted((n, r) for r, n in named.items() if rx.search(n))
    if not hits:
        sys.exit("no match")
    if len(hits) > 1:
        print("; %d matches, first: %s" % (len(hits), ", ".join(n for n, _ in hits[:6])))
    return hits[0][1]


def code_ranges(img, rva, count):
    """What to disassemble: n instructions from rva; else every part of the function starting at rva; else
    (a leaf function without unwind data) up to the first ret followed by int3 padding."""
    f = img.func_at(rva)
    if count:
        return [(rva, rva + 16 * count)]
    if f and f[0] == rva:
        return img.ranges(rva)
    if f:
        return [(rva, f[1])]
    return [(rva, rva + 0x1000)]


def disasm(img, nm, rva, count):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    leaf = not count and not img.func_at(rva)
    n = 0
    for begin, end in code_ranges(img, rva, count):
        if begin != rva:
            print("; --- part %X-%X" % (begin, end))
        for ins in md.disasm(bytes(img.data[begin:end]), IMAGE_BASE + begin):
            note = ""
            for m in re.finditer(r"0x([0-9a-f]{9,})", ins.op_str):
                tgt = int(m.group(1), 16) - IMAGE_BASE
                if 0 < tgt < len(img.data):
                    name = nm.label(tgt)
                    if name:
                        note = "   ; " + name[:150]
            print("%08X  %-8s %s%s" % (ins.address - IMAGE_BASE, ins.mnemonic, ins.op_str, note))
            n += 1
            if count and n >= count:
                return
            if leaf and ins.mnemonic in ("ret", "jmp") and img.data[ins.address - IMAGE_BASE + ins.size] == 0xCC:
                return


def xrefs(img, tgt):
    """E8/E9 rel32 to tgt and 4-byte RIP-relative displacements ending an instruction (lea/mov/cmp...)."""
    import numpy as np
    va, size = img.sections[".text"]
    arr = np.frombuffer(bytes(img.data[va:va + size]), dtype=np.uint8)
    n = len(arr) - 5
    disp = (arr[1:n + 1].astype(np.int64) | (arr[2:n + 2].astype(np.int64) << 8) |
            (arr[3:n + 3].astype(np.int64) << 16) | (arr[4:n + 4].astype(np.int64) << 24))
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    pos = np.arange(n, dtype=np.int64) + va
    out = []
    for i in np.nonzero(pos + 5 + disp == tgt)[0]:
        out.append((va + int(i), {0xE8: "call", 0xE9: "jmp"}.get(int(arr[i]), "ref")))
    return out


def pointers(data, sections, tgt):
    """8-byte absolute pointers (image base + tgt) in .rdata/.data: tables of names, vtables, command tables."""
    import numpy as np
    out = []
    for sec in (".rdata", ".data"):
        va, size = sections[sec]
        size -= size % 8
        arr = np.frombuffer(bytes(data[va:va + size]), dtype="<u8")
        for i in np.nonzero(arr == IMAGE_BASE + tgt)[0]:
            out.append(va + int(i) * 8)
    return out


def calls(img, rva):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    f = img.func_at(rva)
    parts = img.ranges(f[0]) if f else [(rva, rva + 0x400)]
    inside = lambda t: any(b <= t < e for b, e in parts)
    out = []
    for begin, end in parts:
        for ins in md.disasm(bytes(img.data[begin:end]), IMAGE_BASE + begin):
            if ins.mnemonic in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", ins.op_str):
                tgt = int(ins.op_str, 16) - IMAGE_BASE
                if not inside(tgt):
                    out.append((ins.address - IMAGE_BASE, ins.mnemonic, tgt))
    return out


def strings(img, text):
    hits = []
    for sec in (".rdata", ".data"):
        va, size = img.sections[sec]
        blob = bytes(img.data[va:va + size])
        for enc in ("ascii", "utf-16-le"):
            needle = text.encode(enc)
            start = 0
            while True:
                i = blob.find(needle, start)
                if i < 0:
                    break
                # extend to the whole NUL-terminated string
                step = 1 if enc == "ascii" else 2
                b = i
                while b - step >= 0 and blob[b - step:b] != b"\0" * step:
                    b -= step
                e = blob.find(b"\0" * step, i)
                hits.append((va + b, blob[b:e].decode(enc, "replace")))
                start = i + 1
    return sorted(set(hits))


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    cmd, arg = sys.argv[1], sys.argv[2]
    ids = addrlib()
    if cmd == "id":
        if arg.startswith("id:"):
            print("id %s -> rva %X" % (arg[3:], ids.get(int(arg[3:]), 0)))
        else:
            rva = int(arg, 16)
            print("rva %X -> id %s" % (rva, [i for i, r in ids.items() if r == rva]))
        return
    named = names(ids)
    if cmd == "sym":
        rx = re.compile(arg)
        inv = {r: i for i, r in ids.items()}
        for rva, n in sorted(named.items()):
            if rx.search(n):
                print("rva %08X  id %-8s %s" % (rva, inv.get(rva, "-"), n))
        return
    img = Image()
    nm = Names(img, named)
    if cmd == "dis":
        rva = resolve(arg, ids, named)
        f = img.func_at(rva)
        print("; %s  (rva %X, function %s)" % (nm.label(rva), rva, "%X-%X" % f if f else "?"))
        disasm(img, nm, rva, int(sys.argv[3]) if len(sys.argv) > 3 else 0)
    elif cmd == "at":
        rva = int(arg, 16)
        f = img.func_at(rva)
        print("%s  function %s" % (nm.label(rva), "%X-%X" % f if f else "?"))
    elif cmd == "xref":
        tgt = resolve(arg, ids, named)
        print("; target %X %s" % (tgt, nm.label(tgt)))
        for site, kind in xrefs(img, tgt):
            print("%08X  %-5s %s" % (site, kind, nm.label(site)))
    elif cmd == "calls":
        rva = resolve(arg, ids, named)
        print("; %s" % nm.label(rva))
        for site, kind, tgt in calls(img, rva):
            print("%08X  %-4s %08X %s" % (site, kind, tgt, nm.label(tgt) or ""))
    elif cmd == "str":
        for rva, s in strings(img, arg):
            print("%08X  %r" % (rva, s[:120]))
            for site, kind in xrefs(img, rva):
                print("    %08X  %-5s %s" % (site, kind, nm.label(site)))
            for site in pointers(img.data, img.sections, rva):
                print("    %08X  ptr   (data)" % site)
    elif cmd == "ptr":
        for site in pointers(img.data, img.sections, resolve(arg, ids, named)):
            print("%08X  ptr" % site)
    elif cmd == "q":
        # raw qwords at an RVA, with names: python fo4_ae.py q <hexrva> [count]
        rva = int(arg, 16)
        for i in range(int(sys.argv[3]) if len(sys.argv) > 3 else 8):
            v = struct.unpack_from("<Q", img.data, rva + 8 * i)[0]
            t = v - IMAGE_BASE
            print("%08X  %016X  %s" % (rva + 8 * i, v, nm.label(t) if 0 < t < len(img.data) else ""))


if __name__ == "__main__":
    main()
