"""Fallout 4 NG (1.10.984) explorer: fo4_ae.py on the NG exe + a code comparer NG <-> AE / OG.

Address Library ids: NG and AE share 383 582 ids (meh321 kept the NG id when the AE function matched), so a
libxse/commonlibf4 (AE) id that is in the NG database names the same function or global in NG. Names here:
libxse IDs.h / IDs_VTABLE.h ids present in the NG database, plus alandtse/CommonLibF4 RelocationID(og, ng)
pairs named through the OG PDB ("og:" prefix: the name of the OG function the pair says it is).

Usage (as fo4_ae.py: sym/dis/id/at/xref/calls/str/ptr/q), plus:
  python fo4_ng.py cmp <id>                 one id in both NG and AE databases: NG and AE code side by side
                                            (addresses masked; struct offsets/immediates kept), diff + similarity
  python fo4_ng.py cmpog <og-id|og-rva> <ng-id|ng-rva>
                                            the same for an OG function (1.10.163 exe + PDB names) and NG code

Paths: NG game D:\\Games\\Fallout 4 NG, NG/OG Address Library from _research\\address-library-aio.
"""
import difflib
import os
import re
import struct
import sys

import fo4_ae as base

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
AIO = os.path.join(ROOT, "_research", "address-library-aio", "F4SE", "Plugins")
NG_EXE = r"D:/Games/Fallout 4 NG/Fallout4.exe"
NG_ADDRLIB = os.path.join(AIO, "version-1-10-984-0.bin")
AE_EXE = base.EXE
AE_ADDRLIB = base.ADDRLIB
OG_EXE = r"D:/Games/Fallout 4/Fallout4.exe"
OG_ADDRLIB = os.path.join(AIO, "version-1-10-163-0.bin")
ALANDTSE = os.path.join(ROOT, "fo4-nearest-quest-tracker", "f4se_plugin", "extern", "CommonLibF4", "CommonLibF4")

_libxse_names = base.names


def og_ids():
    d = open(OG_ADDRLIB, "rb").read()
    n = struct.unpack_from("<Q", d)[0]
    pairs = struct.unpack_from("<%dQ" % (2 * n), d, 8)
    return {pairs[i]: pairs[i + 1] for i in range(0, 2 * n, 2)}


def og_names():
    """OG rva -> PDB public name."""
    sys.path.insert(0, HERE)
    import fo4_pdb
    return {rva: name for name, rva in fo4_pdb.load()["pubs"].items()}


def alandtse_pairs():
    pairs = set()
    for top in ("include", "src"):
        for dirpath, _, files in os.walk(os.path.join(ALANDTSE, top)):
            for f in files:
                if f.endswith((".h", ".cpp")):
                    text = open(os.path.join(dirpath, f), encoding="utf-8", errors="replace").read()
                    pairs.update((int(a), int(b)) for a, b in re.findall(r"RelocationID\(\s*(\d+),\s*(\d+)", text))
    return pairs


def ng_names(ids):
    out = _libxse_names(ids)
    og = og_ids()
    pdb = og_names()
    for og_id, ng_id in alandtse_pairs():
        rva = ids.get(ng_id)
        name = pdb.get(og.get(og_id))
        if rva is not None and name and rva not in out:
            out[rva] = "og:" + name
    return out


def normalized(img, nm, rva, use_names=True):
    """Instructions of a function: absolute addresses -> name (if known) or ADDR, jumps inside -> label."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    f = img.func_at(rva)
    parts = img.ranges(f[0]) if f and f[0] == rva else [(rva, f[1] if f else rva + 0x400)]
    out = []
    for begin, end in parts:
        for ins in md.disasm(bytes(img.data[begin:end]), base.IMAGE_BASE + begin):
            ops = ins.op_str

            def sub(m):
                tgt = int(m.group(0), 16) - base.IMAGE_BASE
                if any(b <= tgt < e for b, e in parts):
                    return "L"
                name = nm.label(tgt) if use_names and 0 < tgt < len(img.data) else None
                return ("<%s>" % re.sub(r"\+[0-9A-F]+$", "+?", name)[:60]) if name and not name.startswith("sub_") else "ADDR"
            ops = re.sub(r"rip ([+-]) 0x([0-9a-f]+)", lambda m: "0x%x" % (
                ins.address + ins.size + (int(m.group(2), 16) if m.group(1) == "+" else -int(m.group(2), 16))), ops)
            ops = re.sub(r"0x14[0-9a-f]{7}", sub, ops)
            # image-relative tables (jump tables, rva arrays): [reg + reg*n + rva]
            ops = re.sub(r"\+ 0x[0-9a-f]{6,7}\]", "+ RVA]", ops)
            out.append(("%-6s %s" % (ins.mnemonic, ops), ins.address - base.IMAGE_BASE))
    return out


def compare(a_title, a, b_title, b):
    la = [t for t, _ in a]
    lb = [t for t, _ in b]
    sm = difflib.SequenceMatcher(None, la, lb, autojunk=False)
    print("; %s: %d instructions, %s: %d, similarity %.3f" % (a_title, len(la), b_title, len(lb), sm.ratio()))
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        for k in range(max(i2 - i1, j2 - j1)):
            left = ("%08X %s" % (a[i1 + k][1], la[i1 + k])) if i1 + k < i2 else ""
            right = ("%08X %s" % (b[j1 + k][1], lb[j1 + k])) if j1 + k < j2 else ""
            print("%-70s | %s" % (left[:70], right[:90]))


def raw_targets(img, rva):
    """Instruction index -> absolute rva its operand points to (RIP-relative or rel32 call/jmp)."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    f = img.func_at(rva)
    parts = img.ranges(f[0]) if f else [(rva, rva + 0x400)]
    out = []
    for begin, end in parts:
        for ins in md.disasm(bytes(img.data[begin:end]), base.IMAGE_BASE + begin):
            m = re.search(r"rip ([+-]) 0x([0-9a-f]+)", ins.op_str)
            t = None
            if m:
                t = ins.address + ins.size + (int(m.group(2), 16) if m.group(1) == "+" else -int(m.group(2), 16))
            else:
                m = re.fullmatch(r"0x([0-9a-f]+)", ins.op_str)
                if m:
                    t = int(m.group(1), 16)
            out.append((ins.address - base.IMAGE_BASE, None if t is None else t - base.IMAGE_BASE))
    return out


def gcheck(arg):
    """A global/function of the NG database without a shared AE id: for the NG functions (with an id that
    AE also has) that reference it, the libxse name of what the aligned AE instruction references."""
    ng_ids_ = base.addrlib(NG_ADDRLIB)
    ae_ids = base.addrlib(AE_ADDRLIB)
    tgt = ng_ids_[int(arg[3:])] if arg.startswith("id:") else int(arg, 16)
    ng_img, ae_img = base.Image(NG_EXE), base.Image(AE_EXE)
    ng_nm = base.Names(ng_img, ng_names(ng_ids_))
    ae_nm = base.Names(ae_img, _libxse_names(ae_ids))
    ng_by_rva = {r: i for i, r in ng_ids_.items()}
    seen = set()
    shown = 0
    for site, _ in base.xrefs(ng_img, tgt):
        f = ng_img.func_at(site)
        if not f or f[0] in seen:
            continue
        seen.add(f[0])
        fid = ng_by_rva.get(f[0])
        if fid is None or fid not in ae_ids:
            continue
        a = normalized(ng_img, ng_nm, f[0], False)
        b = normalized(ae_img, ae_nm, ae_ids[fid], False)
        ra, rb = raw_targets(ng_img, f[0]), raw_targets(ae_img, ae_ids[fid])
        sm = difflib.SequenceMatcher(None, [t for t, _ in a], [t for t, _ in b], autojunk=False)
        idx = next((k for k, (_, r) in enumerate(a) if r == site or (k + 1 < len(a) and a[k][1] < site < a[k + 1][1])), None)
        hit = None
        for i1, j1, n in sm.get_matching_blocks():
            if idx is not None and i1 <= idx < i1 + n:
                hit = j1 + idx - i1
        ae_t = rb[hit][1] if hit is not None and hit < len(rb) else None
        print("NG %08X in %s (id %d, similarity %.2f) -> AE %s" % (
            site, ng_nm.label(f[0]), fid, sm.ratio(),
            ("%X %s" % (ae_t, ae_nm.label(ae_t))) if ae_t is not None else "not aligned"))
        shown += 1
        if shown >= 6:
            break
    if not shown:
        print("no referencing function with an id shared by NG and AE")


def main():
    base.EXE = NG_EXE
    base.ADDRLIB = NG_ADDRLIB
    base.names = ng_names
    if len(sys.argv) >= 3 and sys.argv[1] in ("cmp", "cmpx"):
        ng_ids_ = base.addrlib(NG_ADDRLIB)
        ae_ids = base.addrlib(AE_ADDRLIB)
        if sys.argv[1] == "cmp":
            i = int(sys.argv[2].removeprefix("id:"))
            ng_rva, ae_rva = ng_ids_[i], ae_ids[i]
        else:
            # cmpx <ng-rva|id:n> <ae-rva|id:n>: different ids (AE moved many globals/functions to new ids)
            pick = lambda a, ids: ids[int(a[3:])] if a.startswith("id:") else int(a, 16)
            ng_rva, ae_rva = pick(sys.argv[2], ng_ids_), pick(sys.argv[3], ae_ids)
        ng_img, ae_img = base.Image(NG_EXE), base.Image(AE_EXE)
        ng_nm = base.Names(ng_img, ng_names(ng_ids_))
        ae_nm = base.Names(ae_img, _libxse_names(ae_ids))
        compare("NG %X" % ng_rva, normalized(ng_img, ng_nm, ng_rva),
                "AE %X" % ae_rva, normalized(ae_img, ae_nm, ae_rva))
        return
    if len(sys.argv) >= 3 and sys.argv[1] == "gcheck":
        gcheck(sys.argv[2])
        return
    if len(sys.argv) >= 4 and sys.argv[1] == "cmpog":
        ng_ids_ = base.addrlib(NG_ADDRLIB)
        og = og_ids()
        a, b = sys.argv[2], sys.argv[3]
        og_rva = og[int(a[3:])] if a.startswith("id:") else int(a, 16)
        ng_rva = ng_ids_[int(b[3:])] if b.startswith("id:") else int(b, 16)
        og_img, ng_img = base.Image(OG_EXE), base.Image(NG_EXE)
        pdb = og_names()
        og_nm = base.Names(og_img, pdb)
        ng_nm = base.Names(ng_img, ng_names(ng_ids_))
        print("; OG %s" % og_nm.label(og_rva))
        compare("OG %X" % og_rva, normalized(og_img, og_nm, og_rva, False),
                "NG %X" % ng_rva, normalized(ng_img, ng_nm, ng_rva, False))
        return
    base.main()


if __name__ == "__main__":
    main()
