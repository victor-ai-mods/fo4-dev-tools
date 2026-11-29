"""Fallout 4 1.10.163 symbol explorer.

Source: Data\\F4SE\\Plugins\\Fallout4.pdb (ships for Buffout4 crash logs; GUID/age match
Fallout4.exe 1.10.163). It is a reconstructed PDB: real engine function names + RVAs,
but NO struct layouts (TESQuest has size 1, no fields). Layouts come from CommonLibF4
and must be checked against the disassembly.

Usage:
  python fo4_pdb.py sym <regex>        public symbols matching regex: RVA, Address Library ID, name
  python fo4_pdb.py dis <regex|hexrva> [n]
                                       disassemble a function (first match), n instructions
                                       (default: until ret/int3), calls/jumps annotated with names
  python fo4_pdb.py id <hexrva>|id:<n> RVA -> Address Library ID, or ID -> RVA
  python fo4_pdb.py at <hexrva>        nearest symbol at or before an RVA
  python fo4_pdb.py xref <regex|hexrva> direct call/jmp sites (E8/E9 rel32) and RIP-relative refs

The first run builds a cache (fo4_pdb_cache.pickle next to this script).
"""
import bisect
import os
import pickle
import re
import struct
import sys
import uuid

GAME = r"D:/Games/Fallout 4"
PDB = GAME + "/Data/F4SE/Plugins/Fallout4.pdb"
EXE = GAME + "/Fallout4.exe"
ADDRLIB = GAME + "/Data/F4SE/Plugins/version-1-10-163-0.bin"
CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fo4_pdb_cache.pickle")
IMAGE_BASE = 0x140000000


def msf_streams(path):
    d = open(path, "rb").read()
    assert d[:24] == b"Microsoft C/C++ MSF 7.00"
    bs, _, _, dirsize, _, dirmap = struct.unpack_from("<6I", d, 32)
    blk = lambda i: d[i * bs:(i + 1) * bs]
    ndb = (dirsize + bs - 1) // bs
    dir_ = b"".join(blk(b) for b in struct.unpack_from("<%dI" % ndb, blk(dirmap)))[:dirsize]
    ns = struct.unpack_from("<I", dir_)[0]
    sizes = struct.unpack_from("<%dI" % ns, dir_, 4)
    off, out = 4 + 4 * ns, []
    for s in sizes:
        s = 0 if s == 0xFFFFFFFF else s
        n = (s + bs - 1) // bs
        out.append(b"".join(blk(x) for x in struct.unpack_from("<%dI" % n, dir_, off))[:s])
        off += 4 * n
    return out


def build():
    st = msf_streams(PDB)
    guid = str(uuid.UUID(bytes_le=st[1][12:28]))
    dbi = st[3]
    symrec = struct.unpack_from("<H", dbi, 20)[0]
    modsz, seccon, secmap, srcinfo, tsm, _, _, ecsz = struct.unpack_from("<8I", dbi, 24)
    dbg = struct.unpack_from("<11H", dbi, 64 + modsz + seccon + secmap + srcinfo + tsm + ecsz)
    sech = st[dbg[5]]
    rvas = [struct.unpack_from("<8sIIII", sech, i * 40)[2] for i in range(len(sech) // 40)]
    sr, pubs, p = st[symrec], {}, 0
    while p < len(sr):
        ln, kind = struct.unpack_from("<HH", sr, p)
        if kind == 0x110E:
            _, o, seg = struct.unpack_from("<IIH", sr, p + 4)
            e = sr.index(b"\x00", p + 14)
            if 1 <= seg <= len(rvas):
                pubs[sr[p + 14:e].decode("latin1")] = rvas[seg - 1] + o
        p += ln + 2
    return {"guid": guid, "pubs": pubs}


def load():
    if os.path.exists(CACHE) and os.path.getmtime(CACHE) > os.path.getmtime(PDB):
        return pickle.load(open(CACHE, "rb"))
    c = build()
    pickle.dump(c, open(CACHE, "wb"), protocol=pickle.HIGHEST_PROTOCOL)
    return c


def addrlib():
    """version-1-10-163-0.bin: u64 count, then (u64 id, u64 rva) pairs. Returns rva -> id."""
    d = open(ADDRLIB, "rb").read()
    n = struct.unpack_from("<Q", d)[0]
    pairs = struct.unpack_from("<%dQ" % (2 * n), d, 8)
    return {pairs[i + 1]: pairs[i] for i in range(0, 2 * n, 2)}


class Syms:
    def __init__(self, pubs):
        self.pubs = pubs
        items = sorted((rva, n) for n, rva in pubs.items())
        self.rvas = [r for r, _ in items]
        self.names = [n for _, n in items]

    def at(self, rva):
        i = bisect.bisect_right(self.rvas, rva) - 1
        if i < 0:
            return None
        off = rva - self.rvas[i]
        return self.names[i] + ("+%X" % off if off else "")


def disasm(rva, count, syms):
    import capstone
    import pefile
    pe = pefile.PE(EXE, fast_load=True)
    data = pe.get_memory_mapped_image()[rva:rva + 0x4000]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    n = 0
    for ins in md.disasm(data, IMAGE_BASE + rva):
        note = ""
        m = re.search(r"0x([0-9a-f]{9,})", ins.op_str)
        if m:
            tgt = int(m.group(1), 16) - IMAGE_BASE
            if 0 < tgt < 0x7000000:
                name = syms.at(tgt)
                if name:
                    note = "   ; " + name[:150]
        print("%08X  %-8s %s%s" % (ins.address - IMAGE_BASE, ins.mnemonic, ins.op_str, note))
        n += 1
        if (count and n >= count) or (not count and ins.mnemonic in ("int3",)):
            break
        if not count and ins.mnemonic == "ret" and n > 3:
            # keep going only if the next byte is not padding
            nxt = data[ins.address - IMAGE_BASE - rva + ins.size]
            if nxt == 0xCC:
                break


def xrefs(tgt):
    """Scan .text for E8/E9 rel32 to tgt, and any 4-byte RIP-relative displacement hitting tgt."""
    import pefile
    pe = pefile.PE(EXE, fast_load=True)
    text = next(x for x in pe.sections if x.Name.startswith(b".text"))
    base = text.VirtualAddress
    data = text.get_data()
    out = []
    import numpy as np
    arr = np.frombuffer(data, dtype=np.uint8)
    n = len(data) - 4
    disp = arr[1:n + 1].astype(np.int64) | (arr[2:n + 2].astype(np.int64) << 8) |         (arr[3:n + 3].astype(np.int64) << 16) | (arr[4:n + 4].astype(np.int64) << 24)
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    pos = np.arange(n, dtype=np.int64) + base
    # candidate: byte at i is the last opcode byte, disp at i+1, instruction ends at i+5
    hit = np.nonzero(pos + 5 + disp == tgt)[0]
    for i in hit:
        op = data[i]
        kind = {0xE8: "call", 0xE9: "jmp"}.get(op, "ref?")
        out.append((base + int(i), kind))
    # RIP-relative with trailing imm (e.g. cmp [rip+x], imm8) is missed; good enough for code xrefs
    return out


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    cmd, arg = sys.argv[1], sys.argv[2]
    c = load()
    syms = Syms(c["pubs"])
    if cmd == "sym":
        rx, ids = re.compile(arg), addrlib()
        for rva, n in zip(syms.rvas, syms.names):
            if rx.search(n):
                print("rva %08X  id %-8s %s" % (rva, ids.get(rva, "-"), n[:220]))
    elif cmd == "dis":
        if re.fullmatch(r"[0-9A-Fa-f]{5,8}", arg):
            rva = int(arg, 16)
        else:
            rx = re.compile(arg)
            hits = [(r, n) for r, n in zip(syms.rvas, syms.names) if rx.search(n)]
            if not hits:
                print("no match")
                return
            rva, name = hits[0]
            print("; %s  (rva %X)" % (name, rva))
        disasm(rva, int(sys.argv[3]) if len(sys.argv) > 3 else 0, syms)
    elif cmd == "id":
        ids = addrlib()
        if arg.startswith("id:"):
            want = int(arg[3:])
            print(["id %d -> rva %X  %s" % (want, r, syms.at(r)) for r, i in ids.items() if i == want])
        else:
            rva = int(arg, 16)
            print("rva %X -> id %s" % (rva, ids.get(rva)))
    elif cmd == "xref":
        if re.fullmatch(r"[0-9A-Fa-f]{5,8}", arg):
            tgt = int(arg, 16)
        else:
            rx = re.compile(arg)
            tgt = next(r for r, n in zip(syms.rvas, syms.names) if rx.search(n))
            print("; target %X %s" % (tgt, syms.at(tgt)))
        for site, kind in xrefs(tgt):
            print("%08X  %-5s %s" % (site, kind, syms.at(site)))
    elif cmd == "at":
        print(syms.at(int(arg, 16)))


if __name__ == "__main__":
    main()
