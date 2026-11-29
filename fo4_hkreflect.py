"""Havok 2014 reflection inside Fallout4.exe 1.10.163: member layouts (with real offsets) and object sizes of Havok
classes - the source for reading/writing hkx packfiles (cloth: hcl* classes) when no SDK headers are at hand.

  python fo4_hkreflect.py member <name> [...]   the member records around each record named so (one class's members
                                                 are contiguous; neighbouring classes' runs follow - offsets restart)
  python fo4_hkreflect.py size <ClassName> [...] object size from the type table (e.g. hclObjectSpaceDeformerFourBlendEntryBlock)
  python fo4_hkreflect.py classes <regex>        class names in the exe matching regex

Found 2026-10-28 (fo4-winter-coats, docs/tasks/coat-on-net.md):
- hkClassMember records, 40 bytes: name ptr, class ptr, enum ptr, u8 type, u8 subtype, i16 cArraySize, u16 flags,
  u16 offset, attributes ptr. Types: 1 bool, 4 u8, 5 i16, 6 u16, 7 i32, 8 u32, 11 real, 12 hkVector4, 17 hkMatrix4,
  20 pointer, 22 hkArray (subtype = element type, 25 = struct), 24 enum, 25 struct, 33 hkStringPtr.
- the type table: 48-byte records (name ptr, '!Outer::Inner' name ptr, 0, func ptr, 0, size) - the sizes of nested
  structs (blocks) that the member records do not give.
- hkClass records themselves did not turn up by their name pointer (layout unknown) - not needed so far.
- A class's packfile signature (__classnames__) is NOT its name hash: hclStandardLinkConstraintSet and
  hclStretchLinkConstraintSet share 426B3354 (same member layout) - take signatures from real files.
"""
import re
import struct
import sys

import pefile

EXE = r'D:/Games/Fallout 4/Fallout4.exe'
MEMBER = 40

_pe = pefile.PE(EXE, fast_load=True)
IMG = _pe.get_memory_mapped_image()
BASE = _pe.OPTIONAL_HEADER.ImageBase


def cstr(va):
    r = va - BASE
    if not 0 <= r < len(IMG):
        return None
    e = IMG.find(b'\0', r, r + 200)
    s = IMG[r:e]
    return s.decode('ascii') if s and all(32 <= c < 127 for c in s) else None


def members_at(rva):
    """the contiguous run of member records around the record at rva -> [(name, type, subtype, cArraySize, flags,
    offset)]"""
    start = rva
    while cstr(struct.unpack_from('<Q', IMG, start - MEMBER)[0]) is not None:
        start -= MEMBER
    out, p = [], start
    while True:
        name = cstr(struct.unpack_from('<Q', IMG, p)[0])
        if name is None:
            return out
        t, st, carr, flags, off = struct.unpack_from('<BBhHH', IMG, p + 24)
        out.append((name, t, st, carr, flags, off))
        p += MEMBER


def refs(name):
    """rvas of the qwords pointing at the NUL-terminated string `name`"""
    out = []
    r = IMG.find(b'\0' + name.encode() + b'\0')
    while r >= 0:
        va = struct.pack('<Q', BASE + r + 1)
        q = IMG.find(va)
        while q >= 0:
            out.append(q)
            q = IMG.find(va, q + 8)
        r = IMG.find(b'\0' + name.encode() + b'\0', r + 1)
    return out


def member(name):
    seen = set()
    for ref in refs(name):
        run = members_at(ref)
        key = tuple(m[0] for m in run)
        if key in seen or len(run) > 80:
            continue
        seen.add(key)
        print('== around %r (%d records)' % (name, len(run)))
        for m in run:
            print('   %-40s type %2d sub %2d carr %3d flags %X off %d' % m)


def size(name):
    for ref in refs(name):
        q = struct.unpack_from('<6Q', IMG, ref)
        if cstr(q[1]) and cstr(q[1]).startswith('!'):
            print('%s: size %d (%s)' % (name, q[5], cstr(q[1])))


def classes(pattern):
    names = sorted({m.group(1).decode() for m in re.finditer(rb'\0(hc?[a-z]*[A-Z][A-Za-z0-9]*)\0', IMG)
                    if re.search(pattern, m.group(1).decode())})
    print('\n'.join(names))


if __name__ == '__main__':
    cmd, args = sys.argv[1], sys.argv[2:]
    for a in args:
        {'member': member, 'size': size, 'classes': classes}[cmd](a)
