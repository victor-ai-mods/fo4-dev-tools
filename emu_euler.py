"""Runs NiMatrix3::FromEulerAnglesXYZ of Fallout4.exe 1.10.163 in a CPU emulator (unicorn) and prints the matrix it
builds - what TESObjectREFR::GetOrientation (and so Update3DPosition) makes of a REFR's DATA angles
(rx, ry, rz) for every non-actor ref.

  python emu_euler.py rx ry rz        (degrees) -> the 3x3 matrix as stored (rows; NiMatrix3 = 3 x NiPoint4)
  python emu_euler.py --check         compares with the conventions in fo4-ncr-mercs tools/scene_render.ref_matrix

pip install unicorn pefile. Found 2026-10-17: a 45-degree tilted hatch stood wrong in game.
"""
import math
import os
import struct
import sys

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_MEM_UNMAPPED
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3

EXE = r'D:\Games\Fallout 4\Fallout4.exe'
FUNC_RVA = 0x1B90DA0                       # NiMatrix3::FromEulerAnglesXYZ(float, float, float) (tools/fo4_pdb.py)
STACK, OUT, STOP = 0x10000000, 0x20000000, 0x30000000

_pe = pefile.PE(EXE, fast_load=True)
BASE = _pe.OPTIONAL_HEADER.ImageBase


def _emu():
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    size = (_pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
    uc.mem_map(BASE, size)
    uc.mem_write(BASE, _pe.header)
    for s in _pe.sections:
        data = s.get_data()
        uc.mem_write(BASE + s.VirtualAddress, data[:max(0, min(len(data), size - s.VirtualAddress))])
    uc.mem_map(STACK, 0x100000)
    uc.mem_map(OUT, 0x1000)
    uc.mem_map(STOP, 0x1000)
    uc.mem_write(STOP, b'\xc3')

    def unmapped(uc, access, address, size, value, data):
        raise RuntimeError('unmapped access at %x' % address)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)
    return uc


_uc = None


def from_euler_xyz(rx, ry, rz):
    """radians -> 3x3 rows as the engine stores them"""
    global _uc
    if _uc is None:
        _uc = _emu()
    uc = _uc
    uc.mem_write(OUT, bytes(64))
    sp = STACK + 0x80000
    uc.mem_write(sp, struct.pack('<Q', STOP))            # return address
    uc.reg_write(UC_X86_REG_RSP, sp)
    uc.reg_write(UC_X86_REG_RCX, OUT)
    for reg, a in ((UC_X86_REG_XMM1, rx), (UC_X86_REG_XMM2, ry), (UC_X86_REG_XMM3, rz)):
        uc.reg_write(reg, struct.unpack('<I', struct.pack('<f', a))[0])
    uc.emu_start(BASE + FUNC_RVA, STOP)
    raw = struct.unpack('<12f', uc.mem_read(OUT, 48))
    return [list(raw[0:3]), list(raw[4:7]), list(raw[8:11])]


def main():
    if sys.argv[1:] == ['--check']:
        import numpy as np
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'fo4-ncr-mercs', 'tools'))
        from scene_render import ref_matrix
        rng = np.random.default_rng(3)
        for _ in range(4):
            a = rng.uniform(-math.pi, math.pi, 3)
            m = np.array(from_euler_xyz(*a))
            r = ref_matrix(0, 0, 0, *a)[:3, :3]
            print('angles', np.round(np.degrees(a), 1), ' |engine - ref_matrix| %.4f  |engine^T - ref_matrix| %.4f'
                  % (np.abs(m - r).max(), np.abs(m.T - r).max()))
        return
    a = [math.radians(float(x)) for x in sys.argv[1:4]]
    for row in from_euler_xyz(*a):
        print(' '.join('%8.4f' % v for v in row))


if __name__ == '__main__':
    main()
