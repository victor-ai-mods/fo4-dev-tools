"""Read the running DEV Fallout4.exe (OG 1.10.163) memory: find refs by form id, walk their 3D, dump each node/shape.

  python fo4_mem.py tree FE025808 [FE025809 ...]     scene graph of each ref's loaded 3D

Layouts: F4SE OG headers (fo4-lootman/f4se_plugin/lootman/f4se) - NiAVObject name +10, parent +28, world transform +70
(rotation 3x4 floats, translate +A0, scale +AC), worldBound +B0 (x y z r), flags +108 (bit 40 ShadowCaster, 39 NotVisible,
22 RenderUse); NiNode children NiTArray +120 (data +8, buf len u16 +10); BSGeometry modelBound +120, shaderProperty +138;
BSShaderProperty flags u64 +30. The form map: TESForm::GetFormByNumericID (RVA 152C90) reads the map pointer at RVA
58D36C8; map capacity u32 +C, sentinel +18, entries +28, entry = {u32 key, pad, form* +8, next* +10} (0x18).
REFR loaded data +F0 -> root node +08.
"""
import ctypes
import ctypes.wintypes as W
import struct
import subprocess
import sys

K32 = ctypes.windll.kernel32
DEV_EXE = r'd:\games\fallout 4 dev\fallout4.exe'
BASE = 0x140000000
FORM_MAP_PTR = 0x58D36C8


def dev_pid():
    r = subprocess.run(['powershell', '-NoProfile', '-Command',
                        "Get-CimInstance Win32_Process -Filter \"name='Fallout4.exe'\" | "
                        "ForEach-Object { '' + $_.ProcessId + '|' + $_.ExecutablePath }"], capture_output=True, text=True)
    for line in r.stdout.splitlines():
        pid, _, path = line.strip().partition('|')
        if path.lower() == DEV_EXE:
            return int(pid)
    sys.exit('dev Fallout4.exe not running')


class Proc:
    def __init__(self, pid):
        self.h = K32.OpenProcess(0x0010 | 0x0400, False, pid)      # VM_READ | QUERY_INFORMATION
        if not self.h:
            sys.exit('OpenProcess failed')

    def read(self, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t()
        if not K32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)) or got.value != n:
            raise OSError('read %X+%X failed' % (addr, n))
        return buf.raw

    def u64(self, a):
        return struct.unpack('<Q', self.read(a, 8))[0]

    def u32(self, a):
        return struct.unpack('<I', self.read(a, 4))[0]

    def cstr(self, a, n=128):
        try:
            return self.read(a, n).split(b'\0')[0].decode('latin1')
        except OSError:
            return '?'

    def fixed(self, a):
        """BSFixedString at a -> text (pool entry, chars at +18)"""
        p = self.u64(a)
        return self.cstr(p + 0x18) if p else ''


def find_forms(p, ids):
    m = p.u64(BASE + FORM_MAP_PTR)
    cap = p.u32(m + 0xC)
    entries = p.u64(m + 0x28)
    want, out = set(ids), {}
    chunk = 0x18 * 65536
    for off in range(0, cap * 0x18, chunk):
        raw = p.read(entries + off, min(chunk, cap * 0x18 - off))
        for i in range(0, len(raw), 0x18):
            key, form, nxt = struct.unpack_from('<I4xQQ', raw, i)
            if nxt and key in want:
                out[key] = form
    return out


VT_CACHE = {}


def vt_name(p, obj):
    vt = p.u64(obj) - BASE
    if vt not in VT_CACHE:
        VT_CACHE[vt] = rtti_name(p, p.u64(obj))
    return VT_CACHE[vt]


def rtti_name(p, vtbl):
    """MSVC x64 RTTI: vtbl[-1] -> CompleteObjectLocator (+0C type descriptor RVA) -> TypeDescriptor name at +10"""
    try:
        col = p.u64(vtbl - 8)
        td = BASE + struct.unpack('<i', p.read(col + 0xC, 4))[0]
        n = p.cstr(td + 0x10)
        return n[4:-2] if n.startswith('.?AV') else n
    except OSError:
        return '?'


FLAG_NAMES = {40: 'ShadowCaster', 39: 'NotVisible', 22: 'RenderUse', 23: 'MaterialsApplied', 11: 'AlwaysDraw',
              13: 'FixedBound', 15: 'IgnoreFade', 0: 'AppCulled'}


def flag_text(f):
    return ' '.join(n for b, n in sorted(FLAG_NAMES.items()) if f >> b & 1)


def walk(p, obj, depth=0, out=None):
    out = [] if out is None else out
    cls = vt_name(p, obj)
    name = p.fixed(obj + 0x10)
    flags = p.u64(obj + 0x108)
    wb = struct.unpack('<4f', p.read(obj + 0xB0, 16))
    line = '%s%s "%s" flags=%016X [%s] wbound=(%.1f %.1f %.1f r%.1f)' % (
        '  ' * depth, cls, name, flags, flag_text(flags), *wb)
    if 'TriShape' in cls or cls.startswith('BSGeometry'):
        mb = struct.unpack('<4f', p.read(obj + 0x120, 16))
        sp = p.u64(obj + 0x138)
        sflags = p.u64(sp + 0x30) if sp else 0
        line += '\n%s  modelBound=(%.1f %.1f %.1f r%.1f) shader=%s flags=%016X' % (
            '  ' * depth, *mb, vt_name(p, sp) if sp else '-', sflags)
    out.append(line)
    if 'Node' in cls:
        data = p.u64(obj + 0x128)
        n = struct.unpack('<H', p.read(obj + 0x130, 2))[0]
        for i in range(n):
            c = p.u64(data + 8 * i)
            if c:
                walk(p, c, depth + 1, out)
    return out


def module_base(p):
    mods = (ctypes.c_void_p * 1)()
    need = W.DWORD()
    if not ctypes.windll.psapi.EnumProcessModules(p.h, mods, ctypes.sizeof(mods), ctypes.byref(need)):
        sys.exit('EnumProcessModules failed')
    return mods[0]


def main(args):
    global BASE
    p = Proc(dev_pid())
    BASE = module_base(p)
    if p.read(BASE, 2) != b'MZ':
        sys.exit('unexpected image base')
    print('image base %X' % BASE)
    if args[0] in ('setbit', 'clearbit'):
        # setbit <ref formid> <shape name suffix, e.g. ":1"> <bit> - shader property flags (+30) of that shape;
        # bit 36 = kTwoSided: BSUtilityShader::SetupGeometry (RVA 28BAB50) then draws it with cull mode 0 (none), also in
        # the shadow map pass; the default mode 1 = D3D11_CULL_BACK (CreateRasterStateObjects, FrontCounterClockwise=1)
        fid, suffix, bit = int(args[1], 16), args[2], int(args[3])
        h = K32.OpenProcess(0x0010 | 0x0020 | 0x0008 | 0x0400, False, dev_pid())   # VM_READ|VM_WRITE|VM_OPERATION
        ref = find_forms(p, [fid]).get(fid)
        root = p.u64(p.u64(ref + 0xF0) + 0x8)
        data = p.u64(root + 0x128)
        n = struct.unpack('<H', p.read(root + 0x130, 2))[0]
        for i in range(n):
            c = p.u64(data + 8 * i)
            if c and p.fixed(c + 0x10).endswith(suffix):
                sp = p.u64(c + 0x138)
                old = p.u64(sp + 0x30)
                new = old | (1 << bit) if args[0] == 'setbit' else old & ~(1 << bit)
                ok = K32.WriteProcessMemory(h, ctypes.c_void_p(sp + 0x30), struct.pack('<Q', new), 8, None)
                print('%s: shader flags %016X -> %016X %s' % (p.fixed(c + 0x10), old, new, 'ok' if ok else 'WRITE FAILED'))
        return
    if args[0] == 'movez':
        # movez <ref formid> <shape suffix> <dz>: shift that shape's WORLD translate z (+A8) - static refs are not
        # re-updated every frame, so it holds until the cell reloads (test only)
        fid, suffix, dz = int(args[1], 16), args[2], float(args[3])
        h = K32.OpenProcess(0x0010 | 0x0020 | 0x0008 | 0x0400, False, dev_pid())
        ref = find_forms(p, [fid]).get(fid)
        root = p.u64(p.u64(ref + 0xF0) + 0x8)
        data = p.u64(root + 0x128)
        n = struct.unpack('<H', p.read(root + 0x130, 2))[0]
        for i in range(n):
            c = p.u64(data + 8 * i)
            if c and p.fixed(c + 0x10).endswith(suffix):
                z = struct.unpack('<f', p.read(c + 0xA8, 4))[0]
                bz = struct.unpack('<f', p.read(c + 0xB8, 4))[0]
                what = args[4] if len(args) > 4 else 'both'      # both | pos | bound
                if what in ('both', 'pos'):
                    K32.WriteProcessMemory(h, ctypes.c_void_p(c + 0xA8), struct.pack('<f', z + dz), 4, None)
                if what in ('both', 'bound'):
                    K32.WriteProcessMemory(h, ctypes.c_void_p(c + 0xB8), struct.pack('<f', bz + dz), 4, None)
                print('%s: %s; world z %.1f, bound z %.1f, shifted %.1f' % (p.fixed(c + 0x10), what, z, bz, dz))
        return
    if args[0] == 'sun':
        # Sky::GetInstance (RVA 128CB0) reads RVA 59DB980; Sky +08 root (follows the camera), +80 Sun;
        # Sun (commonlibf4-ae Sun.h) +20 sunBase BSTriShape, +38 light NiDirectionalLight
        sky = p.u64(BASE + 0x59DB980)
        sun = p.u64(sky + 0x80)
        root = p.u64(sky + 0x8)
        light = p.u64(sun + 0x38)
        disc = p.u64(sun + 0x20)
        rot = struct.unpack('<12f', p.read(light + 0x70, 48))
        print('light %s world rot rows:' % vt_name(p, light))
        for r in range(3):
            print('   %8.4f %8.4f %8.4f' % rot[4 * r:4 * r + 3])
        cam = struct.unpack('<3f', p.read(root + 0xA0, 12))
        d = struct.unpack('<3f', p.read(disc + 0xA0, 12))
        v = [d[i] - cam[i] for i in range(3)]
        n = sum(x * x for x in v) ** 0.5
        v = [x / n for x in v]
        import math
        print('sky root (camera) %.1f %.1f %.1f' % cam)
        print('to sun disc: %.4f %.4f %.4f  azimuth %.1f deg (0 = +Y north, clockwise)  elevation %.1f deg' % (
            *v, math.degrees(math.atan2(v[0], v[1])) % 360, math.degrees(math.asin(v[2]))))
        c0 = (rot[0], rot[4], rot[8])
        print('light dir (rot column 0): %.4f %.4f %.4f' % c0)
        return
    if args[0] == 'skin':
        # skin <ref formid> <out.json> [shape name substring ...]: every skinned shape of the ref's 3D (or those whose
        # name contains one of the substrings) -> its BSSkin::Instance (BSGeometry +140): bones tArray +10 (entries,
        # count +20), boneData +40 -> transforms tArray +10 (0x50 each: sphere 16 + NiTransform); per bone the node's
        # address, name, parent name, world transform (+70) and the bone data transform. NiTransform = rot 3 rows of
        # 4 floats, translate +30, scale +3C (F4SE OG BSSkin.h / NiObjects.h). The rows as read here are the TRANSPOSE
        # of the NIF file's rotation (world and bone data alike; checked 2026-11-14 on a parent/child bone pair):
        # skinned point = Rw.T @ (Rb.T @ v + tb) + tw. Actor skeletons are BSFlattenedBoneTree - reach bones this way.
        import json
        fid, out_path, subs = int(args[1], 16), args[2], args[3:]
        ref = find_forms(p, [fid]).get(fid)
        root = p.u64(p.u64(ref + 0xF0) + 0x8)

        def tf(a):
            f = struct.unpack('<16f', p.read(a, 64))
            return dict(rot=[f[0:3], f[4:7], f[8:11]], t=f[12:15], s=f[15])

        shapes = []

        def visit(obj):
            cls = vt_name(p, obj)
            name = p.fixed(obj + 0x10)
            if ('TriShape' in cls or cls.startswith('BSGeometry')) and (not subs or any(s in name for s in subs)):
                si = p.u64(obj + 0x140)
                if si:
                    bones_ptr, nb = p.u64(si + 0x10), p.u32(si + 0x20)
                    scales = p.u64(si + 0x50)   # BSSkin::Instance::SetScales: x/y/z per bone (16 bytes), used
                    # when skinning - the underarmor bone scaling of TESNPC::ScaleSkinBones lives only here
                    bd = p.u64(si + 0x40)
                    bd_ptr, nbd = p.u64(bd + 0x10), p.u32(bd + 0x20)
                    bones = []
                    for i in range(nb):
                        b = p.u64(bones_ptr + 8 * i)
                        par = p.u64(b + 0x28)
                        bones.append(dict(addr='%X' % b, name=p.fixed(b + 0x10), parent=p.fixed(par + 0x10) if par else None,
                                          world=tf(b + 0x70),
                                          bonedata=tf(bd_ptr + 0x50 * i + 0x10) if i < nbd else None,
                                          scale=struct.unpack('<3f', p.read(scales + 16 * i, 12)) if scales else None))
                    shapes.append(dict(name=name, cls=cls, world=tf(obj + 0x70), root='%X' % p.u64(si + 0x48),
                                       bones=bones))
            if 'Node' in cls:
                data = p.u64(obj + 0x128)
                n = struct.unpack('<H', p.read(obj + 0x130, 2))[0]
                for i in range(n):
                    c = p.u64(data + 8 * i)
                    if c:
                        visit(c)

        visit(root)
        json.dump(shapes, open(out_path, 'w'), indent=1)
        for s in shapes:
            print('%s (%s): %s' % (s['name'], s['cls'], ', '.join('%s@%s' % (b['name'], b['addr']) for b in s['bones'])))
        return
    if args[0] == 'tree':
        ids = [int(a, 16) for a in args[1:]]
        forms = find_forms(p, ids)
        for fid in ids:
            ref = forms.get(fid)
            if not ref:
                print('%08X: not found' % fid)
                continue
            ld = p.u64(ref + 0xF0)
            root = p.u64(ld + 0x8) if ld else 0
            print('%08X ref %X (%s) loaded %X root %X' % (fid, ref, vt_name(p, ref), ld, root))
            if root:
                print('\n'.join(walk(p, root)))


if __name__ == '__main__':
    main(sys.argv[1:])
