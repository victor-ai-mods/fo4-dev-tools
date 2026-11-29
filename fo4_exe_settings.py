"""
Разбор игровых настроек Fallout4.exe и связанных записей Fallout4.esm.

Дефолты всех настроек лежат в .data таблицей элементов по 24 байта:
    { vtable*, value(4 байта) + pad, name* }
Тип значения — по первой букве имени (f/i/u/b/s).

Подкоманды:
    settings [regex]        дефолты настроек из exe
    gmst     [regex]        значения GMST из Fallout4.esm (переопределяют дефолты exe)
    csty                    все CSTY: EditorID + CSRA ("Accuracy Mult")
    xref     <имя...>       где в .text читается значение настройки (+ дизасм вокруг)
    disasm   <VA> [длина]   дизасм с подстановкой имён настроек и float-констант

Путь к игре — переменная окружения FO4_PATH (по умолчанию D:\\Games\\Fallout 4).
Для xref/disasm нужен capstone.
"""

import os
import pickle
import re
import struct
import sys

GAME = os.environ.get('FO4_PATH', r'D:\Games\Fallout 4')
EXE = os.path.join(GAME, 'Fallout4.exe')
ESM = os.path.join(GAME, 'Data', 'Fallout4.esm')
CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.fo4_exe_cache.pkl')


class Exe:
    def __init__(self, path=EXE):
        self.d = open(path, 'rb').read()
        d = self.d
        pe = struct.unpack_from('<I', d, 0x3c)[0]
        assert d[pe:pe + 4] == b'PE\0\0'
        nsec = struct.unpack_from('<H', d, pe + 6)[0]
        optsz = struct.unpack_from('<H', d, pe + 20)[0]
        opt = pe + 24
        self.imgbase = struct.unpack_from('<Q', d, opt + 24)[0]
        self.secs = []
        off = opt + optsz
        for i in range(nsec):
            b = d[off + i * 40: off + (i + 1) * 40]
            name = b[:8].rstrip(b'\0').decode()
            vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', b, 8)
            self.secs.append((name, vaddr, vsize, rawptr, rawsize))

    def v2f(self, va):
        r = va - self.imgbase
        for _, vaddr, vsize, rawptr, rawsize in self.secs:
            if vaddr <= r < vaddr + vsize and (r - vaddr) < rawsize:
                return rawptr + (r - vaddr)
        return None

    def f2v(self, fo):
        for _, vaddr, _, rawptr, rawsize in self.secs:
            if rawptr <= fo < rawptr + rawsize:
                return self.imgbase + vaddr + (fo - rawptr)
        return None

    def cstr(self, fo):
        return self.d[fo:self.d.index(b'\0', fo)].decode('latin1')

    def section(self, name):
        for s in self.secs:
            if s[0] == name:
                return s
        return None

    def _decode(self, name, raw):
        t = name[0]
        if t == 'f':
            return struct.unpack('<f', raw)[0]
        if t == 'i':
            return struct.unpack('<i', raw)[0]
        if t == 'u':
            return struct.unpack('<I', raw)[0]
        if t == 'b':
            return bool(struct.unpack('<i', raw)[0])
        return None            # строковые настройки: значение — указатель, не разбираем

    def scan_settings(self):
        """-> (values: имя -> значение, by_va: адрес поля value -> имя)"""
        if os.path.exists(CACHE) and os.path.getmtime(CACHE) > os.path.getmtime(EXE):
            return pickle.load(open(CACHE, 'rb'))
        d, lim = self.d, self.imgbase + 0x7000000
        values, by_va = {}, {}
        ok = re.compile(r'[fibus][A-Za-z0-9_]{4,70}(:[A-Za-z0-9_]+)?')
        for name, _, _, rawptr, rawsize in self.secs:
            if name not in ('.data', '.rdata'):
                continue
            for off in range(rawptr, rawptr + rawsize - 24, 8):
                vt = struct.unpack_from('<Q', d, off)[0]
                if not (self.imgbase < vt < lim):
                    continue
                np_ = struct.unpack_from('<Q', d, off + 16)[0]
                if not (self.imgbase < np_ < lim):
                    continue
                nf = self.v2f(np_)
                if nf is None:
                    continue
                try:
                    s = self.cstr(nf)
                except ValueError:
                    continue
                if not ok.fullmatch(s):
                    continue
                values.setdefault(s, self._decode(s, d[off + 8:off + 12]))
                by_va[self.f2v(off) + 8] = s
        pickle.dump((values, by_va), open(CACHE, 'wb'))
        return values, by_va


def _md():
    import capstone
    return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def disasm(exe, va, length, by_va, stop_at_ret=True):
    fo = exe.v2f(va)
    for ins in _md().disasm(exe.d[fo:fo + length], va):
        ann = ''
        m = re.search(r'rip ([+-]) (0x[0-9a-f]+)', ins.op_str)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
            tgt = ins.address + ins.size + disp
            if tgt in by_va:
                ann = '   ; ' + by_va[tgt]
            else:
                t = exe.v2f(tgt)
                if t is not None:
                    ann = f'   ; [{tgt:x}] f={struct.unpack_from("<f", exe.d, t)[0]:.6g}'
        print(f'{ins.address:x}  {ins.mnemonic:<9}{ins.op_str}{ann}')
        if stop_at_ret and ins.mnemonic == 'ret':
            break


def cmd_settings(args):
    exe = Exe()
    values, _ = exe.scan_settings()
    pat = re.compile(args[0] if args else '.', re.I)
    for k in sorted(values):
        if pat.search(k):
            print(f'{k:<52} {values[k]}')


def cmd_gmst(args):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    '..', 'fo4-survival-automedic', 'tools'))
    from esm import Plugin
    pat = re.compile(args[0] if args else '.', re.I)
    for r in Plugin(ESM).records(b'GMST'):
        ed = r.editor_id()
        data = r.first(b'DATA')
        if not ed or data is None or not pat.search(ed):
            continue
        t = ed[0]
        if t == 'f':
            v = struct.unpack('<f', data[:4])[0]
        elif t in 'ib':
            v = struct.unpack('<i', data[:4])[0]
        elif t == 'u':
            v = struct.unpack('<I', data[:4])[0]
        else:
            v = '<lstring>'
        print(f'{ed:<52} {v}')


def cmd_csty(args):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    '..', 'fo4-survival-automedic', 'tools'))
    from esm import Plugin
    rows = []
    for r in Plugin(ESM).records(b'CSTY'):
        d = r.first(b'CSRA')                      # "Accuracy Mult", 0..1
        rows.append((r.editor_id() or '?', struct.unpack('<f', d)[0] if d else None))
    for e, v in sorted(rows, key=lambda x: (x[1] is None, x[1], x[0])):
        print(f'{e:<40} {"-" if v is None else f"{v:.2f}"}')


def _setting_value_va(exe, name):
    i = exe.d.find(name.encode() + b'\0')
    if i < 0:
        return None
    j = exe.d.find(struct.pack('<Q', exe.f2v(i)))
    return None if j < 0 else exe.f2v(j - 16) + 8   # {vtable, value, name*}


def cmd_xref(args):
    exe = Exe()
    _, by_va = exe.scan_settings()
    targets = {}
    for n in args:
        va = _setting_value_va(exe, n)
        print(f'{n}: value @ {va:x}' if va else f'{n}: не найдено')
        if va:
            targets[va] = n
    _, _, _, rawptr, rawsize = exe.section('.text')
    for off in range(rawptr, rawptr + rawsize - 12):
        disp = struct.unpack_from('<i', exe.d, off)[0]
        base = exe.f2v(off + 4)
        for extra in (0, 1, 2, 4):                # байты immediate после disp32
            if base + extra + disp in targets:
                print('=' * 60)
                print(targets[base + extra + disp], 'ref @', hex(exe.f2v(off)))
                disasm(exe, exe.f2v(off - 16), 64, by_va, stop_at_ret=False)
                break


def cmd_disasm(args):
    exe = Exe()
    _, by_va = exe.scan_settings()
    disasm(exe, int(args[0], 16), int(args[1], 0) if len(args) > 1 else 0x200, by_va)


CMDS = {'settings': cmd_settings, 'gmst': cmd_gmst, 'csty': cmd_csty,
        'xref': cmd_xref, 'disasm': cmd_disasm}

if __name__ == '__main__':
    if len(sys.argv) < 2 or sys.argv[1] not in CMDS:
        print(__doc__)
        sys.exit(1)
    CMDS[sys.argv[1]](sys.argv[2:])
