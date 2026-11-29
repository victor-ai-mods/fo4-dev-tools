"""Sampling profile of Fallout4.exe's main (window) thread: N seconds at ~RATE Hz (Suspend + GetThreadContext + stack
copy, unwound with dbghelp), then: exclusive time per module (where RIP was), inclusive time per module (on the
stack at all), top Fallout4.exe functions (Fallout4.pdb via fo4-hitch-tracer's report.Symbols) and, for the DLLs
that are not the game / system / driver, their top return addresses."""
import collections
import sys
import time

sys.path.insert(0, r'D:\Work\vs_projects\fallout4\fo4-hitch-tracer')
import hitchtrace as HT  # noqa: E402

SECONDS = float(sys.argv[1]) if len(sys.argv) > 1 else 20.0
RATE = 250
pid = HT.find_process()
if not pid:
    sys.exit('Fallout4.exe not running')
hproc = HT.k32.OpenProcess(HT.PROCESS_ALL, False, pid)
_hwnd, tid = HT.game_window(pid)
mods = HT.list_modules(pid)
th = HT.Thread(hproc, tid)
walker = HT.Walker(hproc)
walker.refresh()
samples = []
t_end = time.perf_counter() + SECONDS
period = 1.0 / RATE
nxt = time.perf_counter()
while time.perf_counter() < t_end:
    s = th.capture(hproc, 0x8000)
    if s:
        samples.append(s)
    nxt += period
    d = nxt - time.perf_counter()
    if d > 0:
        time.sleep(d)


def mod_of(a):
    for m in mods:
        if m['base'] <= a < m['base'] + m['size']:
            return m
    return None


excl = collections.Counter()
incl = collections.Counter()
game_fn = collections.Counter()
dll_ret = collections.Counter()
stacks = []
for s in samples:
    fr = walker.walk(s)
    if not fr:
        continue
    stacks.append(fr)
    m0 = mod_of(fr[0])
    excl[m0['name'] if m0 else '?'] += 1
    seen = set()
    for a in fr:
        m = mod_of(a)
        n = m['name'] if m else '?'
        if n not in seen:
            seen.add(n)
            incl[n] += 1
            if m and n.lower() not in ('fallout4.exe', 'ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'win32u.dll',
                                       'user32.dll', 'd3d11.dll', 'dxgi.dll', 'nvwgf2umx.dll', 'ucrtbase.dll',
                                       'msvcp140.dll', 'vcruntime140.dll', 'f4se_1_10_163.dll'):
                dll_ret[(n, a - m['base'])] += 1
    for a in fr:
        m = mod_of(a)
        if m and m['name'].lower() == 'fallout4.exe':
            game_fn[a - m['base']] += 1
            break
N = len(stacks)
print('samples %d over %.1f s (pid %d, main thread %d)' % (N, SECONDS, pid, tid))
print('\nexclusive (RIP in module):')
for n, c in excl.most_common(15):
    print('  %5.1f%%  %s' % (100.0 * c / N, n))
print('\ninclusive (module anywhere on the stack):')
for n, c in incl.most_common(25):
    print('  %5.1f%%  %s' % (100.0 * c / N, n))
try:
    import report
    sym = report.Symbols()
    sym.set_modules(mods)
    gbase = next(m['base'] for m in mods if m['name'].lower() == 'fallout4.exe')
    name = lambda rva, base=None: str(sym.name((base if base is not None else gbase) + rva))
except Exception as e:  # noqa: BLE001
    print('symbols:', e)
    name = lambda rva: '%X' % rva
print('\ntop innermost Fallout4.exe frames:')
for rva, c in game_fn.most_common(20):
    print('  %5.1f%%  %08X %s' % (100.0 * c / N, rva, name(rva)))
print('\nnon-system DLL frames (module+rva, % of samples):')
for (n, rva), c in dll_ret.most_common(20):
    base = next(m['base'] for m in mods if m['name'] == n)
    print('  %5.1f%%  %s+%X %s' % (100.0 * c / N, n, rva, name(rva, base)))
