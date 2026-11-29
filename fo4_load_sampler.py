"""Poor man's CPU sampler of the dev game while it loads a save: launch.py dev --load in the background; from the
game's start every ~20 ms each thread that used CPU since the last look is suspended for a moment: RIP + the first
96 qwords of its stack (candidate return addresses into Fallout4.exe). Then symbolized with Fallout4.pdb (1.10.163).

python sample_load.py <out.pkl>       ->  report: python sample_load.py --report <out.pkl> [from_s to_s]
"""
import ctypes
import ctypes.wintypes as W
import os
import pickle
import re
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict

LAUNCH = r'D:\Work\vs_projects\fallout4\fo4-remote-input\tools\launch.py'
RI = r'D:\Work\vs_projects\fallout4\fo4-remote-input\tools\ri.py'
EXE = r'd:\games\fallout 4 dev\fallout4.exe'
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
psapi = ctypes.WinDLL('psapi', use_last_error=True)
k32.OpenThread.restype = W.HANDLE
k32.OpenProcess.restype = W.HANDLE
k32.CreateToolhelp32Snapshot.restype = W.HANDLE


class THREADENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', W.DWORD), ('cntUsage', W.DWORD), ('th32ThreadID', W.DWORD), ('th32OwnerProcessID', W.DWORD),
                ('tpBasePri', W.LONG), ('tpDeltaPri', W.LONG), ('dwFlags', W.DWORD)]


class MODULEINFO(ctypes.Structure):
    _fields_ = [('lpBaseOfDll', ctypes.c_void_p), ('SizeOfImage', W.DWORD), ('EntryPoint', ctypes.c_void_p)]


def find_pid():
    out = subprocess.run(['powershell', '-NoProfile', '-Command',
                          "Get-CimInstance Win32_Process -Filter \"name='Fallout4.exe'\" | "
                          "ForEach-Object { '' + $_.ProcessId + '|' + $_.ExecutablePath }"],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        pid, _, path = line.strip().partition('|')
        if path.lower() == EXE:
            return int(pid)
    return None


def threads_of(pid):
    snap = k32.CreateToolhelp32Snapshot(4, 0)
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(te)
    out = []
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            out.append(te.th32ThreadID)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    k32.CloseHandle(snap)
    return out


def modules(hp):
    arr = (ctypes.c_void_p * 1024)()
    need = W.DWORD()
    psapi.EnumProcessModulesEx(hp, arr, ctypes.sizeof(arr), ctypes.byref(need), 3)
    out = []
    for i in range(need.value // ctypes.sizeof(ctypes.c_void_p)):
        mi = MODULEINFO()
        psapi.GetModuleInformation(hp, ctypes.c_void_p(arr[i]), ctypes.byref(mi), ctypes.sizeof(mi))
        name = ctypes.create_unicode_buffer(260)
        psapi.GetModuleBaseNameW(hp, ctypes.c_void_p(arr[i]), name, 260)
        out.append((mi.lpBaseOfDll, mi.SizeOfImage, name.value))
    return sorted(out)


def sample(out_path):
    w0 = time.time()
    proc = subprocess.Popen([sys.executable, LAUNCH, 'dev', '--load'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding='utf-8', errors='replace', env=dict(os.environ, PYTHONIOENCODING='utf-8'))
    marks = []

    def reader():
        for line in proc.stdout:
            marks.append((round(time.time() - w0, 2), line.rstrip()))
    threading.Thread(target=reader, daemon=True).start()
    pid = None
    while pid is None and time.time() - w0 < 60:
        pid = find_pid()
        time.sleep(0.05)
    hp = k32.OpenProcess(0x0410, False, pid)
    ctx = ctypes.create_string_buffer(0x4D0 + 16)
    cp = (ctypes.addressof(ctx) + 15) & ~15
    stack = ctypes.create_string_buffer(96 * 8)
    got = ctypes.c_size_t()
    handles, cpu = {}, {}
    samples = []
    ft_c, ft_e, ft_k, ft_u = W.FILETIME(), W.FILETIME(), W.FILETIME(), W.FILETIME()
    last_enum = 0
    mods = []
    while proc.poll() is None or time.time() - w0 < 3:
        now = time.time()
        if now - last_enum > 1.0:
            for tid in threads_of(pid):
                if tid not in handles:
                    h = k32.OpenThread(0x0002 | 0x0008 | 0x0040, False, tid)   # SUSPEND_RESUME|GET_CONTEXT|QUERY
                    if h:
                        handles[tid] = h
            last_enum = now
            if not mods or now - w0 < 30:
                mods = modules(hp)
        for tid, h in list(handles.items()):
            if not k32.GetThreadTimes(h, ctypes.byref(ft_c), ctypes.byref(ft_e), ctypes.byref(ft_k), ctypes.byref(ft_u)):
                k32.CloseHandle(h)
                del handles[tid]
                continue
            t = (ft_k.dwHighDateTime << 32 | ft_k.dwLowDateTime) + (ft_u.dwHighDateTime << 32 | ft_u.dwLowDateTime)
            if cpu.get(tid) == t:
                continue
            ran = t - cpu.get(tid, t)
            cpu[tid] = t
            if k32.SuspendThread(h) == 0xFFFFFFFF:
                continue
            try:
                ctypes.memset(cp, 0, 0x4D0)
                struct.pack_into('<I', (ctypes.c_char * 0x4D0).from_address(cp), 0x30, 0x00100001)
                if k32.GetThreadContext(h, ctypes.c_void_p(cp)):
                    raw = ctypes.string_at(cp, 0x4D0)
                    rsp, rip = struct.unpack_from('<Q', raw, 0x98)[0], struct.unpack_from('<Q', raw, 0xF8)[0]
                    st = ()
                    if k32.ReadProcessMemory(hp, ctypes.c_void_p(rsp), stack, len(stack), ctypes.byref(got)):
                        st = struct.unpack('<96Q', stack.raw)
                    samples.append((round(time.time() - w0, 3), tid, ran, rip, st))
            finally:
                k32.ResumeThread(h)
        time.sleep(0.02)
    time.sleep(2)
    pickle.dump({'marks': marks, 'samples': samples, 'modules': mods}, open(out_path, 'wb'))
    print('samples', len(samples), 'threads', len(handles))
    for t, line in marks:
        print('%6.1f  %s' % (t, line))
    subprocess.run([sys.executable, RI, 'cmd', 'qqq'], capture_output=True)


def report(path, t_from, t_to):
    sys.path.insert(0, r'D:\Work\vs_projects\fallout4\tools')
    import fo4_pdb
    syms = fo4_pdb.Syms(fo4_pdb.load()['pubs'])
    d = pickle.load(open(path, 'rb'))
    mods = d['modules']
    exe = [m for m in mods if m[2].lower() == 'fallout4.exe'][0]

    def where(a):
        if exe[0] <= a < exe[0] + exe[1]:
            s = syms.at(a - exe[0])
            return re.sub(r'\+[0-9A-F]+$', '', s or '?')
        for b, n, name in mods:
            if b <= a < b + n:
                return name
        return None

    per_thread = defaultdict(Counter)
    incl = defaultdict(Counter)
    tcount = Counter()
    for t, tid, ran, rip, st in d['samples']:
        if not (t_from <= t <= t_to):
            continue
        tcount[tid] += 1
        leaf = where(rip) or '?'
        per_thread[tid][leaf] += 1
        seen = set()
        for v in st:
            if exe[0] <= v < exe[0] + exe[1]:
                f = where(v)
                if f and f not in seen:
                    seen.add(f)
                    incl[tid][f] += 1
    for t, line in d['marks']:
        print('%6.1f  %s' % (t, line))
    print('window %.0f..%.0f s; samples per thread (busiest first):' % (t_from, t_to))
    for tid, n in tcount.most_common(6):
        print('\n== thread %d: %d samples' % (tid, n))
        print('  leaf:')
        for f, c in per_thread[tid].most_common(12):
            print('    %5d  %s' % (c, f[:150]))
        print('  on the stack (inclusive, heuristic):')
        for f, c in incl[tid].most_common(25):
            print('    %5d  %s' % (c, f[:150]))


if __name__ == '__main__':
    if sys.argv[1] == '--report':
        report(sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 0, float(sys.argv[4]) if len(sys.argv) > 4
               else 1e9)
    else:
        sample(sys.argv[1])
