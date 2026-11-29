"""Runtime performance capture for Fallout4.exe (no injection, read-only).

Waits for Fallout4.exe, then until it exits writes into <out_dir>:
  gpu.csv      nvidia-smi every second: load, clocks, power, temperature, P-state, clock-limit reasons
  threads.csv  every second: CPU % (of one core) of the main (window) thread, the whole process and the top threads
Frame times come from PresentMon, started separately (needs admin):
  PresentMon --process_name Fallout4.exe --output_file <out_dir>\\frames.csv --terminate_on_proc_exit
             --track_hybrid_present --date_time --no_console_stats

Usage: python perfmon.py <out_dir> [--wait-minutes N]
"""
import csv
import ctypes as C
import ctypes.wintypes as W
import os
import subprocess
import sys
import time

k32 = C.WinDLL("kernel32", use_last_error=True)
u32 = C.WinDLL("user32", use_last_error=True)


class THREADENTRY32(C.Structure):
    _fields_ = [("dwSize", W.DWORD), ("cntUsage", W.DWORD), ("th32ThreadID", W.DWORD),
                ("th32OwnerProcessID", W.DWORD), ("tpBasePri", C.c_long), ("tpDeltaPri", C.c_long),
                ("dwFlags", W.DWORD)]


class PROCESSENTRY32W(C.Structure):
    _fields_ = [("dwSize", W.DWORD), ("cntUsage", W.DWORD), ("th32ProcessID", W.DWORD),
                ("th32DefaultHeapID", C.c_size_t), ("th32ModuleID", W.DWORD), ("cntThreads", W.DWORD),
                ("th32ParentProcessID", W.DWORD), ("pcPriClassBase", C.c_long), ("dwFlags", W.DWORD),
                ("szExeFile", C.c_wchar * 260)]


k32.CreateToolhelp32Snapshot.restype = W.HANDLE
k32.OpenThread.restype = W.HANDLE
GetThreadDescription = getattr(k32, "GetThreadDescription", None)
EnumWindowsProc = C.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)


def find_pid(exe="fallout4.exe"):
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    e = PROCESSENTRY32W(dwSize=C.sizeof(PROCESSENTRY32W))
    ok = k32.Process32FirstW(snap, C.byref(e))
    pid = None
    while ok:
        if e.szExeFile.lower() == exe:
            pid = e.th32ProcessID
            break
        ok = k32.Process32NextW(snap, C.byref(e))
    k32.CloseHandle(snap)
    return pid


def thread_ids(pid):
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)
    e = THREADENTRY32(dwSize=C.sizeof(THREADENTRY32))
    ok = k32.Thread32First(snap, C.byref(e))
    out = []
    while ok:
        if e.th32OwnerProcessID == pid:
            out.append(e.th32ThreadID)
        ok = k32.Thread32Next(snap, C.byref(e))
    k32.CloseHandle(snap)
    return out


def main_thread(pid):
    found = []

    def cb(hwnd, _):
        p = W.DWORD()
        tid = u32.GetWindowThreadProcessId(hwnd, C.byref(p))
        if p.value == pid and u32.IsWindowVisible(hwnd):
            found.append(tid)
            return False
        return True
    u32.EnumWindows(EnumWindowsProc(cb), 0)
    return found[0] if found else None


names = {}


def thread_cpu(tid):
    h = k32.OpenThread(0x0800, False, tid)  # THREAD_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        ct, et, kt, ut = W.FILETIME(), W.FILETIME(), W.FILETIME(), W.FILETIME()
        if not k32.GetThreadTimes(h, C.byref(ct), C.byref(et), C.byref(kt), C.byref(ut)):
            return None
        if tid not in names and GetThreadDescription:
            p = C.c_wchar_p()
            if GetThreadDescription(h, C.byref(p)) >= 0 and p.value:
                names[tid] = p.value
                k32.LocalFree(p)
        ft = lambda f: (f.dwHighDateTime << 32) | f.dwLowDateTime
        return (ft(kt) + ft(ut)) / 1e7  # seconds
    finally:
        k32.CloseHandle(h)


def main():
    out = sys.argv[1]
    wait = float(sys.argv[sys.argv.index("--wait-minutes") + 1]) if "--wait-minutes" in sys.argv else 60
    os.makedirs(out, exist_ok=True)
    t0 = time.time()
    pid = None
    while pid is None:
        pid = find_pid()
        if pid is None:
            if time.time() - t0 > wait * 60:
                sys.exit("Fallout4.exe did not start")
            time.sleep(2)
    print("Fallout4.exe pid", pid, flush=True)
    gpu = subprocess.Popen(
        ["nvidia-smi", "--query-gpu=timestamp,utilization.gpu,clocks.gr,clocks.mem,power.draw,enforced.power.limit,"
         "temperature.gpu,pstate,clocks_event_reasons.active", "--format=csv", "-lms", "1000",
         "-f", os.path.join(out, "gpu.csv")], creationflags=0x08000000)
    prev, prev_t = {}, time.perf_counter()
    main_tid = None
    with open(os.path.join(out, "threads.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["time", "threads", "process_cpu_pct", "main_tid", "main_cpu_pct", "top_threads"])
        while find_pid() == pid:
            time.sleep(1.0)
            if main_tid is None:
                main_tid = main_thread(pid)
            now_t = time.perf_counter()
            cur = {}
            for tid in thread_ids(pid):
                v = thread_cpu(tid)
                if v is not None:
                    cur[tid] = v
            dt = now_t - prev_t
            pct = {tid: 100 * (v - prev[tid]) / dt for tid, v in cur.items() if tid in prev}
            prev, prev_t = cur, now_t
            if not pct:
                continue
            top = sorted(pct.items(), key=lambda x: -x[1])[:5]
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), len(cur), "%.0f" % sum(pct.values()), main_tid,
                        "%.0f" % pct.get(main_tid, 0),
                        " ".join("%d:%.0f%s" % (t, p, ("(" + names[t] + ")") if t in names else "") for t, p in top)])
            f.flush()
    gpu.terminate()
    print("Fallout4.exe exited", flush=True)


if __name__ == "__main__":
    main()
