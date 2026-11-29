"""What the dev game does while it starts and loads a save: launch.py dev --load in the background, Frida attached to
Fallout4.exe as soon as it exists; hooks CreateFileW (path, thread, ms in the call) and ReadFile (bytes, ms per handle),
aggregated per 0.5 s. The agent is never detached (detaching crashed the game before). Output: JSON lines.

python load_trace.py <out.jsonl> [extra seconds after the load]
"""
import json
import os
import subprocess
import sys
import threading
import time

import frida

LAUNCH = r'D:\Work\vs_projects\fallout4\fo4-remote-input\tools\launch.py'
EXE = r'd:\games\fallout 4 dev\fallout4.exe'

JS = r"""
const base = Process.getModuleByName('Fallout4.exe').base;
const t0 = Date.now();
function now() { return Date.now() - t0; }
function fid(a) { try { return a.isNull() ? 0 : a.add(0x14).readU32(); } catch (e) { return -1; } }
let ev = [];
Interceptor.attach(base.add(0x5B8F90), {             // TESNPC::GetFaceGenGeomFileName(char*)
  onEnter(args) { this.n = fid(args[0]); this.b = args[1]; },
  onLeave(ret) { let s = ''; try { s = this.b.readCString(); } catch (e) {} ev.push(['geom', now(), this.n, s]); }
});
Interceptor.attach(base.add(0x6795C0), {             // BSFaceGenManager::QueueHeadParts(TESNPC*, prio, QueuedFile*)
  onEnter(args) { ev.push(['headparts', now(), fid(args[1]), args[2].toInt32()]); }
});
for (const rva of [0x67A530, 0x67A580, 0x67A5D0, 0x67A840]) {   // QueueCustomizationTexturesForNPC overloads
  Interceptor.attach(base.add(rva), { onEnter(args) { ev.push(['custom', now(), fid(args[1]), rva]); } });
}
Interceptor.attach(base.add(0x67AAF0), {             // BSFaceGenManager::OnFinishUpdateCustomization
  onEnter(args) { this.t = now(); }, onLeave(ret) { ev.push(['custom_done', now(), now() - this.t]); }
});
Interceptor.attach(base.add(0x1710AE0), {            // BSSubBehaviorGraphSingleton::LoadSubGraph
  onEnter(args) { try { const e = args[1].readPointer(); this.n = e.add(0x18).readCString(); } catch (x) { this.n = '?'; } },
  onLeave(ret) { ev.push(['subgraph', now(), this.n]); }
});
setInterval(() => { send({t: now(), ev: ev}); ev = []; }, 1000);
"""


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


def main():
    out_path = sys.argv[1]
    extra = float(sys.argv[2]) if len(sys.argv) > 2 else 10
    fh = open(out_path, 'w', encoding='utf-8')
    lock = threading.Lock()
    w0 = time.time()
    proc = subprocess.Popen([sys.executable, LAUNCH, 'dev', '--load'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding='utf-8', errors='replace', env=dict(os.environ, PYTHONIOENCODING='utf-8'))
    launch_lines = []

    def reader():
        for line in proc.stdout:
            launch_lines.append((round(time.time() - w0, 1), line.rstrip()))
            with lock:
                fh.write(json.dumps({'wall': round(time.time() - w0, 2), 'launch': line.rstrip()}) + '\n')
                fh.flush()
    threading.Thread(target=reader, daemon=True).start()
    pid = None
    while pid is None and time.time() - w0 < 60:
        pid = find_pid()
        time.sleep(0.05)
    if not pid:
        sys.exit('no game process')
    attach_at = time.time() - w0
    session = frida.attach(pid)
    script = session.create_script(JS)

    def on_msg(msg, data):
        if msg['type'] == 'send':
            p = msg['payload']
            p['wall'] = round(time.time() - w0, 2)
            with lock:
                fh.write(json.dumps(p, ensure_ascii=False) + '\n')
        else:
            with lock:
                fh.write(json.dumps({'wall': round(time.time() - w0, 2), 'error': msg}) + '\n')
    script.on('message', on_msg)
    script.load()
    with lock:
        fh.write(json.dumps({'wall': round(time.time() - w0, 2), 'attached': pid, 'found_at': round(attach_at, 2)})
                 + '\n')
    print('attached to %d at %.1f s (found at %.1f s)' % (pid, time.time() - w0, attach_at), flush=True)
    proc.wait()
    time.sleep(extra)
    for t, line in launch_lines:
        print('%6.1f  %s' % (t, line))
    with lock:
        fh.flush()
    print('trace ->', out_path, flush=True)
    # stay attached till the game is gone (detaching the agent crashed the game before): quit it here
    subprocess.run([sys.executable, LAUNCH.replace('launch.py', 'ri.py'), 'cmd', 'qqq'], capture_output=True)
    end = time.time() + 90
    while find_pid() and time.time() < end:
        time.sleep(1)
    print('game closed:', find_pid() is None, flush=True)
    fh.close()
    os._exit(0)


if __name__ == '__main__':
    main()



