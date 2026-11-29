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
const t0 = Date.now();
const handles = new Map();          // handle -> path
const agg = new Map();              // path -> [opens, readBytes, readMs, openMs]
let opens = [];
function bump(p, i, v) { let a = agg.get(p); if (!a) { a = [0, 0, 0, 0]; agg.set(p, a); } a[i] += v; }
const cfw = Process.getModuleByName('KernelBase.dll').getExportByName('CreateFileW');
Interceptor.attach(cfw, {
  onEnter(args) { this.p = args[0].isNull() ? '' : args[0].readUtf16String(); this.t = Date.now(); },
  onLeave(ret) {
    const ms = Date.now() - this.t;
    const h = ret.toString();
    if (h !== '0xffffffffffffffff') handles.set(h, this.p);
    bump(this.p, 0, 1); bump(this.p, 3, ms);
    opens.push([Date.now() - t0, Process.getCurrentThreadId(), ms, this.p, h === '0xffffffffffffffff' ? 0 : 1]);
  }
});
const kb = Process.getModuleByName('KernelBase.dll');
const gfp = new NativeFunction(kb.getExportByName('GetFinalPathNameByHandleW'), 'uint32', ['pointer', 'pointer', 'uint32', 'uint32']);
const pbuf = Memory.alloc(2048);
function nameOf(h) {                 // a handle opened before the attach: ask Windows for its path once
  let p = handles.get(h.toString());
  if (p === undefined) {
    const n = gfp(h, pbuf, 1000, 0);
    p = n > 0 && n < 1000 ? pbuf.readUtf16String() : '#' + h.toString();
    handles.set(h.toString(), p);
  }
  return p;
}
const rf = kb.getExportByName('ReadFile');
Interceptor.attach(rf, {
  onEnter(args) { this.h = args[0]; this.n = args[2].toInt32(); this.t = Date.now(); },
  onLeave(ret) { const p = nameOf(this.h); bump(p, 1, this.n); bump(p, 2, Date.now() - this.t); }
});
for (const fn of ['FindFirstFileExW', 'FindFirstFileW']) {
  Interceptor.attach(kb.getExportByName(fn), {
    onEnter(args) { this.p = args[0].isNull() ? '' : args[0].readUtf16String(); this.t = Date.now(); },
    onLeave(ret) { bump('FIND ' + this.p, 0, 1); bump('FIND ' + this.p, 3, Date.now() - this.t); }
  });
}
Interceptor.attach(kb.getExportByName('FindNextFileW'), {
  onEnter(args) { this.t = Date.now(); },
  onLeave(ret) { bump('FINDNEXT', 0, 1); bump('FINDNEXT', 3, Date.now() - this.t); }
});
Interceptor.attach(kb.getExportByName('GetFileAttributesExW'), {
  onEnter(args) { this.p = args[0].isNull() ? '' : args[0].readUtf16String(); this.t = Date.now(); },
  onLeave(ret) { bump('ATTR ' + this.p, 0, 1); bump('ATTR ' + this.p, 3, Date.now() - this.t); }
});
setInterval(() => {
  const a = [];
  agg.forEach((v, k) => a.push([k, v[0], v[1], v[2], v[3]]));
  agg.clear();
  send({t: Date.now() - t0, opens: opens, agg: a});
  opens = [];
}, 500);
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

