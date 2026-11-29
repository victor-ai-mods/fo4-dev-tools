"""Drive the running dev Fallout4.exe from outside: focus its window, send keys (scancodes), grab the screen.

  python fo4drive.py info
  python fo4drive.py focus
  python fo4drive.py grab NAME            -> shots/NAME.png + shots/NAME_s.jpg (half size)
  python fo4drive.py key NAME [NAME...]   (grave enter esc f12 shift+f12 printscreen ...)
  python fo4drive.py type "TEXT"          (US scancodes, shift where needed)
  python fo4drive.py cmd "TEXT" [...]     (types each TEXT + Enter; console must be open)
  python fo4drive.py wait SECONDS
  python fo4drive.py hold KEY SECONDS     (hold a key down: hold w 1.5 walks forward)
Actions chain in one call: focus key grave wait 0.5 cmd "set gamehour to 9" key grave wait 3 grab h09
(cmd and key take exactly one argument; grabs go to shots/ next to this script; look at them with an image viewer).

Background mode (2026-11-07): when the game has RemoteInput.dll (fo4-remote-input; named pipe fo4ri-<pid>)
key / type / cmd / hold / press / release go through that pipe - no focus needed, the game may stay behind other
windows (with [General] bAlwaysActive=1 it keeps running) and Victor can keep working. `focus` then does nothing;
`front` brings the game in front (for click and mouse - those still need it). `cmd` runs the command directly
(Console::ExecuteCommand). Keys, `type` and `cmd` work also with the game minimized. `grab` captures the game window
itself with PrintWindow (also behind other windows, not when minimized); `sgrab` the whole screen as before.
`minimize` / `show` (show = restore without taking the focus). --fg as the first argument: the old SendInput way even
with the pipe. Start a bench in the background: fo4-remote-input\tools\launch.py dev|ae|ng [--load].

2026-11-01 lesson: Victor switched to the terminal in the middle of a run -> the game lost focus (its screen went dark
and blurred) and the rest of the keys went to his window. Now every key press checks the game is still foreground and
the run stops otherwise. Also keep the HUD on (`tm` hides the console as well, so a console that did not open is
invisible and typed letters would hit the game as keys: T = Wait, Enter = confirm, G = grenade, WASD = move); grab after
`key grave` when unsure. The game must be the DEV instance (DEV_EXE); ask Victor before driving it and ask him not to
switch windows meanwhile.
"""
import ctypes
import ctypes.wintypes as W
import os
import sys
import time

ctypes.windll.shcore.SetProcessDpiAwareness(2)
u32 = ctypes.windll.user32
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = os.path.join(HERE, 'shots')
# Another instance (e.g. the AE bench D:\Games\F4_AE\Fallout4.exe): set FO4DRIVE_EXE to its full path.
DEV_EXE = os.environ.get('FO4DRIVE_EXE', r'd:\games\fallout 4 dev\fallout4.exe').lower()

ULONG_PTR = ctypes.c_size_t


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [('wVk', W.WORD), ('wScan', W.WORD), ('dwFlags', W.DWORD), ('time', W.DWORD),
                ('dwExtraInfo', ULONG_PTR)]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [('dx', W.LONG), ('dy', W.LONG), ('mouseData', W.DWORD), ('dwFlags', W.DWORD), ('time', W.DWORD),
                ('dwExtraInfo', ULONG_PTR)]


class _I(ctypes.Union):
    _fields_ = [('ki', KEYBDINPUT), ('mi', MOUSEINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [('type', W.DWORD), ('u', _I)]


KEYUP, SCANCODE, EXTENDED = 0x2, 0x8, 0x1

SC = {'esc': 0x01, 'grave': 0x29, 'enter': 0x1C, 'space': 0x39, 'shift': 0x2A, 'tab': 0x0F, 'backspace': 0x0E,
      'f1': 0x3B, 'f2': 0x3C, 'f3': 0x3D, 'f4': 0x3E, 'f5': 0x3F, 'f6': 0x40, 'f7': 0x41, 'f8': 0x42, 'f9': 0x43,
      'f10': 0x44, 'f11': 0x57, 'f12': 0x58, 'printscreen': (0x37, True), 'alt': 0x38, 'up': (0x48, True),
      'down': (0x50, True), 'ctrl': 0x1D}
ROW = {'1234567890-=': 0x02, 'qwertyuiop[]': 0x10, "asdfghjkl;'`": 0x1E, 'zxcvbnm,./': 0x2C}
SHIFTED = {'!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7', '*': '8', '(': '9', ')': '0',
           '_': '-', '+': '=', '{': '[', '}': ']', ':': ';', '"': "'", '~': '`', '<': ',', '>': '.', '?': '/'}
CHAR_SC = {' ': 0x39, '\\': 0x2B}
for row, first in ROW.items():
    for i, ch in enumerate(row):
        CHAR_SC[ch] = first + i


GAME = {'hwnd': None}
PIPE = {'client': None, 'checked': False, 'disabled': False}


def pipe():
    """the RemoteInput client of the game, or None (no plugin in the game, or --fg)"""
    if PIPE['checked'] or PIPE['disabled']:
        return PIPE['client']
    PIPE['checked'] = True
    h = game_window()
    if not h:
        return None
    pid = W.DWORD()
    u32.GetWindowThreadProcessId(h, ctypes.byref(pid))
    sys.path.insert(0, os.path.join(HERE, '..', 'fo4-remote-input', 'tools'))
    import ri
    if pid.value not in ri.find_pipes():
        return None
    PIPE['client'] = ri.Client(pid.value)
    PIPE['vk'] = ri.vk_code
    reply = PIPE['client'].send('ping')
    print('background mode:', reply)
    return PIPE['client']


def pipe_send(line):
    reply = PIPE['client'].send(line)
    if not reply.startswith('ok'):
        sys.exit('RemoteInput: %s -> %s' % (line, reply))
    return reply


def pipe_key(name, hold_ms=80):
    """shift+f12 style names through the pipe: modifiers down, the key, modifiers up"""
    parts = name.lower().split('+')
    vks = [PIPE['vk'](p) for p in parts]
    for vk in vks[:-1]:
        pipe_send('down %d' % vk)
    pipe_send('key %d %d' % (vks[-1], hold_ms))
    for vk in reversed(vks[:-1]):
        pipe_send('up %d' % vk)


def _send(sc, up, ext=False):
    if not up and GAME['hwnd'] and u32.GetForegroundWindow() != GAME['hwnd']:
        _send(SC['shift'], True)               # never leave shift held in another window
        sys.exit('STOPPED: the game lost focus (someone switched windows) - nothing more typed')
    flags = SCANCODE | (KEYUP if up else 0) | (EXTENDED if ext else 0)
    inp = INPUT(type=1, u=_I(ki=KEYBDINPUT(0, sc, flags, 0, 0)))
    u32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))


def tap(sc, ext=False, hold=0.04):
    _send(sc, False, ext)
    time.sleep(hold)
    _send(sc, True, ext)
    time.sleep(0.03)


def key(name):
    mods = name.lower().split('+')
    for m in mods[:-1]:
        _send(SC[m], False)
        time.sleep(0.03)
    k = SC[mods[-1]]
    sc, ext = (k if isinstance(k, tuple) else (k, False))
    tap(sc, ext)
    for m in reversed(mods[:-1]):
        _send(SC[m], True)
        time.sleep(0.03)


def click(x, y):
    """left click at screen pixel (x, y) - e.g. a main menu entry"""
    if GAME['hwnd'] and u32.GetForegroundWindow() != GAME['hwnd']:
        sys.exit('STOPPED: the game lost focus - no click')
    sw, sh = u32.GetSystemMetrics(0), u32.GetSystemMetrics(1)
    ax, ay = int(x * 65535 / (sw - 1)), int(y * 65535 / (sh - 1))
    for flags in (0x8001, 0x0002, 0x0004):          # ABSOLUTE|MOVE, LEFTDOWN, LEFTUP
        inp = INPUT(type=0, u=_I(mi=MOUSEINPUT(ax, ay, 0, flags, 0, 0)))
        u32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
        time.sleep(0.08)


def mouse_move(dx, dy, steps=10):
    """relative mouse move (the game reads raw input: turns the view), in `steps` small moves"""
    if GAME['hwnd'] and u32.GetForegroundWindow() != GAME['hwnd']:
        sys.exit('STOPPED: the game lost focus - no mouse move')
    done_x = done_y = 0
    for i in range(1, steps + 1):
        sx, sy = round(dx * i / steps) - done_x, round(dy * i / steps) - done_y
        done_x, done_y = done_x + sx, done_y + sy
        inp = INPUT(type=0, u=_I(mi=MOUSEINPUT(sx, sy, 0, 0x0001, 0, 0)))     # MOVE (relative)
        u32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
        time.sleep(0.02)


def type_text(text):
    for ch in text:
        shift = ch.isupper() or ch in SHIFTED
        base = SHIFTED.get(ch, ch.lower())
        sc = CHAR_SC[base]
        if shift:
            _send(SC['shift'], False)
            time.sleep(0.02)
        tap(sc, hold=0.025)
        if shift:
            _send(SC['shift'], True)
            time.sleep(0.02)


def game_window():
    found = []
    PROC = ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)

    def cb(h, _):
        if not u32.IsWindowVisible(h):
            return True
        pid = W.DWORD()
        u32.GetWindowThreadProcessId(h, ctypes.byref(pid))
        hp = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid.value)
        if hp:
            buf = ctypes.create_unicode_buffer(520)
            n = W.DWORD(520)
            ctypes.windll.kernel32.QueryFullProcessImageNameW(hp, 0, buf, ctypes.byref(n))
            ctypes.windll.kernel32.CloseHandle(hp)
            if buf.value.lower() == DEV_EXE:
                found.append(h)
        return True
    u32.EnumWindows(PROC(cb), 0)
    return found[0] if found else None


def focus():
    h = game_window()
    if not h:
        sys.exit('dev game window not found')
    if u32.GetForegroundWindow() != h:
        _send(SC['alt'], False)            # lets SetForegroundWindow through
        _send(SC['alt'], True)
        u32.ShowWindow(h, 9)
        u32.SetForegroundWindow(h)
        time.sleep(1.0)
    ok = u32.GetForegroundWindow() == h
    print('focus', 'ok' if ok else 'FAILED')
    if not ok:
        sys.exit(1)
    GAME['hwnd'] = h                          # from now on every key press checks the game still has focus


def info():
    h = game_window()
    fg = u32.GetForegroundWindow()
    print('game hwnd', h, 'foreground is game:', fg == h, 'RemoteInput pipe:', bool(pipe()))
    if h:
        tid = u32.GetWindowThreadProcessId(h, None)
        print('game keyboard layout %08X' % (u32.GetKeyboardLayout(tid) & 0xFFFFFFFF))


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [('biSize', W.DWORD), ('biWidth', W.LONG), ('biHeight', W.LONG), ('biPlanes', W.WORD),
                ('biBitCount', W.WORD), ('biCompression', W.DWORD), ('biSizeImage', W.DWORD),
                ('biXPelsPerMeter', W.LONG), ('biYPelsPerMeter', W.LONG), ('biClrUsed', W.DWORD),
                ('biClrImportant', W.DWORD)]


def window_image(h):
    """the game window's client area even behind other windows: PrintWindow(PW_CLIENTONLY | PW_RENDERFULLCONTENT)
    (checked 2026-11-07 on the AE bench, a windowed game behind a terminal; a minimized window draws nothing)"""
    from PIL import Image
    g32 = ctypes.windll.gdi32
    r = W.RECT()
    u32.GetClientRect(h, ctypes.byref(r))
    w, hh = r.right - r.left, r.bottom - r.top
    hdc = u32.GetDC(h)
    mem = g32.CreateCompatibleDC(hdc)
    bmp = g32.CreateCompatibleBitmap(hdc, w, hh)
    g32.SelectObject(mem, bmp)
    u32.PrintWindow(h, mem, 3)
    bi = BITMAPINFOHEADER(ctypes.sizeof(BITMAPINFOHEADER), w, -hh, 1, 32, 0, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(w * hh * 4)
    g32.GetDIBits(mem, bmp, 0, hh, buf, ctypes.byref(bi), 0)
    g32.DeleteObject(bmp)
    g32.DeleteDC(mem)
    u32.ReleaseDC(h, hdc)
    return Image.frombuffer('RGBA', (w, hh), buf, 'raw', 'BGRA', 0, 1).convert('RGB')


def grab(name, screen=False):
    from PIL import ImageGrab
    os.makedirs(SHOTS, exist_ok=True)
    h = None if screen else game_window()
    if h and u32.IsIconic(h):
        print('grab: the game is minimized, it draws nothing - show it first')
    im = window_image(h) if h else ImageGrab.grab()
    im.save(os.path.join(SHOTS, name + '.png'))
    im.convert('RGB').resize((im.width // 2, im.height // 2)).save(os.path.join(SHOTS, name + '_s.jpg'), quality=90)
    print('grab', name, im.size)


def run(args):
    if args[:1] == ['--fg']:
        PIPE['disabled'] = True
        args = args[1:]
    bg = bool(pipe())
    i = 0
    while i < len(args):
        a = args[i]
        if a == ';':
            i += 1
            continue
        if a == 'info':
            info()
        elif a == 'focus':
            if bg:
                print('focus: not needed (RemoteInput pipe)')
            else:
                focus()
        elif a == 'front':                     # bring the game in front even in background mode (grab, click, mouse)
            focus()
        elif a in ('minimize', 'show'):        # minimize the game / show it again without taking the focus
            h = game_window()
            if not h:
                sys.exit('game window not found')
            u32.ShowWindow(h, 6 if a == 'minimize' else 4)     # SW_MINIMIZE / SW_SHOWNOACTIVATE
            time.sleep(0.5)
        elif a == 'grab':                      # the game window (also behind other windows); sgrab: the whole screen
            i += 1
            grab(args[i])
        elif a == 'sgrab':
            i += 1
            grab(args[i], screen=True)
        elif a == 'key' and bg:
            i += 1
            pipe_key(args[i])
        elif a == 'type' and bg:
            i += 1
            pipe_send('text ' + args[i])
        elif a == 'cmd' and bg:
            i += 1
            pipe_send('cmd ' + args[i])
            time.sleep(0.3)
        elif a == 'hold' and bg:
            pipe_key(args[i + 1], int(float(args[i + 2]) * 1000))
            i += 2
        elif a in ('press', 'release') and bg:
            i += 1
            pipe_send('%s %d' % ('down' if a == 'press' else 'up', PIPE['vk'](args[i])))
        elif a in ('click', 'mouse') and bg and not GAME['hwnd']:
            sys.exit('STOPPED: %s needs the game in front - put `front` before it' % a)
        elif a == 'key':
            i += 1
            key(args[i])
        elif a == 'click':
            click(float(args[i + 1]), float(args[i + 2]))
            i += 2
        elif a == 'type':
            i += 1
            type_text(args[i])
        elif a == 'cmd':
            i += 1
            type_text(args[i])
            time.sleep(0.05)
            key('enter')
            time.sleep(0.3)
        elif a == 'wait':
            i += 1
            time.sleep(float(args[i]))
        elif a == 'mouse':                     # mouse DX DY: relative move (turn the view)
            mouse_move(int(args[i + 1]), int(args[i + 2]))
            i += 2
        elif a == 'press':                     # press KEY / release KEY: hold a key across other actions
            i += 1
            k = SC.get(args[i].lower(), CHAR_SC.get(args[i].lower()))
            sc, ext = (k if isinstance(k, tuple) else (k, False))
            _send(sc, False, ext)
        elif a == 'release':
            i += 1
            k = SC.get(args[i].lower(), CHAR_SC.get(args[i].lower()))
            sc, ext = (k if isinstance(k, tuple) else (k, False))
            _send(sc, True, ext)
        elif a == 'hold':                      # hold KEY SECONDS: a letter or an SC name (walk into something: w 1.5)
            name, secs = args[i + 1].lower(), float(args[i + 2])
            k = SC.get(name, CHAR_SC.get(name))
            sc, ext = (k if isinstance(k, tuple) else (k, False))
            tap(sc, ext, hold=secs)
            i += 2
        else:
            sys.exit('unknown action ' + a)
        i += 1


if __name__ == '__main__':
    run(sys.argv[1:])
