"""Minimal crash recorder: attach to left4dead2.exe as a debugger, log access violations with
module+RVA and registers, never modify the process. Detaches (without killing the game) on Ctrl+C
or when the process exits.

Usage: python dbgwatch.py <logfile>
"""
import ctypes, ctypes.wintypes as W, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from l4d2proc import find_pid, open_proc, modules, read

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT = 1, 5
DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED = 0x00010002, 0x80010001
INTERESTING = {0xC0000005: 'ACCESS_VIOLATION', 0xC0000374: 'HEAP_CORRUPTION', 0xC0000409: 'STACK_BUFFER_OVERRUN',
               0xC000001D: 'ILLEGAL_INSTRUCTION', 0xC0000094: 'INT_DIVIDE_BY_ZERO', 0x80000003: 'BREAKPOINT'}


class EXCEPTION_RECORD(ctypes.Structure):
    _fields_ = [('Code', W.DWORD), ('Flags', W.DWORD), ('Rec', W.LPVOID), ('Addr', W.LPVOID),
                ('NParams', W.DWORD), ('Info', ctypes.c_size_t * 15)]


class DEBUG_EVENT(ctypes.Structure):
    class U(ctypes.Union):
        class EXC(ctypes.Structure):
            _fields_ = [('Rec', EXCEPTION_RECORD), ('First', W.DWORD)]
        _fields_ = [('Exc', EXC), ('pad', ctypes.c_byte * 160)]
    _fields_ = [('Code', W.DWORD), ('Pid', W.DWORD), ('Tid', W.DWORD), ('u', U)]


def where(mods, addr):
    best = None
    for name, base in mods.items():
        if base <= addr and (best is None or base > best[1]):
            best = (name, base)
    return f'{best[0]}+{addr - best[1]:#x}' if best else f'{addr:#x}'


def main(logpath):
    pid = find_pid()
    if not pid:
        sys.exit('left4dead2.exe not running')
    if not k32.DebugActiveProcess(pid):
        sys.exit(f'DebugActiveProcess failed: {ctypes.get_last_error()}')
    k32.DebugSetProcessKillOnExit(False)
    h = open_proc(pid)
    log = open(logpath, 'a', buffering=1)
    log.write(f'--- attached pid {pid} at {time.ctime()}\n')
    ev = DEBUG_EVENT(); seen = 0
    try:
        while True:
            if not k32.WaitForDebugEvent(ctypes.byref(ev), 500):
                continue
            cont = DBG_CONTINUE
            if ev.Code == EXCEPTION_DEBUG_EVENT:
                r = ev.u.Exc.Rec; code = r.Code & 0xFFFFFFFF
                cont = DBG_EXCEPTION_NOT_HANDLED
                if code in (0x80000003, 0x4000001F) and seen < 2:
                    cont = DBG_CONTINUE  # attach breakpoints (native + WOW64); must not be passed on
                if code in INTERESTING and cont != DBG_CONTINUE:
                    mods = modules(h); addr = r.Addr or 0
                    info = [r.Info[i] for i in range(min(r.NParams, 2))]
                    detail = ''
                    if code == 0xC0000005 and len(info) == 2:
                        detail = f" {['read', 'write', '?', '?', '?', '?', '?', '?', 'exec'][info[0]]} of {info[1]:#x}"
                    try:
                        code_bytes = read(h, addr, 16).hex()
                    except OSError:
                        code_bytes = '?'
                    log.write(f'{time.strftime("%H:%M:%S")} tid={ev.Tid} {"1st" if ev.u.Exc.First else "2nd"}-chance '
                              f'{INTERESTING[code]} at {where(mods, addr)}{detail} bytes={code_bytes}\n')
                seen += 1
            elif ev.Code == EXIT_PROCESS_DEBUG_EVENT:
                log.write(f'--- process exited at {time.ctime()}\n')
                break
            k32.ContinueDebugEvent(ev.Pid, ev.Tid, cont)
    except KeyboardInterrupt:
        pass
    finally:
        k32.DebugActiveProcessStop(pid)
        log.write('--- detached\n')


if __name__ == '__main__':
    main(sys.argv[1])
