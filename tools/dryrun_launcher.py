"""Phase 2e dry run: start L4D2 offline (-insecure) as a debuggee, stop at the entry point of engine.dll, server.dll and
client.dll (after the loader mapped + relocated them, before their CRT static constructors run), and VERIFY ONLY:

  1. the DLL files on disk match research/build_fingerprint.txt (SHA-256), checked before launch;
  2. each module's in-memory image equals its file image plus the relocation delta (all sections with raw data,
     import address table excluded because the loader fills it). Every remaining difference is listed by section/RVA;
  3. every 'expected' byte string and every absolute reference of research/phase2d/patchlist_v1.json is present in
     memory as predicted (with relocation delta).

Nothing is written to the game's memory. The entry stops use hardware execution breakpoints (one debug register per
module, set in the thread contexts of all known threads); all debug registers are cleared on every thread before the
debugger detaches (also on error/timeout). The game keeps running after detach and is asked to quit over netcon.
If the debuggee exits early (e.g. Steam restarting it), the script only lists left4dead2.exe processes and stops.

Usage: python dryrun_launcher.py <out.json>
"""
import ctypes, ctypes.wintypes as W, hashlib, json, os, secrets, subprocess, sys, time, traceback
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, '..')
GAME = r'D:\SteamLibrary\steamapps\common\Left 4 Dead 2'
EXE = os.path.join(GAME, 'left4dead2.exe')
FILES = {'engine.dll': r'bin\engine.dll', 'server.dll': r'left4dead2\bin\server.dll', 'client.dll': r'left4dead2\bin\client.dll'}
FP_NAMES = {'engine.dll': 'bin/engine.dll', 'server.dll': 'left4dead2/bin/server.dll', 'client.dll': 'left4dead2/bin/client.dll'}
SLOT = {'engine.dll': 0, 'server.dll': 1, 'client.dll': 2}      # one debug register per module
NETCON_PORT = 27999
TIMEOUT = 180

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenThread.restype = W.HANDLE
DEBUG_ONLY_THIS_PROCESS = 0x2
DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED = 0x00010002, 0x80010001
EXC, CREATE_THREAD, CREATE_PROCESS, EXIT_THREAD, EXIT_PROCESS, LOAD_DLL = 1, 2, 3, 4, 5, 6
LOADER_BPS = {0x80000003, 0x4000001F}             # native / WOW64 loader breakpoint: each expected once
SINGLE_STEPS = {0x80000004, 0x4000001E}           # native / WOW64 single step (hardware breakpoint hit)
WOW64_CTX_DEBUG = 0x00010010                       # WOW64_CONTEXT_i386 | CONTEXT_DEBUG_REGISTERS
ZERO4 = bytes(4)


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [('Code', W.DWORD), ('Pid', W.DWORD), ('Tid', W.DWORD), ('pad', W.DWORD), ('u', ctypes.c_ubyte * 168)]


class STARTUPINFO(ctypes.Structure):
    _fields_ = [('cb', W.DWORD), ('r', ctypes.c_byte * 100)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [('hProcess', W.HANDLE), ('hThread', W.HANDLE), ('pid', W.DWORD), ('tid', W.DWORD)]


def u64(buf, off):
    return int.from_bytes(bytes(buf[off:off + 8]), 'little')


def u32(buf, off):
    return int.from_bytes(bytes(buf[off:off + 4]), 'little')


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def fingerprint():
    fp = {}
    for line in open(os.path.join(ROOT, 'research', 'build_fingerprint.txt')):
        parts = line.split()
        if len(parts) >= 3 and len(parts[0]) == 64:
            fp[parts[-1]] = parts[0]
    return fp


def read_mem(h, addr, n):
    buf = ctypes.create_string_buffer(n); got = ctypes.c_size_t()
    if not k32.ReadProcessMemory(W.HANDLE(h), ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
        raise OSError(ctypes.get_last_error(), f'ReadProcessMemory {addr:#x}+{n:#x}')
    return buf.raw[:got.value]


def path_of(hfile):
    buf = ctypes.create_unicode_buffer(1024)
    return buf.value if k32.GetFinalPathNameByHandleW(W.HANDLE(hfile), buf, 1024, 0) else ''


def apply_drs(ht, armed):
    """Write Dr0-Dr3, Dr6, Dr7 of one thread from `armed` {slot: addr}. Empty dict clears everything."""
    c = (ctypes.c_ubyte * 0x2cc)(); ctypes.memmove(c, WOW64_CTX_DEBUG.to_bytes(4, 'little'), 4)
    if not k32.Wow64GetThreadContext(W.HANDLE(ht), c):
        raise OSError(ctypes.get_last_error(), 'Wow64GetThreadContext')
    dr7 = 0
    for n in range(4):
        a = armed.get(n, 0)
        ctypes.memmove(ctypes.addressof(c) + 4 + 4 * n, a.to_bytes(4, 'little'), 4)
        if a:
            dr7 |= 1 << (2 * n)                   # Ln enable; RW/LEN = 0 -> execute, length 1
    ctypes.memmove(ctypes.addressof(c) + 0x14, ZERO4, 4)                     # Dr6
    ctypes.memmove(ctypes.addressof(c) + 0x18, dr7.to_bytes(4, 'little'), 4)  # Dr7
    if not k32.Wow64SetThreadContext(W.HANDLE(ht), c):
        raise OSError(ctypes.get_last_error(), 'Wow64SetThreadContext')


def apply_all(threads, armed, errors):
    for tid, ht in list(threads.items()):
        try:
            apply_drs(ht, armed)
        except OSError as ex:
            errors.append(f'DR update tid {tid}: {ex}')


class ModuleCheck:
    """File image of a module, relocated to the in-memory base, compared with what is in memory."""

    def __init__(self, name):
        self.name = name; self.path = os.path.join(GAME, FILES[name])
        self.pe = pefile.PE(self.path, fast_load=True)
        self.pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']])
        oh = self.pe.OPTIONAL_HEADER
        self.pref = oh.ImageBase; self.entry_rva = oh.AddressOfEntryPoint
        iat = oh.DATA_DIRECTORY[12]; self.iat = (iat.VirtualAddress, iat.VirtualAddress + iat.Size)
        self.relocs = sorted(e.rva for b in getattr(self.pe, 'DIRECTORY_ENTRY_BASERELOC', []) for e in b.entries if e.type == 3)
        self.image = bytearray(self.pe.get_memory_mapped_image())

    def relocated(self, base):
        img = bytearray(self.image); d = (base - self.pref) & 0xffffffff
        if d:
            for r in self.relocs:
                img[r:r + 4] = ((int.from_bytes(img[r:r + 4], 'little') + d) & 0xffffffff).to_bytes(4, 'little')
        return img

    def compare(self, h, base):
        img = self.relocated(base); out = []
        for s in self.pe.sections:
            lo = s.VirtualAddress; hi = lo + min(s.SizeOfRawData, s.Misc_VirtualSize)
            mem = read_mem(h, base + lo, hi - lo); diffs = []
            for c0 in range(0, len(mem), 0x1000):          # per-byte only inside a mismatching 4 KB chunk
                if mem[c0:c0 + 0x1000] != bytes(img[lo + c0:lo + c0 + 0x1000]):
                    diffs += [lo + i for i in range(c0, min(c0 + 0x1000, len(mem)))
                              if mem[i] != img[lo + i] and not (self.iat[0] <= lo + i < self.iat[1])]
            runs = []
            for a in diffs:
                if runs and a == runs[-1][1]:
                    runs[-1][1] = a + 1
                else:
                    runs.append([a, a + 1])
            out.append(dict(section=s.Name.rstrip(b'\0').decode(errors='replace'), bytes=hi - lo, diff_bytes=len(diffs),
                            diff_runs=[dict(rva=hex(a), len=b - a, file=bytes(img[a:b][:16]).hex(),
                                            mem=mem[a - lo:b - lo][:16].hex()) for a, b in runs[:40]]))
        return out, img


def check_patchlist(name, h, base, img, pl, pref):
    assert pref == 0x10000000, 'patch-list VAs assume ImageBase 0x10000000'
    d = (base - pref) & 0xffffffff
    res = dict(immediates_ok=0, immediates_bad=[], refs_ok=0, refs_bad=[], end_ok=0, end_bad=[])
    def mem32(va):
        return int.from_bytes(read_mem(h, base + va - pref, 4), 'little')
    for e in pl['entries']:
        if e.get('module') != name:
            continue
        if e['kind'] == 'immediate':
            va = int(e['va'], 16); n = len(bytes.fromhex(e['expected']))
            exp = bytes(img[va - pref:va - pref + n]); got = read_mem(h, base + va - pref, n)
            if got == exp and (d or exp == bytes.fromhex(e['expected'])):
                res['immediates_ok'] += 1
            else:
                res['immediates_bad'].append(dict(va=e['va'], expected=e['expected'], got=got.hex()))
        if e['kind'] in ('redirect_range', 'relocate_object'):
            for r in e['ref_sites']:
                v = mem32(int(r['site'], 16))
                if v == (int(r['target'], 16) + d) & 0xffffffff:
                    res['refs_ok'] += 1
                else:
                    res['refs_bad'].append(dict(site=r['site'], target=r['target'], got=hex(v)))
            hi = int(e.get('hi', '0x0'), 16)
            for x in e.get('end_ptr_sites', []):
                s = int(x['site'], 16)
                if any(mem32(a) == (hi + d) & 0xffffffff for a in range(s, s + 8)):
                    res['end_ok'] += 1
                else:
                    res['end_bad'].append(x['site'])
    return res


def netcon_quit(pw):
    os.environ.setdefault('NETCON_HOST', '172.19.192.1')     # L4D2 binds netcon to the Hyper-V adapter (Phase 2)
    sys.path.insert(0, HERE)
    import netcon
    try:
        netcon.send(NETCON_PORT, pw, 'quit', 1.0); return True
    except OSError as ex:
        return f'netcon failed: {ex}'


def l4d2_processes():
    ps = ("Get-CimInstance Win32_Process -Filter \"Name='left4dead2.exe'\" | "
          "ForEach-Object { \"$($_.ProcessId)`t$($_.CommandLine)\" }")
    return subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, text=True).stdout.strip()


def main(out_path):
    report = dict(started=time.strftime('%Y-%m-%d %H:%M:%S'), mode='DRY RUN - verify only, no writes to game memory',
                  offline='Steam client running; game started directly (not via Steam) with -insecure; no server joined, no map loaded',
                  debug_registers='hardware exec breakpoints set in thread contexts, cleared on all threads before detach')
    errors = []; report['errors'] = errors
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    assert not l4d2_processes(), 'left4dead2.exe is already running'
    fp = fingerprint()
    report['disk_hashes'] = {n: dict(sha256=sha(os.path.join(GAME, FILES[n])), expected=fp.get(FP_NAMES[n])) for n in FILES}
    for n, v in report['disk_hashes'].items():
        assert v['sha256'] == v['expected'], f'{n} on disk differs from fingerprint - different build, aborting'
    pl = json.load(open(os.path.join(ROOT, 'research', 'phase2d', 'patchlist_v1.json')))
    for n in ('client.dll', 'server.dll'):
        assert pl['build'][n.split('.')[0] + '_sha256'] == report['disk_hashes'][n]['sha256']
    checks = {n: ModuleCheck(n) for n in FILES}
    pw = secrets.token_hex(8)
    args = ['-insecure', '-novid', '-console', '-windowed', '-w', '1280', '-h', '720',
            '-netconport', str(NETCON_PORT), '-netconpassword', pw]
    report['launch'] = dict(exe=EXE, args=[a if a != pw else '<random>' for a in args])
    cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline([EXE] + args))
    si = STARTUPINFO(); si.cb = 104; pi = PROCESS_INFORMATION()
    if not k32.CreateProcessW(EXE, cmd, None, None, False, DEBUG_ONLY_THIS_PROCESS, None, GAME, ctypes.byref(si), ctypes.byref(pi)):
        raise OSError(ctypes.get_last_error(), 'CreateProcessW')
    k32.DebugSetProcessKillOnExit(False)
    hp = pi.hProcess; threads = {pi.tid: pi.hThread}
    armed = {}                 # slot -> entry address
    pending = {}               # entry address -> (name, base, path)
    loader_bps = set(); other_bps = []; done = {}; exited = None
    ev = DEBUG_EVENT(); t0 = time.time(); unanswered = None
    try:
        while len(done) < len(FILES) and time.time() - t0 < TIMEOUT:
            if not k32.WaitForDebugEvent(ctypes.byref(ev), 1000):
                continue
            unanswered = (ev.Pid, ev.Tid); status = DBG_CONTINUE; u = ev.u
            if ev.Code == CREATE_PROCESS:
                k32.CloseHandle(W.HANDLE(u64(u, 0)))
            elif ev.Code == CREATE_THREAD:
                threads[ev.Tid] = u64(u, 0)
                if armed:
                    apply_all({ev.Tid: threads[ev.Tid]}, armed, errors)
            elif ev.Code == EXIT_THREAD:
                threads.pop(ev.Tid, None)
            elif ev.Code == LOAD_DLL:
                hfile = u64(u, 0); base = u64(u, 8); path = path_of(hfile)
                if hfile:
                    k32.CloseHandle(W.HANDLE(hfile))
                name = os.path.basename(path).lower()
                if name in checks and path.lower().endswith(FILES[name].lower()) and name not in done:
                    entry = base + checks[name].entry_rva
                    armed[SLOT[name]] = entry; pending[entry] = (name, base, path)
                    if ev.Tid not in threads:
                        threads[ev.Tid] = k32.OpenThread(0x1FFFFF, False, ev.Tid)
                    apply_all(threads, armed, errors)
            elif ev.Code == EXC:
                code = u32(u, 0); addr = u64(u, 16)
                if code in LOADER_BPS and code not in loader_bps:
                    loader_bps.add(code)
                elif code in SINGLE_STEPS and addr in pending:
                    name, base, path = pending.pop(addr)
                    armed.pop(SLOT[name], None); apply_all(threads, armed, errors)
                    cmp_, img = checks[name].compare(hp, base)
                    r = dict(path=path, base=hex(base), preferred=hex(checks[name].pref), entry=hex(addr),
                             stop_thread=ev.Tid, seconds_after_launch=round(time.time() - t0, 1), sections=cmp_)
                    if name in ('client.dll', 'server.dll'):
                        r['patchlist_v1'] = check_patchlist(name, hp, base, img, pl, checks[name].pref)
                    done[name] = r
                else:
                    if code in LOADER_BPS or code in SINGLE_STEPS:
                        other_bps.append(dict(code=hex(code), addr=hex(addr), tid=ev.Tid))
                    status = DBG_EXCEPTION_NOT_HANDLED      # the game's own handlers decide, as without a debugger
            elif ev.Code == EXIT_PROCESS:
                exited = u32(u, 0)
            k32.ContinueDebugEvent(ev.Pid, ev.Tid, status); unanswered = None
            if exited is not None:
                break
    except Exception:
        errors.append(traceback.format_exc())
    finally:
        if exited is None:
            apply_all(threads, {}, errors)                  # clear every debug register on every thread
            if unanswered:
                k32.ContinueDebugEvent(unanswered[0], unanswered[1], DBG_CONTINUE)
            if not k32.DebugActiveProcessStop(pi.pid):     # KillOnExit is False: the game keeps running
                errors.append(f'DebugActiveProcessStop failed: {ctypes.get_last_error()}')
        report['modules'] = done
        report['missing'] = [n for n in FILES if n not in done]
        report['unexpected_breaks'] = other_bps
        report['process_exited_during_debug'] = exited
        json.dump(report, open(out_path, 'w'), indent=1)
    if exited is not None:
        time.sleep(15)
        report['after_early_exit_processes'] = l4d2_processes()   # report only; never touched
    else:
        time.sleep(25)
        report['alive_25s_after_detach'] = k32.WaitForSingleObject(W.HANDLE(hp), 0) == 0x102
        if report['alive_25s_after_detach']:
            report['quit'] = netcon_quit(pw); report['exit_code'] = None
            if k32.WaitForSingleObject(W.HANDLE(hp), 30000) == 0:
                c = W.DWORD(); k32.GetExitCodeProcess(W.HANDLE(hp), ctypes.byref(c)); report['exit_code'] = c.value
    report['finished'] = time.strftime('%Y-%m-%d %H:%M:%S')
    json.dump(report, open(out_path, 'w'), indent=1)
    for n, r in done.items():
        print(n, 'base', r['base'], 'tid', r['stop_thread'], 'diff bytes by section:',
              {s['section']: s['diff_bytes'] for s in r['sections'] if s['diff_bytes']},
              r.get('patchlist_v1') and {k: (v if isinstance(v, int) else len(v)) for k, v in r['patchlist_v1'].items()})
    for k in ('missing', 'unexpected_breaks', 'process_exited_during_debug', 'after_early_exit_processes',
              'alive_25s_after_detach', 'quit', 'exit_code', 'errors'):
        print(k, report.get(k))


if __name__ == '__main__':
    main(sys.argv[1])
