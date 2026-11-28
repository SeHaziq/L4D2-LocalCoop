"""P1.0 launcher: run the TESTBED copy of L4D2 offline (-insecure) with the verify-only runtime build/l4d2_4p.dll.

Sequence:
  0. install_guard verify of the original install (+ Steam Cloud 550) and of the testbed; abort if the original differs
  1. start testbed left4dead2.exe as a debuggee (DEBUG_ONLY_THIS_PROCESS) with -insecure and a random netcon password
  2. inject l4d2_4p.dll: once the WOW64 loader breakpoint has passed and SysWOW64\\kernel32.dll is mapped, write the DLL
     path into the process and CreateRemoteThread(LoadLibraryW). The DLL only reads game memory.
  3. hardware-breakpoint stops at engine/server/client entry points (as in the Phase 2e dry run): an independent Python
     check of image == file + relocations and of the patch-list expectations, plus a read of the DLL's exported
     g_l4d2_4p_status, which shows whether the DLL had already verified the module before its DllMain
  4. clear all debug registers, detach, let the game run 25 s, then TerminateProcess (no clean quit, so no config write)
  5. install_guard verify again; write the JSON report
Nothing is written into game memory except the DLL path string (in a fresh VirtualAllocEx page) for LoadLibraryW.
Usage: python p1_launcher.py <out.json>
"""
import ctypes, ctypes.wintypes as W, json, os, secrets, subprocess, sys, time, traceback
import pefile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dryrun_launcher as D

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
TESTBED = r'D:\L4D2-4P-testbed\Left 4 Dead 2'
ORIGINAL = r'D:\SteamLibrary\steamapps\common\Left 4 Dead 2'
DLL = os.path.join(ROOT, 'build', 'l4d2_4p.dll')
SPEC = os.path.join(ROOT, 'research', 'phase2j', 'verify_spec_p10.txt')
PATCHLIST = os.path.join(ROOT, 'research', 'phase2g', 'patchlist_v2_globals.json')
PY = sys.executable
k32 = D.k32
k32.VirtualAllocEx.restype = ctypes.c_void_p
k32.VirtualAllocEx.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_size_t, W.DWORD, W.DWORD]
k32.WriteProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CreateRemoteThread.restype = W.HANDLE
k32.CreateRemoteThread.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, W.DWORD, ctypes.c_void_p]


def guard(name, install):
    # --fast: re-hash only files whose size or mtime changed (.exe/.dll always); user-approved 2026-11-28
    r = subprocess.run([PY, os.path.join(ROOT, 'tools', 'install_guard.py'), 'verify', name, install, '--fast'], capture_output=True, text=True)
    return r.returncode == 0, r.stdout.strip().splitlines()[-40:]


def export_rva(path, sym):
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    return next(e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name == sym.encode())


def main(out_path):
    rep = dict(started=time.strftime('%Y-%m-%d %H:%M:%S'), stage='P1.0 verify-only', exe=TESTBED,
               offline='Steam running; testbed exe started directly with -insecure; no server joined, no map loaded')
    errors = []; rep['errors'] = errors
    log = os.path.join(ROOT, 'research', 'phase2j', 'p10_runtime.log')
    if os.path.exists(log):
        os.remove(log)
    ok_o, out_o = guard('original_slim_2026-11-20', ORIGINAL); ok_t, out_t = guard('testbed_2026-11-20', TESTBED)
    rep['guard_before'] = dict(original_clean=ok_o, original=out_o[-3:], testbed_clean=ok_t, testbed=out_t[-3:])
    assert ok_o, 'original install differs from snapshot - aborting'
    assert not D.l4d2_processes(), 'left4dead2.exe already running'
    for n in D.FILES:                                           # testbed binaries == fingerprint
        assert D.sha(os.path.join(TESTBED, D.FILES[n])) == D.fingerprint()[D.FP_NAMES[n]], n
    D.GAME = TESTBED                                            # ModuleCheck reads the testbed files
    checks = {n: D.ModuleCheck(n) for n in D.FILES}
    pl = json.load(open(PATCHLIST))
    status_rva = export_rva(DLL, 'g_l4d2_4p_status')
    k32_32 = r'C:\Windows\SysWOW64\kernel32.dll'
    llw_rva = export_rva(k32_32, 'LoadLibraryW')
    pw = secrets.token_hex(8)
    args = ['-insecure', '-novid', '-console', '-windowed', '-w', '1280', '-h', '720', '-netconport', str(D.NETCON_PORT), '-netconpassword', pw]
    rep['launch_args'] = [a if a != pw else '<random>' for a in args]
    os.environ['L4D2_4P_SPEC'] = SPEC; os.environ['L4D2_4P_LOG'] = log; os.environ.pop('L4D2_4P_SELFTEST', None)
    exe = os.path.join(TESTBED, 'left4dead2.exe')
    cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline([exe] + args))
    si = D.STARTUPINFO(); si.cb = 104; pi = D.PROCESS_INFORMATION()
    if not k32.CreateProcessW(exe, cmd, None, None, False, D.DEBUG_ONLY_THIS_PROCESS, None, TESTBED, ctypes.byref(si), ctypes.byref(pi)):
        raise OSError(ctypes.get_last_error(), 'CreateProcessW')
    k32.DebugSetProcessKillOnExit(False)
    hp = pi.hProcess; threads = {pi.tid: pi.hThread}
    armed, pending, done, other = {}, {}, {}, []
    wow_bp = False; kbase = None; injected = None; dll_base = None; exited = None; unanswered = None
    ev = D.DEBUG_EVENT(); t0 = time.time()
    try:
        while len(done) < len(D.FILES) and time.time() - t0 < D.TIMEOUT:
            if not k32.WaitForDebugEvent(ctypes.byref(ev), 1000):
                continue
            unanswered = (ev.Pid, ev.Tid); status = D.DBG_CONTINUE; u = ev.u
            if ev.Code == D.CREATE_PROCESS:
                k32.CloseHandle(W.HANDLE(D.u64(u, 0)))
            elif ev.Code == D.CREATE_THREAD:
                threads[ev.Tid] = D.u64(u, 0)
                if armed:
                    D.apply_all({ev.Tid: threads[ev.Tid]}, armed, errors)
            elif ev.Code == D.EXIT_THREAD:
                threads.pop(ev.Tid, None)
            elif ev.Code == D.LOAD_DLL:
                hfile = D.u64(u, 0); base = D.u64(u, 8); path = D.path_of(hfile)
                if hfile:
                    k32.CloseHandle(W.HANDLE(hfile))
                low = path.lower(); name = os.path.basename(low)
                if low.endswith(r'\syswow64\kernel32.dll'):
                    kbase = base
                elif name == 'l4d2_4p.dll':
                    dll_base = base; rep['dll_loaded_s'] = round(time.time() - t0, 2)
                elif name in checks and low.endswith(D.FILES[name].lower()) and name not in done:
                    entry = base + checks[name].entry_rva
                    armed[D.SLOT[name]] = entry; pending[entry] = (name, base, path)
                    if ev.Tid not in threads:
                        threads[ev.Tid] = k32.OpenThread(0x1FFFFF, False, ev.Tid)
                    D.apply_all(threads, armed, errors)
                    rep.setdefault('load_order', []).append([name, round(time.time() - t0, 2), dll_base is not None])
            elif ev.Code == D.EXC:
                code = D.u32(u, 0); addr = D.u64(u, 16)
                if code == 0x4000001F and not wow_bp:
                    wow_bp = True
                elif code == 0x80000003 and not rep.get('native_bp'):
                    rep['native_bp'] = True
                elif code in D.SINGLE_STEPS and addr in pending:
                    name, base, path = pending.pop(addr)
                    armed.pop(D.SLOT[name], None); D.apply_all(threads, armed, errors)
                    cmp_, img = checks[name].compare(hp, base)
                    r = dict(base=hex(base), entry=hex(addr), seconds=round(time.time() - t0, 2), sections=cmp_)
                    if name in ('client.dll', 'server.dll'):
                        r['python_patchlist_check'] = D.check_patchlist(name, hp, base, img, pl, checks[name].pref)
                    if dll_base:
                        raw = D.read_mem(hp, dll_base + status_rva, 24 + 3 * 64)
                        f = lambda o: int.from_bytes(raw[o:o + 4], 'little')
                        mo = 24 + 64 * D.SLOT[name]
                        r['dll_status'] = dict(active=f(8), refused=f(12), seen=f(mo + 16), base=hex(f(mo + 20)), via=f(mo + 28),
                                               ident=f(mo + 32), text=f(mo + 36), imm_ok=f(mo + 40), imm_bad=f(mo + 44),
                                               ref_ok=f(mo + 48), ref_bad=f(mo + 52), end_ok=f(mo + 56), end_bad=f(mo + 60))
                        r['verified_before_dllmain'] = bool(f(mo + 16))
                    else:
                        r['verified_before_dllmain'] = False; r['note'] = 'runtime DLL not loaded yet at this entry'
                    done[name] = r
                else:
                    if code in D.LOADER_BPS or code in D.SINGLE_STEPS:
                        other.append(dict(code=hex(code), addr=hex(addr)))
                    status = D.DBG_EXCEPTION_NOT_HANDLED
            elif ev.Code == D.EXIT_PROCESS:
                exited = D.u32(u, 0)
            if injected is None and wow_bp and kbase:            # inject once the 32-bit loader is up
                s = (DLL + '\0').encode('utf-16-le')
                mem = k32.VirtualAllocEx(hp, None, len(s), 0x3000, 0x04)
                n = ctypes.c_size_t()
                k32.WriteProcessMemory(hp, mem, s, len(s), ctypes.byref(n))
                th = k32.CreateRemoteThread(hp, None, 0, kbase + llw_rva, mem, 0, None)
                injected = dict(ok=bool(th), at_s=round(time.time() - t0, 2), err=ctypes.get_last_error() if not th else 0)
                rep['inject'] = injected
            k32.ContinueDebugEvent(ev.Pid, ev.Tid, status); unanswered = None
            if exited is not None:
                break
    except Exception:
        errors.append(traceback.format_exc())
    finally:
        if exited is None:
            D.apply_all(threads, {}, errors)
            if unanswered:
                k32.ContinueDebugEvent(unanswered[0], unanswered[1], D.DBG_CONTINUE)
            if not k32.DebugActiveProcessStop(pi.pid):
                errors.append(f'DebugActiveProcessStop failed {ctypes.get_last_error()}')
        rep.update(modules=done, missing=[n for n in D.FILES if n not in done], unexpected_breaks=other, exited_during_debug=exited)
        json.dump(rep, open(out_path, 'w'), indent=1)
    if exited is None:
        time.sleep(25)
        rep['alive_25s'] = k32.WaitForSingleObject(W.HANDLE(hp), 0) == 0x102
        k32.TerminateProcess(W.HANDLE(hp), 0); k32.WaitForSingleObject(W.HANDLE(hp), 15000)
    else:
        time.sleep(10); rep['processes_after_exit'] = D.l4d2_processes()
    rep['runtime_log'] = open(log, encoding='utf-8', errors='replace').read().splitlines()[-40:] if os.path.exists(log) else None
    ok_o, out_o = guard('original_slim_2026-11-20', ORIGINAL); ok_t, out_t = guard('testbed_2026-11-20', TESTBED)
    rep['guard_after'] = dict(original_clean=ok_o, original=out_o, testbed_clean=ok_t, testbed=out_t)
    rep['finished'] = time.strftime('%Y-%m-%d %H:%M:%S')
    json.dump(rep, open(out_path, 'w'), indent=1)
    for n, r in done.items():
        print(n, r['base'], 'verified_before_dllmain', r['verified_before_dllmain'], r.get('dll_status'))
    for k in ('inject', 'dll_loaded_s', 'load_order', 'missing', 'unexpected_breaks', 'alive_25s', 'errors'):
        print(k, rep.get(k))
    print('guard after: original clean', ok_o, '| testbed clean', ok_t)


if __name__ == '__main__':
    main(sys.argv[1])
