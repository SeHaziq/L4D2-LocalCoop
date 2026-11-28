"""Runtime-only helpers for the running left4dead2.exe (32-bit): find modules, read/write memory.

Nothing here touches files on disk. Writes are in-process memory only and vanish when the game exits.
Addresses are RVAs for build PatchVersion 2.2.4.3 (see research/build_fingerprint.txt); every write
first checks the expected original bytes so a different build is refused instead of corrupted.
"""
import ctypes, ctypes.wintypes as W, sys

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
psapi = ctypes.WinDLL('psapi', use_last_error=True)
PROCESS_ALL = 0x1F0FFF
k32.OpenProcess.restype = W.HANDLE
k32.VirtualProtectEx.argtypes = [W.HANDLE, W.LPVOID, ctypes.c_size_t, W.DWORD, ctypes.POINTER(W.DWORD)]
k32.ReadProcessMemory.argtypes = [W.HANDLE, W.LPCVOID, W.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.argtypes = [W.HANDLE, W.LPVOID, W.LPCVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

# (module, rva, expected original bytes, new bytes, note)
PATCHES = {
    'engine_max':   ('engine.dll', 0x42ffc0, (2).to_bytes(4, 'little'), None, 'engine max_splitscreen_players'),
    'engine_max2':  ('engine.dll', 0x42ffc4, (2).to_bytes(4, 'little'), None, 'engine copy of max'),
    # server.dll IServerGameClients vtable[17] body: B8 02 00 00 00 C3 (mov eax,2; ret)
    'server_getmax': ('server.dll', 0xeec40, bytes.fromhex('B802000000C3'), None, 'GetMaxSplitscreenPlayers'),
}


def find_pid(name='left4dead2.exe'):
    import subprocess
    out = subprocess.run(['tasklist', '/FI', f'IMAGENAME eq {name}', '/FO', 'CSV', '/NH'],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if parts and parts[0].lower() == name:
            return int(parts[1])
    return None


def open_proc(pid):
    h = k32.OpenProcess(PROCESS_ALL, False, pid)
    if not h:
        raise OSError(ctypes.get_last_error(), 'OpenProcess failed')
    return h


def modules(h):
    arr = (W.HMODULE * 1024)(); need = W.DWORD()
    if not psapi.EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(need), 0x03):
        raise OSError(ctypes.get_last_error(), 'EnumProcessModulesEx failed')
    res = {}
    for m in arr[:need.value // ctypes.sizeof(W.HMODULE)]:
        buf = ctypes.create_unicode_buffer(260)
        psapi.GetModuleBaseNameW(h, W.HMODULE(m), buf, 260)
        res[buf.value.lower()] = m
    return res


def read(h, addr, n):
    buf = ctypes.create_string_buffer(n); got = ctypes.c_size_t()
    if not k32.ReadProcessMemory(h, addr, buf, n, ctypes.byref(got)):
        raise OSError(ctypes.get_last_error(), f'read {addr:#x}')
    return buf.raw


def write(h, addr, data):
    old = W.DWORD(); got = ctypes.c_size_t()
    if not k32.VirtualProtectEx(h, addr, len(data), 0x40, ctypes.byref(old)):  # PAGE_EXECUTE_READWRITE
        raise OSError(ctypes.get_last_error(), f'protect {addr:#x}')
    try:
        if not k32.WriteProcessMemory(h, addr, data, len(data), ctypes.byref(got)):
            raise OSError(ctypes.get_last_error(), f'write {addr:#x}')
    finally:
        k32.VirtualProtectEx(h, addr, len(data), old.value, ctypes.byref(W.DWORD()))
    k32.FlushInstructionCache(h, addr, len(data))


def set_max_players(n, h=None):
    """Raise (or restore with n=2) the split-screen player cap. Verifies original bytes first."""
    assert 1 <= n <= 4, 'engine clamps to 1..4'
    h = h or open_proc(find_pid())
    mods = modules(h)
    plan = []
    for key, (mod, rva, orig, _, note) in PATCHES.items():
        addr = mods[mod] + rva
        cur = read(h, addr, len(orig))
        if key == 'server_getmax':
            new = bytes([0xB8, n, 0, 0, 0, 0xC3])
            ok = cur[:1] == b'\xB8' and cur[2:] == orig[2:]
        else:
            new = n.to_bytes(4, 'little')
            ok = int.from_bytes(cur, 'little') in (1, 2, 3, 4)
        if not ok:
            raise RuntimeError(f'{note}: unexpected bytes {cur.hex()} at {addr:#x} - wrong build? refusing')
        plan.append((note, addr, cur, new))
    for note, addr, cur, new in plan:
        write(h, addr, new)
        print(f'{note}: {addr:#x} {cur.hex()} -> {read(h, addr, len(new)).hex()}')


if __name__ == '__main__':
    set_max_players(int(sys.argv[1]) if len(sys.argv) > 1 else 3)
