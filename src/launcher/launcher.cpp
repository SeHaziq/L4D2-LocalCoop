// L4D2 Local Co-op launcher (player build, branch `installer`). Starts the game with the runtime the same way the
// test launcher tools/p11_launcher.py does, without Python and without the test-only checks:
//   1. read launcher.cfg (game=<folder>) next to this exe; refuse an unknown game build (supported.txt sha256 list)
//   2. Steam must be running (a direct start without Steam relaunches through Steam and loses -insecure + injection)
//   3. put l4d2_4p_menu.vpk into left4dead2/addons for this session (only if no copy of someone else is there)
//   4. start left4dead2.exe -insecure as a debuggee, inject l4d2_4p.dll with CreateRemoteThread(LoadLibraryW) at the
//      initial loader breakpoint (before engine.dll loads), read g_l4d2_4p_status.refused_reason, then detach
//   5. wait for the game to exit, remove the VPK it placed
// Build (Git Bash): $TC/i686-w64-mingw32-clang++ -O2 -static -Wall -mwindows -municode -o build/L4D2LocalCoop.exe
//                   src/launcher/launcher.cpp -lbcrypt
#include <windows.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string>
#include <vector>

static const wchar_t *TITLE = L"L4D2 Local Co-op";
static std::wstring g_dir, g_log;

static void logw(const wchar_t *fmt, ...) {
    if (g_log.empty()) return;
    wchar_t b[1024]; va_list ap; va_start(ap, fmt); _vsnwprintf(b, 1023, fmt, ap); va_end(ap); b[1023] = 0;
    FILE *f = _wfopen(g_log.c_str(), L"a, ccs=UTF-8");
    if (f) { SYSTEMTIME t; GetLocalTime(&t); fwprintf(f, L"%02d:%02d:%02d %ls\n", t.wHour, t.wMinute, t.wSecond, b); fclose(f); }
}
static int fail(const wchar_t *msg) {
    logw(L"FAIL %ls", msg);
    MessageBoxW(nullptr, msg, TITLE, MB_OK | MB_ICONWARNING);
    return 1;
}
static bool exists(const std::wstring &p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

static std::string read_file(const std::wstring &p) {
    std::string s; HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return s;
    char b[65536]; DWORD n;
    while (ReadFile(h, b, sizeof b, &n, nullptr) && n) s.append(b, n);
    CloseHandle(h); return s;
}
static std::wstring widen(const std::string &s) {
    std::wstring w(s.size() + 1, 0);
    w.resize(MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], (int)w.size()));
    return w;
}

// SHA-256 of a file as lowercase hex ("" on error)
static std::string sha256(const std::wstring &p) {
    BCRYPT_ALG_HANDLE alg; BCRYPT_HASH_HANDLE h; UCHAR d[32]; std::string out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) return out;
    HANDLE f = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f != INVALID_HANDLE_VALUE && !BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0)) {
        static UCHAR b[1 << 20]; DWORD n; bool ok = true;
        while (ok && ReadFile(f, b, sizeof b, &n, nullptr) && n) ok = !BCryptHashData(h, b, n, 0);
        if (ok && !BCryptFinishHash(h, d, 32, 0)) { char x[65]; for (int i = 0; i < 32; ++i) sprintf(x + 2 * i, "%02x", d[i]); out = x; }
        BCryptDestroyHash(h);
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

static bool process_running(const wchar_t *name) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32W e; e.dwSize = sizeof e; bool hit = false;
    for (BOOL ok = Process32FirstW(s, &e); ok && !hit; ok = Process32NextW(s, &e)) hit = !_wcsicmp(e.szExeFile, name);
    CloseHandle(s); return hit;
}

// The game folder: launcher.cfg line "game=<folder>" (UTF-8, written by the installer)
static std::wstring game_dir() {
    std::string c = read_file(g_dir + L"launcher.cfg"); size_t i = c.find("game=");
    if (i == std::string::npos) return L"";
    size_t e = c.find_first_of("\r\n", i);
    std::wstring g = widen(c.substr(i + 5, e == std::string::npos ? std::string::npos : e - i - 5));
    while (!g.empty() && (g.back() == L'\\' || g.back() == L'/')) g.pop_back();
    return g;
}

// supported.txt: "<sha256> <path relative to the game folder>" per line; every line must match
static bool build_supported(const std::wstring &game, std::wstring &why) {
    std::string t = read_file(g_dir + L"supported.txt"); size_t pos = 0; int n = 0;
    while (pos < t.size()) {
        size_t e = t.find('\n', pos); std::string line = t.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
        pos = e == std::string::npos ? t.size() : e + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.size() < 66 || line[64] != ' ') continue;
        std::wstring rel = widen(line.substr(65));
        if (sha256(game + L"\\" + rel) != line.substr(0, 64)) { why = rel; return false; }
        ++n;
    }
    if (!n) why = L"supported.txt";
    return n > 0;
}

static const wchar_t *refused_text(DWORD r) {
    switch (r) {
    case 1: return L"the runtime was loaded into the wrong program";
    case 2: return L"the game was started without -insecure";
    case 3: return L"the patch file (patch_spec_p4.txt) is missing or damaged";
    case 5: return L"the patch file is for a different mod version";
    case 6: return L"not enough memory for the extra player slots";
    default: return L"unknown reason";
    }
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR args, int) {
    HANDLE one = CreateMutexW(nullptr, TRUE, L"L4D2LocalCoopLauncher");
    if (GetLastError() == ERROR_ALREADY_EXISTS) return fail(L"Local Co-op is already starting or running.");
    wchar_t me[MAX_PATH]; GetModuleFileNameW(nullptr, me, MAX_PATH);
    g_dir = me; g_dir.resize(g_dir.find_last_of(L'\\') + 1);
    wchar_t la[MAX_PATH];
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH)) {
        std::wstring logs = std::wstring(la) + L"\\L4D2LocalCoop\\logs";
        CreateDirectoryW((std::wstring(la) + L"\\L4D2LocalCoop").c_str(), nullptr); CreateDirectoryW(logs.c_str(), nullptr);
        g_log = logs + L"\\launcher.log"; DeleteFileW(g_log.c_str());
        std::wstring rt = logs + L"\\runtime.log"; DeleteFileW(rt.c_str());
        SetEnvironmentVariableW(L"L4D2_4P_LOG", rt.c_str());
    }
    std::wstring game = game_dir(), exe = game + L"\\left4dead2.exe";
    std::wstring dll = g_dir + L"l4d2_4p.dll", spec = g_dir + L"patch_spec_p4.txt", vpk = g_dir + L"l4d2_4p_menu.vpk";
    logw(L"launcher in %ls, game %ls", g_dir.c_str(), game.c_str());
    if (game.empty() || !exists(exe)) return fail(L"Left 4 Dead 2 was not found. Run the installer again and choose the game folder.");
    if (!exists(dll) || !exists(spec) || !exists(vpk)) return fail(L"Mod files are missing. Run the installer and choose Repair.");
    std::wstring why;
    if (!build_supported(game, why))
        return fail((L"This Left 4 Dead 2 version is not supported yet (" + why + L" differs).\n\n"
                     L"A game update changed it. Wait for a mod update; normal play through Steam is not affected.").c_str());
    if (process_running(L"left4dead2.exe")) return fail(L"Left 4 Dead 2 is already running. Close it first.");
    if (!process_running(L"steam.exe")) return fail(L"Start Steam first, then start Local Co-op again.");
    // refuse a self-test build of the runtime (it exports l4d2_4p_manifest) and find the status export
    HMODULE local = LoadLibraryExW(dll.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!local) return fail(L"The mod runtime (l4d2_4p.dll) could not be read. Run the installer and choose Repair.");
    bool selftest = GetProcAddress(local, "l4d2_4p_manifest") != nullptr;
    DWORD status_rva = (DWORD)((uintptr_t)GetProcAddress(local, "g_l4d2_4p_status") - (uintptr_t)local);
    FreeLibrary(local);
    if (selftest || status_rva > 0x1000000) return fail(L"Wrong mod runtime build. Run the installer and choose Repair.");

    // VPK for this session only. A copy we left after a crash has the marker file; a copy without marker is someone
    // else's (for example a developer's) and is neither replaced nor removed.
    std::wstring addons = game + L"\\left4dead2\\addons", avpk = addons + L"\\l4d2_4p_menu.vpk", mark = avpk + L".launcher";
    bool placed = false;
    if (!exists(avpk) || exists(mark)) {
        if (!CopyFileW(vpk.c_str(), avpk.c_str(), FALSE)) return fail(L"Could not copy the menu addon into left4dead2\\addons.");
        CloseHandle(CreateFileW(mark.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr));
        placed = true;
    }
    logw(L"vpk %ls", placed ? L"placed for this session" : L"already present (not ours), left alone");
    auto cleanup = [&]() { if (placed) { DeleteFileW(avpk.c_str()); DeleteFileW(mark.c_str()); logw(L"vpk removed"); } };

    SetEnvironmentVariableW(L"L4D2_4P_SPEC", spec.c_str());
    std::wstring cmd = L"\"" + exe + L"\" -insecure -novid";
    if (args && *args) cmd += L" " + std::wstring(args);
    STARTUPINFOW si = {sizeof si}; PROCESS_INFORMATION pi;
    if (!CreateProcessW(exe.c_str(), &cmd[0], nullptr, nullptr, FALSE, DEBUG_ONLY_THIS_PROCESS, nullptr, game.c_str(), &si, &pi)) {
        cleanup(); return fail(L"Left 4 Dead 2 could not be started.");
    }
    logw(L"started pid %lu: %ls", pi.dwProcessId, cmd.c_str());
    DebugSetProcessKillOnExit(FALSE);
    // Debug loop until the runtime's LoadLibraryW thread has finished. Only the initial loader breakpoint and the
    // thread-name exception are swallowed; every other exception goes to the game's own handlers.
    FARPROC llw = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");   // same address in the 32-bit game
    HANDLE th = nullptr; DWORD base = 0; bool first_bp = false, exited = false, detached = false;
    DEBUG_EVENT ev; DWORD t0 = GetTickCount();
    while (!detached && !exited) {
        if (!WaitForDebugEvent(&ev, 1000)) {
            if (GetTickCount() - t0 > 60000) { TerminateProcess(pi.hProcess, 1); cleanup(); return fail(L"The game did not start in time."); }
            continue;
        }
        DWORD st = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile); break;
        case LOAD_DLL_DEBUG_EVENT: if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile); break;
        case EXIT_PROCESS_DEBUG_EVENT: exited = true; break;
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == EXCEPTION_BREAKPOINT && !first_bp) {
                first_bp = true;
                size_t nb = (dll.size() + 1) * 2;
                void *mem = VirtualAllocEx(pi.hProcess, nullptr, nb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                SIZE_T w = 0;
                if (mem && WriteProcessMemory(pi.hProcess, mem, dll.c_str(), nb, &w))
                    th = CreateRemoteThread(pi.hProcess, nullptr, 0, (LPTHREAD_START_ROUTINE)llw, mem, 0, nullptr);
                logw(L"inject %ls", th ? L"thread started" : L"FAILED");
                if (!th) { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE); TerminateProcess(pi.hProcess, 1); cleanup(); return fail(L"The mod could not be loaded into the game."); }
            } else if (code != 0x406D1388) st = DBG_EXCEPTION_NOT_HANDLED;
            break;
        }
        }
        DWORD xc;
        if (th && GetExitCodeThread(th, &xc) && xc != STILL_ACTIVE) {   // LoadLibraryW returned: DllMain (attach) is done
            base = xc;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, st);
            DebugActiveProcessStop(pi.dwProcessId);
            detached = true;
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, st);
    }
    if (exited) { cleanup(); return fail(L"The game closed while starting."); }
    DWORD magic = 0, refused = 0; SIZE_T r = 0;
    ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)(base + status_rva), &magic, 4, &r);
    ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)(base + status_rva + 12), &refused, 4, &r);
    logw(L"runtime base %08lx magic %08lx refused %lu", base, magic, refused);
    if (!base || magic != 0x50344c34 || refused) {
        TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 10000); cleanup();
        std::wstring m = L"The mod did not start: ";
        m += !base ? L"the runtime DLL did not load" : magic != 0x50344c34 ? L"the runtime DLL is not the expected one" : refused_text(refused);
        return fail((m + L".\n\nLog: %LOCALAPPDATA%\\L4D2LocalCoop\\logs").c_str());
    }
    CloseHandle(th);
    ReleaseMutex(one);                    // the game is running; a second launch is refused by the left4dead2.exe check
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    logw(L"game exited 0x%08lx", code);
    cleanup();
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return 0;
}
