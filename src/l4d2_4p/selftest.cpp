// Offline self-test for the P1.1 runtime, SELFTEST build (build/l4d2_4p_selftest.dll). No game code runs:
//   1. load the selftest runtime (reads the spec, allocates the side arena)
//   2. map the testbed engine.dll, server.dll, client.dll with DONT_RESOLVE_DLL_REFERENCES (mapped + relocated,
//      no imports resolved, no DllMain) - they all prefer 0x10000000, so at least two get relocated
//   3. l4d2_4p_scan_loaded(): verify gate + patching of the mapped images
//   4. write <outdir>/manifest.txt (placements, trampoline and store bytes) and <outdir>/<module>.img (patched images)
//      for tools/check_p11_selftest.py, which re-derives every byte independently
// Usage: selftest.exe <runtime dll> <game root> <outdir> [--trap-test]   (env L4D2_4P_SPEC, L4D2_4P_LOG)
//   --trap-test: afterwards call the active-slot tripwire with slot == max; expected exit code 0xDEAD4005
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

int wmain(int argc, wchar_t **argv) {
    if (argc < 4) { printf("usage: selftest <dll> <game root> <outdir>\n"); return 2; }
    HMODULE rt = LoadLibraryW(argv[1]);
    if (!rt) { printf("load runtime failed %lu\n", GetLastError()); return 2; }
    auto st = (volatile uint32_t *)GetProcAddress(rt, "g_l4d2_4p_status");
    auto scan = (void (*)())GetProcAddress(rt, "l4d2_4p_scan_loaded");
    auto manifest = (int (*)(const wchar_t *))GetProcAddress(rt, "l4d2_4p_manifest");
    if (!st || !scan || !manifest) { printf("not a selftest build\n"); return 2; }
    printf("runtime active=%u refused=%u spec_lines=%u errors=%u\n", st[2], st[3], st[4], st[5]);
    const wchar_t *rel[3] = {L"\\bin\\engine.dll", L"\\left4dead2\\bin\\server.dll", L"\\left4dead2\\bin\\client.dll"};
    const wchar_t *nm[3] = {L"engine.dll", L"server.dll", L"client.dll"};
    HMODULE h[3];
    for (int i = 0; i < 3; ++i) {
        wchar_t p[MAX_PATH]; swprintf(p, MAX_PATH, L"%ls%ls", argv[2], rel[i]);
        h[i] = LoadLibraryExW(p, nullptr, DONT_RESOLVE_DLL_REFERENCES);
        printf("mapped %ls at %p (err %lu)\n", rel[i], (void *)h[i], h[i] ? 0 : GetLastError());
    }
    scan();
    wchar_t p[MAX_PATH]; swprintf(p, MAX_PATH, L"%ls\\manifest.txt", argv[3]);
    if (!manifest(p)) { printf("manifest failed\n"); return 2; }
    for (int i = 0; i < 3; ++i) {
        if (!h[i]) continue;
        auto nt = (IMAGE_NT_HEADERS32 *)((uint8_t *)h[i] + ((IMAGE_DOS_HEADER *)h[i])->e_lfanew);
        swprintf(p, MAX_PATH, L"%ls\\%ls.img", argv[3], nm[i]);
        HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        DWORD w; WriteFile(f, h[i], nt->OptionalHeader.SizeOfImage, &w, nullptr); CloseHandle(f);
    }
    // status v2 layout: 6 header dwords, 3 x 64-byte ModStatus, then stage, selftest_build, side_arena, patched_mask,
    // writes_done, tramps_placed, stores_placed
    volatile uint32_t *x = st + 6 + 48;
    printf("stage=%u selftest_build=%u patched_mask=%x writes=%u tramps=%u stores=%u\n", x[0], x[1], x[3], x[4], x[5], x[6]);
    printf("slot_hooked=%u\n", st[840 / 4]);
    if (argc > 4 && !wcscmp(argv[4], L"--trap-test")) {
        // Call the active-slot tripwire with slot == max (the engine data still holds its file value; no DllMain ran).
        // Expected: the runtime logs TRIPWIRE and terminates this process with 0xDEAD4005. Only the trap path runs:
        // a valid slot would call the engine's code, whose imports are unresolved in this mapping.
        auto hk = (int(__fastcall *)(void *, void *, int))GetProcAddress(rt, "@helper_set_active_slot@12");
        int max = *(volatile int *)((uint8_t *)h[0] + 0x42ffc4);
        printf("trap test: helper %p, max %d, calling with slot %d\n", (void *)hk, max, max);
        fflush(stdout);
        if (hk) hk(nullptr, nullptr, max);
        printf("trap test FAILED: helper returned\n");
        return 3;
    }
    if (argc > 4 && !wcscmp(argv[4], L"--layout-test")) {
        // Call the 3-player layout helper directly (it only writes the client rect table 0x107a2020) for several
        // client areas, and check the 3 rects tile the area exactly: union == area, no overlap, sizes as specified.
        auto lay = (void(__cdecl *)(const int *, int, int, int, int))GetProcAddress(rt, "helper_layout3");
        int *tab = (int *)((uint8_t *)h[2] + 0x7a2020), slots[3] = {0, 1, 2}, bad = 0;
        int areas[][4] = {{0, 0, 1280, 720}, {0, 0, 1920, 1080}, {0, 0, 2560, 1440}, {0, 0, 1281, 721}, {16, 9, 1600, 900}};
        for (auto &a : areas) {
            lay(slots, a[0], a[1], a[2], a[3]);
            long long cover = 0; int r[3][4];
            for (int i = 0; i < 3; ++i) { for (int k = 0; k < 4; ++k) r[i][k] = tab[i * 5 + k]; cover += (long long)r[i][2] * r[i][3]; }
            for (int i = 0; i < 3; ++i) for (int j = i + 1; j < 3; ++j) {      // pairwise overlap
                int ox = (r[i][0] + r[i][2] < r[j][0] + r[j][2] ? r[i][0] + r[i][2] : r[j][0] + r[j][2]) - (r[i][0] > r[j][0] ? r[i][0] : r[j][0]);
                int oy = (r[i][1] + r[i][3] < r[j][1] + r[j][3] ? r[i][1] + r[i][3] : r[j][1] + r[j][3]) - (r[i][1] > r[j][1] ? r[i][1] : r[j][1]);
                if (ox > 0 && oy > 0) { printf("  OVERLAP %d/%d\n", i, j); ++bad; }
            }
            bool tl = r[0][0] == a[0] && r[0][1] == a[1] && r[1][1] == a[1] && r[2][0] == a[0] && r[2][1] == a[1] + r[0][3] &&
                      r[0][2] + r[1][2] == a[2] && r[2][2] == a[2] && r[0][3] + r[2][3] == a[3] && r[1][0] == a[0] + r[0][2];
            bool full = cover == (long long)a[2] * a[3];
            printf("area %d,%d %dx%d: s0 %d,%d %dx%d s1 %d,%d %dx%d s2 %d,%d %dx%d  T-shape %s  covers area %s\n", a[0], a[1], a[2], a[3],
                   r[0][0], r[0][1], r[0][2], r[0][3], r[1][0], r[1][1], r[1][2], r[1][3], r[2][0], r[2][1], r[2][2], r[2][3],
                   tl ? "ok" : "BAD", full ? "ok" : "BAD");
            bad += !tl + !full;
        }
        printf("layout test %s\n", bad ? "FAILED" : "PASS");
        return bad ? 4 : 0;
    }
    if (argc > 4 && !wcscmp(argv[4], L"--pad-test")) {
        // helper_pad_slot returns the engine's own slot (0x101a2470, pure arithmetic) unless the lobby is up and the
        // event is from a guest pad (1..3): then -1 (swallowed). In the lobby: any press joins; B (button 1) leaves;
        // d-pad right/left (POV 0xf2+4k+1/+3) only cycle the avatar; releases change nothing. Pad 0 is never swallowed.
        auto pad = (int(__cdecl *)(int, const int *))GetProcAddress(rt, "helper_pad_slot");
        auto joined = (volatile uint32_t *)GetProcAddress(rt, "g_pad_joined");
        auto up = (volatile int *)GetProcAddress(rt, "g_test_lobby_up");
        if (!pad || !joined || !up) { printf("pad test: exports missing\n"); return 5; }
        const int P = 0, R = 1; int bad = 0;
        auto ev = [&](int code, int type) { int e[3] = {type, 0, code}; return pad(code, e); };
        auto B = [](int k, int n) { return 0x72 + 32 * k + n; };
        auto POV = [](int k, int d) { return 0xf2 + 4 * k + d; };
        struct { int lobby, code, type, slot; uint32_t want; } seq[] = {
            {0, B(1, 0), P, 1, 0},                                         // lobby down: stock slot, no join
            {1, B(0, 0), P, 0, 0},                                         // host pad: stock slot, never joins
            {1, B(1, 0), P, -1, 2},                                        // pad 1 A -> join, swallowed
            {1, B(1, 0), R, -1, 2},                                        // release: swallowed only
            {1, POV(1, 1), P, -1, 2},                                      // d-pad right: avatar, still joined
            {1, 0x102 + 12 * 1, P, -1, 2},                                 // stick +X: avatar (or repeat guard), joined
            {1, 0x103 + 12 * 1, P, -1, 2},                                 // stick -X: same
            {1, B(1, 1), P, -1, 0},                                        // B -> leave
            {1, POV(3, 3), P, -1, 8},                                      // pad 3 d-pad left (not joined) -> join
            {1, B(3, 1), 2, -1, 8},                                        // double-click repeat: no leave
            {0, B(3, 1), P, 3, 8},                                         // lobby closed: stock slot, unchanged
        };
        for (auto &s : seq) {
            *up = s.lobby; int got = ev(s.code, s.type);
            if (got != s.slot || *joined != s.want) { printf("  code %x type %d: slot %d (want %d) mask %x (want %x)\n", s.code, s.type, got, s.slot, *joined, s.want); ++bad; }
        }
        // unique survivors: pad 1 rejoins holding its pick (coach = 1); pad 3 stepping right from random must skip it
        auto av = (volatile uint32_t *)GetProcAddress(rt, "g_pad_avatar");
        *up = 1; ev(B(1, 0), P);
        uint32_t a1 = av ? av[1] : 99; ev(POV(3, 1), P);
        uint32_t a3 = av ? av[3] : 99;
        if (!av || a1 != 1 || a3 != 2) { printf("  unique: pad1 %u (want 1) pad3 %u (want 2)\n", a1, a3); ++bad; }
        printf("pad test %s\n", bad ? "FAILED" : "PASS");
        return bad ? 6 : 0;
    }
    return 0;
}
