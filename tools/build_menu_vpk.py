"""Build the local co-op menu addon: build/l4d2_4p_menu.vpk (docs/phase3-local-coop-lobby.md, sections 11-12).

Reads the stock mainmenu.res from the TESTBED update VPK (read-only), adds a LOCAL CO-OP row to the main menu (console
style, branch localcoop-modes) with a flyout of game modes (Campaign, Realism, Survival, Mutations) and a second
flyout of the 4-player coop/survival mutations, plus the localcoop game mode, and writes a single-file VPK v1. Nothing is written
outside build/. Install = copy the VPK to <testbed>/left4dead2/addons/ (a separate, user-approved step).

  toolchain/py-venv/Scripts/python.exe tools/build_menu_vpk.py [--players N]

The game folder to read the stock files from is $GAME (any Left 4 Dead 2 install); default: the project's testbed.
"""
import argparse, os, re, struct, sys, tempfile, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpkls

TESTBED = os.environ.get('GAME', r'D:/L4D2-4P-testbed/Left 4 Dead 2')
if not os.path.isfile(TESTBED + '/update/pak01_dir.vpk'):
    sys.exit('Left 4 Dead 2 not found at %s: set GAME to your game folder' % TESTBED)
RES = 'resource/ui/l4d360ui/mainmenu.res'
FLY = 'resource/ui/l4d360ui/localcoopflyout.res'
MUT = 'resource/ui/l4d360ui/localcoopmutationsflyout.res'
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'build', 'l4d2_4p_menu.vpk')

# The game mode localcoop (base coop) carries the player count: its convar block sets sv_rcon_banpenalty, which the map
# start reads (engine W records 18edb6 + 18edb8, FINAL spec; confirmed live, run p4_menu5). The menu row runs the stock
# "SoloPlay_<mode>" command (gameui 0x1006873b: offline session with Game/mode = <mode>), so the stock lobby opens.
# Row command: "#l4d2_4p_lobby" = runtime console command (main session's DLL); '#' = MainMenu::OnCommand passes the
# rest to the engine console (gameui 0x1006939d). Probe 2 (2026-12-02): offline session for mode localcoop, then the
# stock lobby window (type 9) opened on it. Probe 1 (`network lan` session) failed: needs a Steam lobby (run p4_menu8).
# Fallback row command: "SoloPlay_localcoop" (offline settings screen, no player list; works, run p4_menu5).
# Since the lobby join build (2026-12-02) the runtime writes the joined count into that ConVar itself, so the mode file
# has no count line by default; --players N puts a fixed count back (needed with the fallback row).
MODE = '''"localcoop"
{
	"base"		"coop"
	"maxplayers"	"4"
	"hasdifficulty"	"1"
	"DisplayTitle"	"Local Co-op"
	"Description"	"Split screen on this PC."
	"Author"	"l4d2_4p"

	convar
	{
%s		sv_lan 1
		ss_splitmode 1
		sc_mouse_sensitivity 0
		sc_mouse_sensitivity2 0
		sc_mouse_sensitivity3 0
		sc_mouse_sensitivity4 0
	}
}
'''

# Each flyout row runs one console line through MainMenu::OnCommand '#' (gameui 0x1006939d -> engine client vf 0x1ac,
# ClientCmd_Unrestricted, so ';' chains): the ConVars the localcoop mode file sets (stock modes have no such block), then
# the runtime's lobby command with the mode (DLL whitelist LOBBY_MODES; anything else falls back to localcoop).
# name2..name4: split-screen copies of `name` (engine ConVar flags 0x10008680 incl. FCVAR_SS 0x8000, default "unnamed",
# so guests showed as "unnamed (1)"). A ConVar set with several words takes the rest of the command, so no quotes.
# No `joystick 1` here (tried 2026-12-07, run p4_pad3): it switches on the XInput stick-look for joystick 0, and a pad that
# Steam Input already delivers as player 2 is often ALSO visible as XInput user 0, so it then steered player 1 too.
# The options page's gamepad rows are un-greyed by the runtime instead (kbm_activate).
PRE = ('sv_lan 1;ss_splitmode 1;sc_mouse_sensitivity 0;sc_mouse_sensitivity2 0;sc_mouse_sensitivity3 0;sc_mouse_sensitivity4 0;'
       'name2 Player 2;name3 Player 3;name4 Player 4')
MODES = [('BtnLcCampaign', '#L4D360UI_Mode_coop', 'localcoop'), ('BtnLcRealism', '#L4D360UI_Mode_realism', 'realism'),
         ('BtnLcSurvival', '#L4D360UI_Mode_survival', 'survival')]
# 4-player mutations with base coop or survival (research/phase3/stock_gamemodes.txt; maxplayers 1 and versus/scavenge out)
STOCK_MODE_COUNT = 10   # "mode" strings in stock mainmenu.res (9 cards + 1 commented out)
MUTATIONS = ['mutation2', 'mutation3', 'mutation4', 'mutation5', 'mutation7', 'mutation8', 'mutation9', 'mutation10',
             'mutation14', 'mutation16', 'mutation20', 'community2', 'community4', 'community5']

def button(name, label, cmd, x, y, up, down, wide=150, style='FlyoutMenuButton', tip=''):
    return ('\t"%s"\n\t{\n\t\t"ControlName"\t\t\t"L4D360HybridButton"\n\t\t"fieldName"\t\t\t\t"%s"\n'
            '\t\t"xpos"\t\t\t\t\t"%d"\n\t\t"ypos"\t\t\t\t\t"%d"\n\t\t"wide"\t\t\t\t\t"%d"\n\t\t"tall"\t\t\t\t\t"20"\n'
            '\t\t"autoResize"\t\t\t"1"\n\t\t"pinCorner"\t\t\t\t"0"\n\t\t"visible"\t\t\t\t"1"\n\t\t"enabled"\t\t\t\t"1"\n'
            '\t\t"tabPosition"\t\t\t"0"\n\t\t"wrap"\t\t\t\t\t"1"\n\t\t"navUp"\t\t\t\t\t"%s"\n\t\t"navDown"\t\t\t\t"%s"\n'
            '\t\t"labelText"\t\t\t\t"%s"\n\t\t"tooltiptext"\t\t\t"%s"\n\t\t"disabled_tooltiptext"\t""\n'
            '\t\t"style"\t\t\t\t\t"%s"\n\t\t"command"\t\t\t\t"%s"\n\t\t"ActivationType"\t\t"1"\n\t}\n'
            % (name, name, x, y, wide, up, down, label, tip, style, cmd))

def background(wide, tall):
    return ('\t"PnlBackground"\n\t{\n\t\t"ControlName"\t\t\t"Panel"\n\t\t"fieldName"\t\t\t\t"PnlBackground"\n'
            '\t\t"xpos"\t\t\t\t\t"0"\n\t\t"ypos"\t\t\t\t\t"0"\n\t\t"zpos"\t\t\t\t\t"-1"\n\t\t"wide"\t\t\t\t\t"%d"\n'
            '\t\t"tall"\t\t\t\t\t"%d"\n\t\t"visible"\t\t\t\t"1"\n\t\t"enabled"\t\t\t\t"1"\n\t\t"paintbackground"\t\t"1"\n'
            '\t\t"paintborder"\t\t\t"1"\n\t}\n' % (wide, tall))

def flyouts():
    """LocalCoopFlyout.res (modes + Mutations row) and LocalCoopMutationsFlyout.res (two columns of 7)."""
    rows = [(n, l, '#%s;l4d2_4p_lobby %s' % (PRE, m)) for n, l, m in MODES] + [('BtnLcMutations', 'Mutations', 'FlmLocalCoopMutations')]
    names = [r[0] for r in rows]
    fly = '"Resource/UI/LocalCoopFlyout.res"\n{\n' + background(180, 20 * len(rows) + 5) + ''.join(
        button(n, l, c, 0, 20 * i, names[i - 1], names[(i + 1) % len(rows)]) for i, (n, l, c) in enumerate(rows)) + '}\n'
    half = (len(MUTATIONS) + 1) // 2; mut = []
    for i, m in enumerate(MUTATIONS):
        col, row = divmod(i, half); colm = MUTATIONS[col * half:(col + 1) * half]
        mut.append(button('BtnLc_' + m, '#L4D360UI_Mode_' + m, '#%s;l4d2_4p_lobby %s' % (PRE, m), 150 * col, 20 * row,
                          'BtnLc_' + colm[row - 1], 'BtnLc_' + colm[(row + 1) % len(colm)]))
    mutf = '"Resource/UI/LocalCoopMutationsFlyout.res"\n{\n' + background(305, 20 * half + 5) + ''.join(mut) + '}\n'
    return fly, mutf

def flyout_decl(name, res):
    return ('\t"%s"\n\t{\n\t\t"ControlName"\t\t\t"FlyoutMenu"\n\t\t"fieldName"\t\t\t\t"%s"\n\t\t"visible"\t\t\t\t"0"\n'
            '\t\t"wide"\t\t\t\t\t"0"\n\t\t"tall"\t\t\t\t\t"0"\n\t\t"zpos"\t\t\t\t\t"5"\n'
            '\t\t"InitialFocus"\t\t\t"BtnLcCampaign"\n\t\t"ResourceFile"\t\t\t"%s"\n\t}\n' % (name, name, res))

# 2026-12-07 (user screenshot): with a view beside it (4 players, top row of 3) the strip sat on the view's own health
# panel once idle local players filled it. H_HUDCOND now also gives if_split_screen_qtop / _qbottom for such views; there
# the strip goes above the own-health panel (own content tops out near r60, strip is about 56 units tall).
# Teammate strip per split view (main session's H_HUDCOND gives each view if_split_screen_top/_bottom/_left/_right with
# 2+ views; docs/phase2n-splitscreen-layout.md). Full-screen proportional units (480 tall), raised ~12 units vs stock r73, then lowered 20 units because the 0.75 panels end 20 units higher (bottom 79 -> 59). Single view uses the split-bottom value r65 too: r53 clipped the names at the screen bottom (port_run1).
HUD = 'scripts/hudlayout.res'
TEAM_BLOCK = '''	CHudTeamDisplay
	{
		"fieldName" "CHudTeamDisplay"
		"visible" "1"
		"enabled" "1"
		"usetitlesafe"	"1"
		"xpos"		"5"
		"ypos"		"r65"
		"wide"		"f0"
		"tall"		"100"
		"if_split_screen_top"		{ "ypos" "c-65" }
		"if_split_screen_bottom"	{ "ypos" "r65" }
		"if_split_screen_left"		{ "xpos" "5"  "wide" "300" }
		"if_split_screen_right"		{ "xpos" "c5" "wide" "300" }
		"if_split_screen_qtop"		{ "ypos" "c-112" }
		"if_split_screen_qbottom"	{ "ypos" "r112" }
	}'''

# Kill feed ("X killed a Smoker"): stock HudDeathNotice covers the full screen (xpos 0 ypos 0, wide f0 tall 480). HUD
# elements are laid out in full-screen units and clipped to each view (docs/phase2n), so every view drew its feed at the
# top-right of the whole screen. Per view (H_HUDCOND conditions, 2+ views): top/bottom half, and for a left view a panel
# whose right edge is the screen centre (c-426 + 426, independent of aspect). Right views keep the full-width right edge.
DEATH_SPLIT = ('\t\t"if_split_screen_top"\t\t{ "ypos" "0" "tall" "240" }\n'
               '\t\t"if_split_screen_bottom"\t{ "ypos" "c0" "tall" "240" }\n'
               '\t\t"if_split_screen_left"\t\t{ "xpos" "c-426" "wide" "426" }\n')

def patch_hud(text):
    """Replace the one CHudTeamDisplay block of the stock hudlayout.res, add per-view HudDeathNotice (keeps CRLF)."""
    m = re.search(r'\tCHudTeamDisplay\r\n\t\{.*?\r\n\t\}', text, re.S)
    assert m and text.count('CHudTeamDisplay') == 2, 'stock hudlayout.res changed'
    text = text[:m.start()] + TEAM_BLOCK.replace('\n', '\r\n') + text[m.end():]
    m = re.search(r'\tHudDeathNotice\r\n\t\{[^}]*?"TextFont"\s+"Default"\r\n', text)
    assert m and text.count('HudDeathNotice') == 2, 'stock HudDeathNotice changed'
    return text[:m.end()] + DEATH_SPLIT.replace('\n', '\r\n') + text[m.end():]

# Teammate health panels (other survivors and bots, bottom strip) 25 % smaller: every plain number of xpos/ypos/wide/tall
# times 0.75 in the panel layouts and in the 4-slot team display. Fonts keep their size. Sources: stock VPKs, read-only.
TEAM_RES = [('update', 'resource/ui/hud/teammatepanel.res'), ('update', 'resource/ui/hud/teammatepanel_incap.res'),
            ('left4dead2', 'resource/ui/hud/teamdisplayhud.res')]
TEAM_SCALE = 0.75

def scale_res(text):
    """Scale numeric xpos/ypos/wide/tall values; commented-out lines and r/c/f values are left alone. Text labels keep
    their height: the font does not scale, so a shorter label would clip the name."""
    out = []; label = False
    for line in text.split('\n'):
        if '"ControlName"' in line and not line.lstrip().startswith('//'):
            label = '"Label"' in line
        if not line.lstrip().startswith('//'):
            keys = 'xpos|ypos|wide' if label else 'xpos|ypos|wide|tall'
            line = re.sub(r'("(?:%s)"\s+)"(-?\d+)"' % keys,
                          lambda m: '%s"%d"' % (m.group(1), round(int(m.group(2)) * TEAM_SCALE)), line)
        out.append(line)
    return '\n'.join(out)

# Vote prompt (run p4_vote2, user report "press UNBOUND for yes"): the PC vote panel prints the key bound to
# "Vote Yes" / "Vote No". Only F1/F2 are bound, so with a pad active it shows UNBOUND, although CHudVote::KeyInput
# (client 0x102daa00) already takes pad START (0x79, Steam Input 0x14d) as Yes and BACK (0x78, 0x14c) as No. The two
# stock PC labels are shrunk to nothing and two fixed labels take their place.
# shortcut: fixed labels stay visible after the player has voted (the stock ones hide), patch the lookup if that annoys.
VOTE = 'resource/ui/hud/votehud.res'
VOTE_TEXT = {'Yes': 'START or F1 = vote YES', 'No': 'BACK or F2 = vote NO'}

def patch_vote(text):
    """Stock votehud.res -> PC key labels hidden, fixed pad + keyboard labels added (keeps CRLF)."""
    for k in ('Yes', 'No'):
        m = re.search(r'\t\t"%sPCLabel"\t\[\$WIN32\]\r\n\t\t\{.*?\r\n\t\t\}\r\n' % k, text, re.S)
        assert m and text.count('"%sPCLabel"' % k) == 2, 'stock votehud.res changed'
        old = m.group(0)
        assert old.count('"wide"') == 2 and '"labelText"\t\t"#L4D_vote_%s_pc_instruction"' % k.lower() in old
        fixed = (old.replace('"%sPCLabel"' % k, '"Lc%sLabel"' % k)
                 .replace('"#L4D_vote_%s_pc_instruction"' % k.lower(), '"%s"' % VOTE_TEXT[k]))
        hidden = re.sub(r'("wide"\t+)"\d+"', r'\1"0"', old)
        text = text[:m.start()] + hidden + fixed + text[m.end():]
    return text

def sub(text, pat, repl):
    out, n = re.subn(pat, repl, text)
    assert n == 1, 'stock campaignflyout.res changed: %r matched %d times' % (pat, n)
    return out

def build_files(menu, players, hud, team=None, vote=None):
    """menu, hud = stock mainmenu.res / hudlayout.res text -> {vpk path: text}"""
    # Main menu: Local Co-op is the FIRST card of the mode carousel (GameModes control BtnGameModes), console style: big
    # picture, the title under it opens the mode flyout. Art = the stock X360 split-screen card vgui/menu_mode_offline_coop
    # (in the PC VPK; stock entry exists only under [$X360SPLITSCREEN]). The rest of the main menu stays stock.
    card = ('\t\t"mode"\n\t\t{\n\t\t\t"id"\t\t\t\t"BtnLocalCoop"\n\t\t\t"name"\t\t\t\t"LOCAL CO-OP"\n'
            '\t\t\t"image"\t\t\t\t"vgui/menu_mode_offline_coop"\n\t\t\t"command"\t\t\t"FlmLocalCoopFlyout"\n'
            '\t\t\t"menutitle"\t\t\t"Local Co-op"\n\t\t\t"menuhint"\t\t\t"Split screen on this PC, 2 to 4 players"\n'
            '\t\t}\n\n').replace('\n', '\r\n')                   # stock file is CRLF
    i = menu.index('\t\t"mode" [!$X360GUEST]\r\n\t\t{\r\n\t\t\t"id"\t\t\t\t"BtnCoOp"')   # first stock card
    menu = menu[:i] + card + menu[i:]
    # hidden anchor: a click inside a flyout opens the next flyout only via a direct main-menu child with that command
    anchor = button('BtnLcMutationsAnchor', '', 'FlmLocalCoopMutations', 100, 255, 'BtnGameModes', 'BtnGameModes')
    anchor = anchor.replace('"visible"\t\t\t\t"1"', '"visible"\t\t\t\t"0"').replace('"enabled"\t\t\t\t"1"', '"enabled"\t\t\t\t"0"')
    decl = flyout_decl('FlmLocalCoopFlyout', 'resource/UI/L4D360UI/LocalCoopFlyout.res') + flyout_decl(
        'FlmLocalCoopMutations', 'resource/UI/L4D360UI/LocalCoopMutationsFlyout.res').replace('BtnLcCampaign', 'BtnLc_' + MUTATIONS[0])
    cut = menu.rstrip().rfind('}')
    fly, mutf = flyouts()
    # Top-right notice against resellers: the mod is free.
    notice = ('\t"LblLcFreeNotice"\n\t{\n\t\t"ControlName"\t\t\t"Label"\n\t\t"fieldName"\t\t\t\t"LblLcFreeNotice"\n'
              '\t\t"xpos"\t\t\t\t\t"r410"\n\t\t"ypos"\t\t\t\t\t"12"\n\t\t"wide"\t\t\t\t\t"400"\n'
              '\t\t"tall"\t\t\t\t\t"16"\n\t\t"visible"\t\t\t\t"1"\n\t\t"enabled"\t\t\t\t"1"\n'
              '\t\t"textAlignment"\t\t\t"east"\n\t\t"Font"\t\t\t\t\t"DefaultMedium"\n'
              '\t\t"fgcolor_override"\t\t"224 57 62 255"\n\t\t"noshortcutsyntax"\t\t"1"\n'
              '\t\t"labelText"\t\t\t\t"Local Co-op is FREE"\n\t}\n')
    return {
        RES: menu[:cut] + (anchor + decl + notice).replace('\n', '\r\n') + '}\r\n',   # stock file is CRLF
        FLY: fly, MUT: mutf,
        'modes/localcoop.txt': MODE % ('\t\tsv_rcon_banpenalty %d\n' % players if players else ''),
        HUD: patch_hud(hud),
        **({VOTE: patch_vote(vote)} if vote else {}),
        **{path: scale_res(t) for path, t in (team or {}).items()},
        'addoninfo.txt': ('"AddonInfo"\n{\n\t"addontitle"\t"L4D2 4P local co-op menu"\n\t"addonversion"\t"0.7"\n'
                          '\t"addonDescription"\t"Adds a LOCAL CO-OP card (split screen, 2 to 4 players) to the main menu carousel."\n}\n'),
    }

def vpk1(files):
    """Single-file VPK v1: all data embedded after the tree (archive index 0x7fff)."""
    tree = b''; data = b''; by = {}
    for path, blob in files.items():
        d, f = path.rsplit('/', 1) if '/' in path else (' ', path)   # ' ' = VPK root
        name, ext = f.rsplit('.', 1)
        by.setdefault(ext, {}).setdefault(d, []).append((name, blob))
    for ext, dirs in by.items():
        tree += ext.encode() + b'\0'
        for d, items in dirs.items():
            tree += d.encode() + b'\0'
            for name, blob in items:
                tree += name.encode() + b'\0' + struct.pack('<IHHIIH', zlib.crc32(blob), 0, 0x7fff, len(data), len(blob), 0xffff)
                data += blob
            tree += b'\0'
        tree += b'\0'
    tree += b'\0'
    return struct.pack('<III', 0x55aa1234, 1, len(tree)) + tree + data

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--players', type=int, choices=[0, 2, 3, 4], default=0,
                    help='fixed player count in the mode file; 0 (default) = none, the runtime lobby sets the count')
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as t:
        f = os.path.join(t, 'stock.res')
        assert vpkls.extract(TESTBED + '/update/pak01_dir.vpk', RES, f), 'stock mainmenu.res not found'
        camp = open(f, 'rb').read().decode('latin1')
        assert vpkls.extract(TESTBED + '/update/pak01_dir.vpk', HUD, f), 'stock hudlayout.res not found'
        hud = open(f, 'rb').read().decode('latin1')
        team = {}
        for pak, path in TEAM_RES:
            assert vpkls.extract('%s/%s/pak01_dir.vpk' % (TESTBED, pak), path, f), 'stock %s not found' % path
            team[path] = open(f, 'rb').read().decode('latin1')
        assert vpkls.extract(TESTBED + '/update/pak01_dir.vpk', VOTE, f), 'stock votehud.res not found'
        vote = open(f, 'rb').read().decode('latin1')
    files = {k: v.encode('latin1') for k, v in build_files(camp, a.players, hud, team, vote).items()}
    blob = vpk1(files)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    open(OUT, 'wb').write(blob)
    # self-check: read the tree back with the project's reader and compare every file
    tree_len = struct.unpack_from('<I', blob, 8)[0]; seen = {}
    for p, arc, off, ln, pd in vpkls.entries(OUT):
        assert arc == 0x7fff and not pd
        seen[p[2:] if p.startswith(' /') else p] = blob[12 + tree_len + off: 12 + tree_len + off + ln]
    assert seen == files, 'VPK round trip failed'
    for k, v in files.items():
        s = v.decode('latin1'); assert s.count('{') == s.count('}') and s.count('"') % 2 == 0, k
    c = files[RES].decode('latin1'); fl = files[FLY].decode('latin1') + files[MUT].decode('latin1')
    assert (b'sv_rcon_banpenalty' in files['modes/localcoop.txt']) == bool(a.players)
    assert fl.count('l4d2_4p_lobby ') == len(MODES) + len(MUTATIONS) and c.count('"FlmLocalCoopFlyout"') == 3   # decl block, fieldName, card command
    assert c.index('"BtnLocalCoop"') < c.index('"BtnCoOp"') and c.count('"mode"') == STOCK_MODE_COUNT + 1, 'card not first'
    names = set(re.findall(r'"fieldName"\s+"(\w+)"', c + fl))
    for nav in re.findall(r'"nav(?:Up|Down)"\s+"(\w+)"', c + fl):
        assert nav in names, 'nav target %s missing' % nav
    h = files[HUD].decode('latin1'); hs = hud
    team_old = re.search(r'\tCHudTeamDisplay\r\n\t\{.*?\r\n\t\}', hs, re.S).group()
    assert h.count('if_split_screen_bottom') == 2 and len(h) - len(hs) == (len(TEAM_BLOCK.replace('\n', '\r\n')) - len(team_old)
        + len(DEATH_SPLIT.replace('\n', '\r\n')))      # only the team block and the kill-feed conditions differ
    for path, t in team.items():                       # same text except the scaled numbers
        o = files[path].decode('latin1'); strip = lambda x: re.sub(r'"-?\d+"', '""', x)
        assert strip(o) == strip(t) and o != t, path
    assert re.search(r'"TeamPlayer2".*?"xpos"\s+"%d"' % round(138 * TEAM_SCALE), files[TEAM_RES[2][1]].decode('latin1'), re.S)   # stock 138
    assert fl.count('name2 Player 2;name3 Player 3;name4 Player 4;l4d2_4p_lobby ') == len(MODES) + len(MUTATIONS)
    print('OK %s  %d bytes, %d files, %d players' % (os.path.normpath(OUT), len(blob), len(files), a.players))

if __name__ == '__main__':
    main()
