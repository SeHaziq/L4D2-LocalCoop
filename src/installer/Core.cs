// L4D2 Local Co-op setup: install / repair / uninstall logic (no UI). C# 5 (built by the .NET Framework csc.exe).
// Per-user: files in %LOCALAPPDATA%\L4D2LocalCoop, uninstall entry in HKCU. The game folder gets nothing at install;
// the launcher puts the menu VPK into left4dead2\addons only while a Local Co-op session runs.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace L4D2LocalCoop
{
    public enum GameState { NotFound, Unsupported, Supported }

    public class GameCheck
    {
        public GameState State;
        public string Detail;
    }

    public static class Core
    {
        public const string AppName = "L4D2 Local Co-op";
        public const string Version = "0.7.0";
        public const string ProjectUrl = "https://github.com/SeHaziq/L4D2-Local-Coop-Native";
        public const string Publisher = "L4D2 Local Co-op";
        const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\L4D2LocalCoop";
        const string SettingsKey = @"Software\L4D2LocalCoop";
        // embedded payload resource name -> file name in the install folder
        static readonly string[] Payload = { "L4D2LocalCoop.exe", "l4d2_4p.dll", "patch_spec_p4.txt", "l4d2_4p_menu.vpk", "supported.txt" };

        public static string Root
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "L4D2LocalCoop"); }
        }
        public static string SetupPath { get { return Path.Combine(Root, "Setup.exe"); } }
        public static string LauncherPath { get { return Path.Combine(Root, "L4D2LocalCoop.exe"); } }
        static string DesktopLink { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), AppName + ".lnk"); } }
        static string MenuDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), AppName); } }

        // ------------------------------------------------------------------ state
        public static bool IsInstalled
        {
            get
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(UninstallKey))
                    return k != null && File.Exists(LauncherPath);
            }
        }
        public static string InstalledVersion { get { return Setting(UninstallKey, "DisplayVersion"); } }
        public static string SavedGamePath { get { return Setting(SettingsKey, "GamePath"); } }
        public static bool SavedFlag(string name, bool dflt)
        {
            string v = Setting(SettingsKey, name);
            return v == null ? dflt : v == "1";
        }
        static string Setting(string key, string name)
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(key))
                return k == null ? null : k.GetValue(name) as string;
        }

        // ------------------------------------------------------------------ game detection
        // Steam install from the registry, then every library in steamapps\libraryfolders.vdf.
        public static string DetectGame()
        {
            List<string> steams = new List<string>();
            string s = RegValue(Registry.CurrentUser, @"Software\Valve\Steam", "SteamPath");
            if (s != null) steams.Add(s.Replace('/', '\\'));
            s = RegValue(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath");
            if (s != null) steams.Add(s);
            foreach (string steam in steams)
            {
                List<string> libs = new List<string> { steam };
                string vdf = Path.Combine(steam, @"steamapps\libraryfolders.vdf");
                try
                {
                    if (File.Exists(vdf))
                        foreach (Match m in Regex.Matches(File.ReadAllText(vdf), "\"path\"\\s+\"([^\"]+)\""))
                            libs.Add(m.Groups[1].Value.Replace(@"\\", @"\"));   // vdf escapes backslashes
                }
                catch (IOException) { }
                foreach (string lib in libs)
                {
                    string g = Path.Combine(lib, @"steamapps\common\Left 4 Dead 2");
                    if (File.Exists(Path.Combine(g, "left4dead2.exe"))) return g;
                }
            }
            return null;
        }
        static string RegValue(RegistryKey hive, string key, string name)
        {
            try { using (RegistryKey k = hive.OpenSubKey(key)) return k == null ? null : k.GetValue(name) as string; }
            catch (Exception) { return null; }
        }

        // The game build must match supported.txt (sha256 of engine/client/server); the runtime is built for that build.
        public static GameCheck CheckGame(string dir)
        {
            GameCheck c = new GameCheck();
            if (string.IsNullOrEmpty(dir) || !File.Exists(Path.Combine(dir, "left4dead2.exe")))
            {
                c.State = GameState.NotFound; c.Detail = "left4dead2.exe not found in this folder"; return c;
            }
            foreach (string line in ReadResourceText("supported.txt").Split('\n'))
            {
                string l = line.Trim();
                if (l.Length < 66) continue;
                string want = l.Substring(0, 64), rel = l.Substring(65);
                string f = Path.Combine(dir, rel.Replace('/', '\\'));
                if (!File.Exists(f) || Sha256(f) != want)
                {
                    c.State = GameState.Unsupported; c.Detail = rel; return c;
                }
            }
            c.State = GameState.Supported; c.Detail = "";
            return c;
        }
        static string Sha256(string path)
        {
            using (SHA256 h = SHA256.Create())
            using (FileStream f = File.OpenRead(path))
            {
                StringBuilder sb = new StringBuilder();
                foreach (byte b in h.ComputeHash(f)) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        // ------------------------------------------------------------------ install / repair
        public static void Install(string gameDir, bool desktop, bool startMenu, Action<string> log)
        {
            CheckClosed();
            GameCheck gc = CheckGame(gameDir);
            if (gc.State != GameState.Supported) throw new InvalidOperationException("Game folder: " + gc.Detail);
            log("Creating " + Root);
            Directory.CreateDirectory(Root);
            foreach (string name in Payload)
            {
                log("Writing " + name);
                using (Stream src = Resource(name))
                using (FileStream dst = File.Create(Path.Combine(Root, name)))
                    src.CopyTo(dst);
            }
            File.WriteAllText(Path.Combine(Root, "launcher.cfg"), "game=" + gameDir + "\r\n", new UTF8Encoding(false));
            string self = Assembly.GetExecutingAssembly().Location;
            if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(SetupPath), StringComparison.OrdinalIgnoreCase))
            {
                log("Copying setup (used for repair and uninstall)");
                File.Copy(self, SetupPath, true);
            }
            log("Shortcuts");
            string icon = MakeIcon(gameDir, log) ?? LauncherPath + ",0";
            RemoveShortcuts();
            if (desktop) Shortcut(DesktopLink, LauncherPath, "", "Start Left 4 Dead 2 with split screen for 2-4 players", icon);
            if (startMenu)
            {
                Directory.CreateDirectory(MenuDir);
                Shortcut(Path.Combine(MenuDir, AppName + ".lnk"), LauncherPath, "", "Start Left 4 Dead 2 with split screen for 2-4 players", icon);
                Shortcut(Path.Combine(MenuDir, "Setup " + AppName + ".lnk"), SetupPath, "", "Repair or uninstall " + AppName, SetupPath + ",0");
            }
            log("Registering in Installed apps");
            using (RegistryKey k = Registry.CurrentUser.CreateSubKey(UninstallKey))
            {
                k.SetValue("DisplayName", AppName);
                k.SetValue("DisplayVersion", Version);
                k.SetValue("URLInfoAbout", ProjectUrl);
                k.SetValue("Publisher", Publisher);
                k.SetValue("DisplayIcon", icon);
                k.SetValue("InstallLocation", Root);
                k.SetValue("UninstallString", "\"" + SetupPath + "\" /uninstall");
                k.SetValue("QuietUninstallString", "\"" + SetupPath + "\" /uninstall /quiet");
                k.SetValue("ModifyPath", "\"" + SetupPath + "\"");
                k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                k.SetValue("EstimatedSize", (int)(FolderSize(Root) / 1024), RegistryValueKind.DWord);
                k.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
            }
            using (RegistryKey k = Registry.CurrentUser.CreateSubKey(SettingsKey))
            {
                k.SetValue("GamePath", gameDir);
                k.SetValue("Desktop", desktop ? "1" : "0");
                k.SetValue("StartMenu", startMenu ? "1" : "0");
            }
            log("Done");
        }

        // ------------------------------------------------------------------ uninstall
        // Returns true when the folder still has to be removed after this process exits (setup runs from inside it).
        public static bool Uninstall(Action<string> log)
        {
            CheckClosed();
            string game = SavedGamePath;
            if (!string.IsNullOrEmpty(game))
            {
                // only the launcher's own copy (it leaves a marker file); a copy without marker is not ours
                string vpk = Path.Combine(game, @"left4dead2\addons\l4d2_4p_menu.vpk");
                if (File.Exists(vpk + ".launcher"))
                {
                    log("Removing leftover menu addon from the game folder");
                    File.Delete(vpk); File.Delete(vpk + ".launcher");
                }
            }
            log("Removing shortcuts");
            RemoveShortcuts();
            log("Removing registry entries");
            Registry.CurrentUser.DeleteSubKeyTree(UninstallKey, false);
            Registry.CurrentUser.DeleteSubKeyTree(SettingsKey, false);
            log("Removing " + Root);
            string self = Path.GetFullPath(Assembly.GetExecutingAssembly().Location);
            bool inside = self.StartsWith(Path.GetFullPath(Root) + "\\", StringComparison.OrdinalIgnoreCase);
            if (Directory.Exists(Root))
            {
                // A file still in use (our own Setup.exe, also when the same folder shows under another path, e.g. a
                // packaged app's redirected AppData) is left for the delayed delete after this process exits.
                foreach (string f in Directory.GetFiles(Root, "*", SearchOption.AllDirectories))
                {
                    if (string.Equals(Path.GetFullPath(f), self, StringComparison.OrdinalIgnoreCase)) continue;
                    try { File.Delete(f); }
                    catch (UnauthorizedAccessException) { inside = true; }
                    catch (IOException) { inside = true; }
                }
                if (!inside)
                {
                    try { Directory.Delete(Root, true); }
                    catch (UnauthorizedAccessException) { inside = true; }
                    catch (IOException) { inside = true; }
                }
            }
            log("Done");
            return inside;
        }

        // Called on exit when setup ran from the install folder: a detached cmd removes the folder once we are gone.
        public static void ScheduleRootDelete()
        {
            ProcessStartInfo p = new ProcessStartInfo("cmd.exe",
                "/c ping 127.0.0.1 -n 3 > nul & rmdir /s /q \"" + Root + "\"");
            p.CreateNoWindow = true; p.UseShellExecute = false; p.WorkingDirectory = Path.GetTempPath();
            Process.Start(p);
        }

        public static void Launch()
        {
            ProcessStartInfo p = new ProcessStartInfo(LauncherPath);
            p.WorkingDirectory = Root; p.UseShellExecute = false;
            Process.Start(p);
        }

        // ------------------------------------------------------------------ helpers
        static void CheckClosed()
        {
            if (Process.GetProcessesByName("left4dead2").Length > 0)
                throw new InvalidOperationException("Close Left 4 Dead 2 first.");
            if (Process.GetProcessesByName("L4D2LocalCoop").Length > 0)
                throw new InvalidOperationException("Local Co-op is running. Close the game first.");
        }
        static void RemoveShortcuts()
        {
            if (File.Exists(DesktopLink)) File.Delete(DesktopLink);
            if (Directory.Exists(MenuDir)) Directory.Delete(MenuDir, true);
        }
        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern uint PrivateExtractIcons(string file, int index, int cx, int cy, IntPtr[] icons, uint[] ids, uint n, uint flags);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool DestroyIcon(IntPtr h);

        // Shortcut icon: the player's own left4dead2.exe icon with a CO-OP label, built here on their PC (no Valve art
        // ships with the mod). Written as a PNG-framed .ico next to the launcher. Null if the game icon can't be read.
        static string MakeIcon(string gameDir, Action<string> log)
        {
            try
            {
                IntPtr[] h = new IntPtr[1]; uint[] id = new uint[1];
                if (PrivateExtractIcons(Path.Combine(gameDir, "left4dead2.exe"), 0, 256, 256, h, id, 1, 0) != 1 || h[0] == IntPtr.Zero) return null;
                System.Drawing.Bitmap art;
                using (System.Drawing.Icon gi = System.Drawing.Icon.FromHandle(h[0])) art = gi.ToBitmap();
                DestroyIcon(h[0]);
                using (System.Drawing.Bitmap big = new System.Drawing.Bitmap(256, 256, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
                {
                    using (System.Drawing.Graphics g = System.Drawing.Graphics.FromImage(big))
                    {
                        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                        g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                        g.DrawImage(art, 0, 0, 256, 256);
                        using (System.Drawing.Drawing2D.GraphicsPath p = new System.Drawing.Drawing2D.GraphicsPath())
                        {
                            System.Drawing.RectangleF r = new System.Drawing.RectangleF(16, 172, 224, 72); float c = 18;
                            p.AddArc(r.X, r.Y, c, c, 180, 90); p.AddArc(r.Right - c, r.Y, c, c, 270, 90);
                            p.AddArc(r.Right - c, r.Bottom - c, c, c, 0, 90); p.AddArc(r.X, r.Bottom - c, c, c, 90, 90); p.CloseFigure();
                            using (System.Drawing.SolidBrush red = new System.Drawing.SolidBrush(System.Drawing.Color.FromArgb(224, 57, 62))) g.FillPath(red, p);
                            using (System.Drawing.Font f = new System.Drawing.Font("Segoe UI", 44, System.Drawing.FontStyle.Bold, System.Drawing.GraphicsUnit.Pixel))
                            using (System.Drawing.StringFormat sf = new System.Drawing.StringFormat { Alignment = System.Drawing.StringAlignment.Center, LineAlignment = System.Drawing.StringAlignment.Center })
                                g.DrawString("CO-OP", f, System.Drawing.Brushes.White, r, sf);
                        }
                    }
                    art.Dispose();
                    int[] sizes = { 256, 48, 32, 16 };
                    List<byte[]> pngs = new List<byte[]>();
                    foreach (int s in sizes)
                        using (System.Drawing.Bitmap b = new System.Drawing.Bitmap(s, s, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
                        using (MemoryStream ms = new MemoryStream())
                        {
                            using (System.Drawing.Graphics g = System.Drawing.Graphics.FromImage(b))
                            {
                                g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                                g.DrawImage(big, 0, 0, s, s);
                            }
                            b.Save(ms, System.Drawing.Imaging.ImageFormat.Png); pngs.Add(ms.ToArray());
                        }
                    string path = Path.Combine(Root, "LocalCoop.ico");
                    using (BinaryWriter w = new BinaryWriter(File.Create(path)))
                    {
                        w.Write((short)0); w.Write((short)1); w.Write((short)sizes.Length);
                        int off = 6 + 16 * sizes.Length;
                        for (int i = 0; i < sizes.Length; i++)
                        {
                            w.Write((byte)(sizes[i] & 0xff)); w.Write((byte)(sizes[i] & 0xff)); w.Write((byte)0); w.Write((byte)0);
                            w.Write((short)1); w.Write((short)32); w.Write(pngs[i].Length); w.Write(off); off += pngs[i].Length;
                        }
                        foreach (byte[] png in pngs) w.Write(png);
                    }
                    log("Shortcut icon: " + path);
                    return path + ",0";
                }
            }
            catch (Exception ex) { log("Shortcut icon skipped: " + ex.Message); return null; }
        }

        static void Shortcut(string lnk, string target, string args, string desc, string icon)
        {
            Type t = Type.GetTypeFromProgID("WScript.Shell");
            object shell = Activator.CreateInstance(t);
            object sc = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnk });
            Type st = sc.GetType();
            st.InvokeMember("TargetPath", BindingFlags.SetProperty, null, sc, new object[] { target });
            st.InvokeMember("Arguments", BindingFlags.SetProperty, null, sc, new object[] { args });
            st.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, sc, new object[] { Path.GetDirectoryName(target) });
            st.InvokeMember("Description", BindingFlags.SetProperty, null, sc, new object[] { desc });
            st.InvokeMember("IconLocation", BindingFlags.SetProperty, null, sc, new object[] { icon });
            st.InvokeMember("Save", BindingFlags.InvokeMethod, null, sc, null);
        }
        static long FolderSize(string d)
        {
            long n = 0;
            foreach (string f in Directory.GetFiles(d)) n += new FileInfo(f).Length;
            return n;
        }
        static Stream Resource(string name)
        {
            Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
            if (s == null) throw new InvalidOperationException("Setup is damaged: " + name + " missing.");
            return s;
        }
        static string ReadResourceText(string name)
        {
            using (StreamReader r = new StreamReader(Resource(name))) return r.ReadToEnd();
        }
    }
}
