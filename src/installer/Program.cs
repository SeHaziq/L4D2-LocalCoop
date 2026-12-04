// L4D2 Local Co-op setup entry point.
//   Setup.exe                         window (install, or launch / repair / uninstall when installed)
//   Setup.exe /uninstall              window on the uninstall confirmation (Installed apps -> Uninstall)
//   Setup.exe /install /gamepath <d> /quiet [/nodesktop] [/nostartmenu]     headless install (exit 0 ok, 1 error)
//   Setup.exe /uninstall /quiet       headless uninstall
using System;
using System.IO;

namespace L4D2LocalCoop
{
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            bool quiet = false, install = false, uninstall = false, desktop = true, menu = true; string game = null;
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                if (a == "/quiet") quiet = true;
                else if (a == "/install") install = true;
                else if (a == "/uninstall") uninstall = true;
                else if (a == "/nodesktop") desktop = false;
                else if (a == "/nostartmenu") menu = false;
                else if (a == "/gamepath" && i + 1 < args.Length) game = args[++i];
            }
            if (!quiet) { Ui.Run(uninstall); return 0; }
            // winexe has no console: quiet runs log to %TEMP%\L4D2LocalCoop-setup.log
            string logFile = Path.Combine(Path.GetTempPath(), "L4D2LocalCoop-setup.log");
            File.WriteAllText(logFile, "");
            Action<string> log = delegate(string s) { File.AppendAllText(logFile, s + "\r\n"); };
            try
            {
                if (install) Core.Install((game ?? Core.DetectGame() ?? "").TrimEnd('\\', '/'), desktop, menu, log);
                else if (uninstall) { if (Core.Uninstall(log)) Core.ScheduleRootDelete(); }
                else { log("nothing to do: /install or /uninstall"); return 1; }
                return 0;
            }
            catch (Exception ex) { log("ERROR: " + ex.Message); return 1; }
        }
    }
}
