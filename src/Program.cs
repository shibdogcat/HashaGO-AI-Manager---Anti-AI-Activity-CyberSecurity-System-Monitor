using System;
using System.Linq;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using System.Collections.Generic;
using System.Diagnostics;

namespace HashaGoAiManager
{
    static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        static int Main(string[] args)
        {
            if (args != null && args.Length > 0)
            {
                if (args[0].Equals("--self-test", StringComparison.OrdinalIgnoreCase) ||
                    args[0].Equals("--selftest", StringComparison.OrdinalIgnoreCase))
                {
                    AttachConsoleForCli();
                    return SelfTests.RunAll();
                }

                if (args[0].Equals("--elevated-action", StringComparison.OrdinalIgnoreCase) && args.Length >= 2)
                {
                                    // Hjälparen får aldrig bli hängande.
                var dog = Watchdog.Start(LockdownEnforcer.ElevatedWatchdogMs, () => { SafeProcess.KillAllRunning(); Environment.Exit(3); });
                int code = 2;
                try
                {
                var sigs = new SignatureDb();
                string baseDir = GetAppDataDir();
                    sigs.LoadExternalToml(Path.Combine(baseDir, "signatures.toml"));
                    string act = args[1].ToLowerInvariant();
                    if (act == "block-all")
                    {
                        bool blockDoh = args.Any(a => a.Equals("--block-doh", StringComparison.OrdinalIgnoreCase));
                        bool blockAiIps = !args.Any(a => a.Equals("--no-ai-ips", StringComparison.OrdinalIgnoreCase));
                        List<string> programs = null;
                        for (int i = 2; i < args.Length - 1; i++)
                        {
                            if (args[i].Equals("--programs", StringComparison.OrdinalIgnoreCase))
                                programs = LockdownEnforcer.ReadProgramListFile(args[i + 1]);
                        }
                        bool h = LockdownEnforcer.ApplyHostsLockdown(sigs.CloudAiBlockHosts);
                    var fwRes = LockdownEnforcer.ApplyFirewallLockdown(sigs, programs, blockDoh, blockAiIps);
                    code = (fwRes.FirewallApplied || h) ? 0 : 2;
                    }
                    if (act == "unblock-all")
                {
                    bool h = LockdownEnforcer.RemoveHostsLockdown();
                    bool fw = LockdownEnforcer.RemoveFirewallLockdown();
                    code = (h && fw) ? 0 : 2;
                }
                }
                catch { code = 2; }
                GC.KeepAlive(dog);
                Environment.Exit(code);
                return code;
                }
            }

            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // v2.1.1: single-instance guard. A second UI launch restores/foregrounds the
            // already running window instead of starting a duplicate instance.
            bool createdNew = false;
            Mutex mutex = null;
            try
            {
                mutex = new Mutex(true, @"Local\HashaGO-AI-Manager-SingleInstance", out createdNew);
            }
            catch (AbandonedMutexException) { createdNew = true; }
            catch { createdNew = true; }

            if (!createdNew || FindExistingMainWindow() != IntPtr.Zero)
            {
                ActivateExistingInstance();
                if (mutex != null && createdNew) { try { mutex.ReleaseMutex(); } catch { } }
                return 0;
            }
            try
            {
                Application.Run(new MainForm(GetAppDataDir()));
            }
            finally
            {
                if (mutex != null)
                {
                    try { mutex.ReleaseMutex(); } catch { }
                    mutex.Close();
                }
            }
            return 0;
        }

        public const string SingleInstanceMutexName = @"Local\HashaGO-AI-Manager-SingleInstance";

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder sb, int max);
        [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hWnd, int cmd);
        [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
        [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hWnd);
        [DllImport("kernel32.dll")] private static extern bool AttachConsole(int pid);

        private static void AttachConsoleForCli()
        {
            try { AttachConsole(-1); } catch { }
        }

        /// <summary>Finds the main window of an already running HashaGO-AI Manager and brings it to front.</summary>
        public static IntPtr FindExistingMainWindow()
        {
            int me = Process.GetCurrentProcess().Id;
            var pids = new HashSet<uint>();
            foreach (var p in Process.GetProcessesByName("hashago-ai-manager"))
            {
                try { if (p.Id != me) pids.Add((uint)p.Id); } catch { }
            }
            if (pids.Count == 0) return IntPtr.Zero;
            IntPtr found = IntPtr.Zero;
            try
            {
                EnumWindows(delegate(IntPtr h, IntPtr l)
                {
                    uint pid;
                    GetWindowThreadProcessId(h, out pid);
                    if (!pids.Contains(pid)) return true;
                    var sb = new System.Text.StringBuilder(256);
                    GetWindowText(h, sb, 256);
                    if (sb.ToString().StartsWith(AppMeta.Name, StringComparison.OrdinalIgnoreCase) || sb.ToString().StartsWith("HashaGO-AI Manager", StringComparison.OrdinalIgnoreCase))
                    {
                        found = h;
                        return false;
                    }
                    return true;
                }, IntPtr.Zero);
            }
            catch { }
            return found;
        }

        /// <summary>Catches instances of older versions that used a different mutex name.</summary>
        private static bool OtherInstanceProcessExists()
        {
            try
            {
                int me = Process.GetCurrentProcess().Id;
                int session = Process.GetCurrentProcess().SessionId;
                foreach (var p in Process.GetProcessesByName("hashago-ai-manager"))
                {
                    try { if (p.Id != me && p.SessionId == session) return true; } catch { }
                }
            }
            catch { }
            return false;
        }

        private static void ActivateExistingInstance()
        {
            IntPtr h = IntPtr.Zero;
            for (int i = 0; i < 20 && h == IntPtr.Zero; i++)
            {
                h = FindExistingMainWindow();
                if (h == IntPtr.Zero) Thread.Sleep(150);
            }
            if (h == IntPtr.Zero) return;
            try
            {
                ShowWindow(h, IsIconic(h) ? 9 : 5); // SW_RESTORE / SW_SHOW (also un-hides from tray)
                SetForegroundWindow(h);
            }
            catch { }
        }

        public static string GetAppDataDir()
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            if (File.Exists(Path.Combine(exeDir, "overrides.json")) || File.Exists(Path.Combine(exeDir, "signatures.toml")))
                return exeDir;
            string local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HashaGO-AI Manager");
            Directory.CreateDirectory(local);
            return local;
        }
    }
}
