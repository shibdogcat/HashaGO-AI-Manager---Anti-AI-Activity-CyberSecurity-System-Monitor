using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class CleanerTarget
    {
        public string Root = "";
        /// <summary>Trusted base directory. No folder between Base and Root may be a link.</summary>
        public string Base = "";
        public string[] Prefixes;   // null = every file
        public string Suffix;
        public bool Recursive = true;
        public int MinAgeHours;
    }

    public class CleanerCategory
    {
        public string Id = "", Name = "", Description = "";
        public bool DefaultOn = true, NeedsAdmin, IsDns, IsWindowsUpdate;
        public bool IsRecycleBin, IsBackgroundApps, IsMemory, IsDriveOpt, IsPowerPlan;
        public bool IsActionOnly
        {
            get { return IsDns || IsBackgroundApps || IsMemory || IsDriveOpt || IsPowerPlan; }
        }
        public List<CleanerTarget> Targets = new List<CleanerTarget>();
    }

    public class CleanerFile { public string Path; public long Size; public CleanerTarget Target; }

    public class RecycleBinStats
    {
        public long ItemCount;
        public long SizeBytes;
        public bool Ok = true;
        public string Error = "";
    }

    public class BgProcessInfo
    {
        public int Pid;
        public string Name = "";
        public int SessionId;
        public bool HasVisibleWindow;
        public string WindowTitle = "";
    }

    public class MemoryPurgeResult
    {
        public bool PrivilegeOk;
        public int ModifiedStatus;
        public int StandbyStatus;
        public string Error = "";
    }

    public class CommandResult
    {
        public int ExitCode;
        public string Output = "";
    }

    public class PowerPlanState
    {
        public string PreviousGuid = "";
        public string PreviousName = "";
        public string SavedUtc = "";
    }

    public class CpuProcessSample
    {
        public int Pid;
        public string Name = "";
        public double CpuPercent;
        public ProcessPriorityClass Priority;
        public bool IsProtected;
        public bool IsForeground;
        public bool CanLower { get { return !IsProtected && !IsForeground && Pid > 4; } }
    }

    public class CpuPriorityRecord
    {
        public int Pid { get; set; }
        public string Name { get; set; }
        public string OriginalPriority { get; set; }
    }

    public class CleanerItem
    {
        public CleanerCategory Category;
        public List<CleanerFile> Files = new List<CleanerFile>();
        public List<BgProcessInfo> BgProcesses = new List<BgProcessInfo>();
        public long Bytes;
        public int Count, Skipped;
        public bool Available = true, Done;
        public string Note = "";
    }

    public class CleanerReport
    {
        public bool DryRun;
        public List<CleanerItem> Items = new List<CleanerItem>();
        public List<string> LogLines = new List<string>();
        public long FreeRamBefore = -1, FreeRamAfter = -1;
        public long FreeDiskBefore = -1, FreeDiskAfter = -1;
        public string LogFilePath = "";
        public long Bytes { get { return Items.Sum(i => i.Bytes); } }
        public int Count { get { return Items.Sum(i => i.Count); } }
        public int Skipped { get { return Items.Sum(i => i.Skipped); } }
        public string Summary
        {
            get
            {
                string s = (DryRun ? "Preview: " + Count + " items can be removed (" + CleanerEngine.FormatSize(Bytes) + ")"
                                   : "Cleaned " + Count + " items, freed " + CleanerEngine.FormatSize(Bytes));
                s += ". " + Skipped + " locked or in-use files skipped.";
                var dns = Items.FirstOrDefault(i => i.Category.IsDns);
                if (dns != null && !DryRun) s += dns.Done ? " DNS cache flushed." : " DNS cache was not flushed.";
                if (FreeRamBefore >= 0 && FreeRamAfter >= 0)
                {
                    long dr = FreeRamAfter - FreeRamBefore;
                    s += " Free RAM: " + CleanerEngine.FormatSize(FreeRamBefore) + " -> " + CleanerEngine.FormatSize(FreeRamAfter) + " (" + (dr >= 0 ? "+" : "-") + CleanerEngine.FormatSize(Math.Abs(dr)) + ").";
                }
                if (FreeDiskBefore >= 0 && FreeDiskAfter >= 0)
                {
                    long dd = FreeDiskAfter - FreeDiskBefore;
                    s += " Free C:: " + CleanerEngine.FormatSize(FreeDiskBefore) + " -> " + CleanerEngine.FormatSize(FreeDiskAfter) + " (" + (dd >= 0 ? "+" : "-") + CleanerEngine.FormatSize(Math.Abs(dd)) + ").";
                }
                return s;
            }
        }
    }

    /// <summary>Native port of hashagocleaner. Only fixed temp, cache and opt-in maintenance actions are touched.</summary>
    public class CleanerEngine
    {
        public const string HighPerfGuid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
        public const string UltimatePerfGuid = "e9a42b02-d5df-448d-aa00-03f14749eb61";

        public static readonly string[] DefaultBackgroundApps = new[]
        {
            "ms-teams", "Teams", "msteams", "Widgets", "WidgetBoard",
            "PhoneExperienceHost", "YourPhone", "GameBar", "GameBarFTW",
            "XboxGameBarWidgets", "XboxGameBar", "Copilot", "copilotapp",
            "Microsoft.Copilot", "Cortana", "MicrosoftStartFeedProvider"
        };

        /// <summary>Hard-coded protected process names that are NEVER closed or deprioritized.</summary>
        public static readonly HashSet<string> ProtectedProcessNames = new HashSet<string>(new[]
        {
            "explorer", "StartMenu", "StartMenuExperienceHost", "ShellExperienceHost", "ShellHost",
            "SearchHost", "SearchIndexer", "SearchApp", "dwm", "csrss", "winlogon", "wininit",
            "services", "lsass", "smss", "svchost", "fontdrvhost", "sihost", "ctfmon",
            "RuntimeBroker", "taskhostw", "audiodg", "RtkAudUService64", "RtkBtManServ",
            "NahimicService", "nahimicNotifSys", "NVDisplay.Container", "atieclxx", "atiesrxx",
            "RadeonSoftware", "amdfendrsr", "MsMpEng", "NisSrv", "SecurityHealthService",
            "SecurityHealthSystray", "MpDefenderCoreService", "smartscreen",
            "DefenderAiPlatformHost", "DefenderSessionHelper", "hashago-ai-manager",
            "powershell", "pwsh", "conhost", "OpenConsole", "WindowsTerminal", "cmd",
            "System", "Idle", "Memory Compression", "Registry", "WidgetService",
            "chrome", "msedge", "msedgewebview2", "firefox", "brave", "vivaldi"
        }, StringComparer.OrdinalIgnoreCase);

        public static bool IsProtectedProcess(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return true;
            string n = name.Trim();
            if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) n = n.Substring(0, n.Length - 4);
            return ProtectedProcessNames.Contains(n) || n.StartsWith("hashago", StringComparison.OrdinalIgnoreCase);
        }

        [DllImport("dnsapi.dll")] private static extern bool DnsFlushResolverCache();
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern int SHQueryRecycleBin(string pszRootPath, ref SHQUERYRBINFO pSHQueryRBInfo);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern uint SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, uint dwFlags);
        [DllImport("psapi.dll", SetLastError = true)] private static extern bool EmptyWorkingSet(IntPtr hProcess);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
        [DllImport("ntdll.dll")] private static extern int NtSetSystemInformation(int cls, ref int info, int len);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool AdjustTokenPrivileges(IntPtr tok, bool disableAll, ref TOKEN_PRIVILEGES newState, int len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);
        [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [StructLayout(LayoutKind.Sequential)]
        private struct SHQUERYRBINFO { public int cbSize; public long i64Size; public long i64NumItems; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES { public int Count; public long Luid; public int Attr; }

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        private readonly AuditLog _audit;
        private readonly string _local, _windows, _programData, _appDataDir;
        private readonly bool _admin;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        // Fakeable delegates for CI self-tests so nothing real is touched during tests.
        public Func<bool> FlushDns = () => { try { return DnsFlushResolverCache(); } catch { return false; } };
        public Func<bool> UpdateBusy = DefaultUpdateBusy;
        public Func<RecycleBinStats> QueryRecycleBin = DefaultQueryRecycleBin;
        public Func<bool> EmptyRecycleBin = DefaultEmptyRecycleBin;
        public Func<List<BgProcessInfo>> ListSessionProcesses = DefaultListSessionProcesses;
        public Func<int> GetForegroundPid = DefaultGetForegroundPid;
        public Func<int, bool, bool> CloseProcess = DefaultCloseProcess;
        public Func<string, string, bool> ConfirmCloseWindowedApp;
        public Func<int> TrimWorkingSets = DefaultTrimWorkingSets;
        public Func<MemoryPurgeResult> PurgeStandbyMemory = DefaultPurgeStandbyMemory;
        public Func<CommandResult> RunDefrag = DefaultRunDefrag;
        public Func<string, CommandResult> RunPowerCfg = DefaultRunPowerCfg;
        public Func<long> GetFreeRam = DefaultGetFreeRam;
        public Func<long> GetFreeDiskC = DefaultGetFreeDiskC;

        public List<string> ProtectedFolders = new List<string>();
        public List<string> BackgroundAppNames = new List<string>(DefaultBackgroundApps);
        public PowerPlanState LastPowerPlanUndo { get; private set; }
        public bool IsAdmin { get { return _admin; } }

        public CleanerEngine(AuditLog audit)
            : this(audit,
                   Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                   Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                   LockdownEnforcer.IsElevated(),
                   Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                   Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HashaGO-AI Manager"))
        {
            foreach (var f in new[] { Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.DesktopDirectory,
                Environment.SpecialFolder.MyPictures, Environment.SpecialFolder.MyMusic, Environment.SpecialFolder.MyVideos,
                Environment.SpecialFolder.Startup })
            {
                string p = Environment.GetFolderPath(f);
                if (!string.IsNullOrEmpty(p)) ProtectedFolders.Add(p);
            }
        }

        public CleanerEngine(AuditLog audit, string localAppData, string windowsDir, bool admin)
            : this(audit, localAppData, windowsDir, admin, "", "")
        {
        }

        public CleanerEngine(AuditLog audit, string localAppData, string windowsDir, bool admin, string programDataDir, string appDataDir)
        {
            _audit = audit;
            _local = localAppData ?? "";
            _windows = windowsDir ?? "";
            _admin = admin;
            _programData = programDataDir ?? "";
            _appDataDir = appDataDir ?? "";
            LoadPowerUndo();
        }

        public static string FormatSize(long b)
        {
            var c = CultureInfo.InvariantCulture;
            if (b >= 1L << 30) return (b / (double)(1L << 30)).ToString("0.00", c) + " GB";
            if (b >= 1L << 20) return (b / (double)(1L << 20)).ToString("0.0", c) + " MB";
            if (b >= 1024) return (b / 1024.0).ToString("0.0", c) + " KB";
            return b + " B";
        }

        private static bool DefaultUpdateBusy()
        {
            try
            {
                foreach (var n in new[] { "TiWorker", "wuauclt", "MoUsoCoreWorker" })
                {
                    var ps = Process.GetProcessesByName(n);
                    bool any = ps.Length > 0;
                    foreach (var p in ps) p.Dispose();
                    if (any) return true;
                }
                return false;
            }
            catch { return true; }
        }

        private static RecycleBinStats DefaultQueryRecycleBin()
        {
            try
            {
                var info = new SHQUERYRBINFO { cbSize = Marshal.SizeOf(typeof(SHQUERYRBINFO)) };
                int hr = SHQueryRecycleBin(null, ref info);
                if (hr != 0) return new RecycleBinStats { Ok = false, Error = "SHQueryRecycleBin failed (0x" + hr.ToString("X8") + ")" };
                return new RecycleBinStats { Ok = true, ItemCount = info.i64NumItems, SizeBytes = info.i64Size };
            }
            catch (Exception ex) { return new RecycleBinStats { Ok = false, Error = ex.Message }; }
        }

        private static bool DefaultEmptyRecycleBin()
        {
            try
            {
                // SHERB_NOCONFIRMATION (1) | SHERB_NOPROGRESSUI (2) | SHERB_NOSOUND (4)
                uint hr = SHEmptyRecycleBin(IntPtr.Zero, null, 0x00000007);
                return hr == 0 || hr == 0x8000FFFF; // S_OK or already empty
            }
            catch { return false; }
        }

        private static int DefaultGetForegroundPid()
        {
            try
            {
                IntPtr h = GetForegroundWindow();
                if (h == IntPtr.Zero) return 0;
                uint pid;
                GetWindowThreadProcessId(h, out pid);
                return (int)pid;
            }
            catch { return 0; }
        }

        private static List<BgProcessInfo> DefaultListSessionProcesses()
        {
            var list = new List<BgProcessInfo>();
            int mySession = 0;
            try { using (var me = Process.GetCurrentProcess()) mySession = me.SessionId; } catch { }
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4 || p.SessionId != mySession) continue;
                    list.Add(new BgProcessInfo
                    {
                        Pid = p.Id,
                        Name = p.ProcessName ?? "",
                        SessionId = p.SessionId,
                        HasVisibleWindow = p.MainWindowHandle != IntPtr.Zero,
                        WindowTitle = p.MainWindowTitle ?? ""
                    });
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            return list;
        }

        private static bool DefaultCloseProcess(int pid, bool hasWindow)
        {
            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    if (hasWindow && p.MainWindowHandle != IntPtr.Zero)
                    {
                        p.CloseMainWindow();
                        if (p.WaitForExit(800)) return true;
                    }
                    if (!p.HasExited) p.Kill();
                    return true;
                }
            }
            catch { return false; }
        }

        private static bool EnablePrivilege(string name)
        {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return false;
            try
            {
                var tp = new TOKEN_PRIVILEGES { Count = 1, Attr = 2 };
                if (!LookupPrivilegeValue(null, name, out tp.Luid)) return false;
                bool ok = AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                int err = Marshal.GetLastWin32Error();
                return ok && err == 0;
            }
            finally { CloseHandle(tok); }
        }

        private static int DefaultTrimWorkingSets()
        {
            int trimmed = 0;
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4) continue;
                    IntPtr h = OpenProcess(0x0100 | 0x0400, false, p.Id);
                    if (h == IntPtr.Zero) continue;
                    try { if (EmptyWorkingSet(h)) trimmed++; }
                    finally { CloseHandle(h); }
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            return trimmed;
        }

        private static MemoryPurgeResult DefaultPurgeStandbyMemory()
        {
            var res = new MemoryPurgeResult();
            try
            {
                res.PrivilegeOk = EnablePrivilege("SeProfileSingleProcessPrivilege");
                EnablePrivilege("SeIncreaseQuotaPrivilege");
                int flushCmd = 3;
                res.ModifiedStatus = NtSetSystemInformation(80, ref flushCmd, sizeof(int));
                int purgeCmd = 4;
                res.StandbyStatus = NtSetSystemInformation(80, ref purgeCmd, sizeof(int));
            }
            catch (Exception ex) { res.Error = ex.Message; }
            return res;
        }

        private static CommandResult RunExternal(string exe, string args, int timeoutMs)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = args,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using (var p = Process.Start(psi))
                {
                    string o = p.StandardOutput.ReadToEnd();
                    string e = p.StandardError.ReadToEnd();
                    p.WaitForExit(timeoutMs);
                    return new CommandResult { ExitCode = p.HasExited ? p.ExitCode : -1, Output = (o + "\n" + e).Trim() };
                }
            }
            catch (Exception ex) { return new CommandResult { ExitCode = -1, Output = ex.Message }; }
        }

        private static CommandResult DefaultRunDefrag() { return RunExternal("defrag.exe", "C: /O", 180000); }
        private static CommandResult DefaultRunPowerCfg(string args) { return RunExternal("powercfg.exe", args, 15000); }

        private static long DefaultGetFreeRam()
        {
            try
            {
                var ms = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX)) };
                return GlobalMemoryStatusEx(ref ms) ? (long)ms.ullAvailPhys : -1;
            }
            catch { return -1; }
        }

        private static long DefaultGetFreeDiskC()
        {
            try { return new DriveInfo("C").AvailableFreeSpace; }
            catch { return -1; }
        }

        private static CleanerTarget T(string b, string rel, int age = 0)
        {
            return new CleanerTarget { Base = b, Root = Path.Combine(b, rel), MinAgeHours = age };
        }

        private static string[] SubDirs(string d)
        {
            try { return Directory.Exists(d) && !IsLink(d) ? Directory.GetDirectories(d) : new string[0]; }
            catch { return new string[0]; }
        }

        public List<CleanerCategory> Categories()
        {
            var l = new List<CleanerCategory>();
            var c = new CleanerCategory { Id = "user-temp", Name = "User temporary files", Description = "Files older than 24 hours in your Temp folder" };
            c.Targets.Add(T(_local, "Temp", 24)); l.Add(c);

            c = new CleanerCategory { Id = "win-temp", Name = "Windows temporary files", Description = "Files older than 24 hours in Windows\\Temp", NeedsAdmin = true };
            c.Targets.Add(T(_windows, "Temp", 24)); l.Add(c);

            c = new CleanerCategory { Id = "browser-cache", Name = "Browser cache", Description = "Cache only. Keeps cookies, passwords and history" };
            foreach (var rel in new[] { @"Google\Chrome\User Data", @"Microsoft\Edge\User Data", @"BraveSoftware\Brave-Browser\User Data", @"Vivaldi\User Data" })
            {
                string root = Path.Combine(_local, rel);
                if (!SafeChain(_local, root)) continue;
                foreach (var pr in SubDirs(root))
                {
                    string n = Path.GetFileName(pr);
                    if (!(n == "Default" || n == "Guest Profile" || n.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))) continue;
                    foreach (var cn in new[] { "Cache", "Code Cache", "GPUCache" }) c.Targets.Add(T(_local, Path.Combine(rel, n, cn)));
                }
                c.Targets.Add(T(_local, Path.Combine(rel, "ShaderCache")));
            }
            string ff = @"Mozilla\Firefox\Profiles";
            if (SafeChain(_local, Path.Combine(_local, ff)))
                foreach (var pr in SubDirs(Path.Combine(_local, ff))) c.Targets.Add(T(_local, Path.Combine(ff, Path.GetFileName(pr), "cache2")));
            l.Add(c);

            c = new CleanerCategory { Id = "thumb-cache", Name = "Thumbnail and icon cache", Description = "Explorer thumbcache and iconcache files" };
            var t = T(_local, @"Microsoft\Windows\Explorer");
            t.Prefixes = new[] { "thumbcache_", "iconcache_" }; t.Suffix = ".db"; t.Recursive = false;
            c.Targets.Add(t); l.Add(c);

            c = new CleanerCategory { Id = "shader-cache", Name = "Shader cache", Description = "DirectX and NVIDIA shader caches" };
            c.Targets.Add(T(_local, "D3DSCache")); c.Targets.Add(T(_local, @"NVIDIA\DXCache")); l.Add(c);

            c = new CleanerCategory { Id = "crash-wer", Name = "Crash dumps and error reports", Description = "User CrashDumps and Windows Error Reporting archives" };
            c.Targets.Add(T(_local, "CrashDumps"));
            c.Targets.Add(T(_local, @"Microsoft\Windows\WER\ReportArchive"));
            c.Targets.Add(T(_local, @"Microsoft\Windows\WER\ReportQueue"));
            l.Add(c);

            c = new CleanerCategory { Id = "sys-wer", Name = "System error reports (WER)", Description = "System-wide WER archives and queues (ProgramData)", NeedsAdmin = true, DefaultOn = false };
            if (!string.IsNullOrEmpty(_programData))
            {
                c.Targets.Add(T(_programData, @"Microsoft\Windows\WER\ReportArchive"));
                c.Targets.Add(T(_programData, @"Microsoft\Windows\WER\ReportQueue"));
            }
            l.Add(c);

            c = new CleanerCategory { Id = "do-cache", Name = "Delivery Optimization cache", Description = "Cached Windows update delivery files", NeedsAdmin = true, DefaultOn = false };
            c.Targets.Add(T(_windows, @"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache")); l.Add(c);

            c = new CleanerCategory { Id = "wu-cache", Name = "Windows Update cache", Description = "Skipped while an update is running. No services are stopped", NeedsAdmin = true, DefaultOn = false, IsWindowsUpdate = true };
            c.Targets.Add(T(_windows, @"SoftwareDistribution\Download", 24)); l.Add(c);

            l.Add(new CleanerCategory { Id = "recycle-bin", Name = "Recycle Bin", Description = "Permanently deletes everything in the Recycle Bin", DefaultOn = false, IsRecycleBin = true });
            l.Add(new CleanerCategory { Id = "dns-cache", Name = "DNS cache", Description = "Flush the DNS resolver cache", IsDns = true });
            l.Add(new CleanerCategory { Id = "bg-apps", Name = "Close unnecessary background apps", Description = "Closes matching apps from your editable list (protected apps are never closed)", DefaultOn = false, IsBackgroundApps = true });
            l.Add(new CleanerCategory { Id = "free-memory", Name = "Free memory (working sets & standby)", Description = "Trims working sets; purges standby list when running as administrator", DefaultOn = false, IsMemory = true });
            l.Add(new CleanerCategory { Id = "drive-opt", Name = "Optimize drive C: (TRIM / defrag)", Description = "Runs defrag C: /O (TRIM on SSD)", NeedsAdmin = true, DefaultOn = false, IsDriveOpt = true });
            l.Add(new CleanerCategory { Id = "power-plan", Name = "High / Ultimate performance power plan", Description = "Switches to performance power plan (undoable)", DefaultOn = false, IsPowerPlan = true });
            return l;
        }

        private static string Norm(string p) { return Path.GetFullPath(p).TrimEnd('\\', '/') + "\\"; }
        public static bool IsInside(string root, string path)
        {
            try { return Norm(path).StartsWith(Norm(root), StringComparison.OrdinalIgnoreCase) && !string.Equals(Norm(path), Norm(root), StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }
        private static bool IsLink(string p)
        {
            try { return (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0; } catch { return true; }
        }

        /// <summary>True when path exists below baseDir and no component on the way is a link.</summary>
        public static bool SafeChain(string baseDir, string path)
        {
            try
            {
                if (string.IsNullOrEmpty(baseDir) || !Directory.Exists(baseDir) || !IsInside(baseDir, path)) return false;
                string b = Norm(baseDir);
                string cur = Path.GetFullPath(path).TrimEnd('\\');
                while (cur != null && (cur + "\\").Length > b.Length)
                {
                    if (IsLink(cur)) return false;
                    cur = Path.GetDirectoryName(cur);
                }
                return true;
            }
            catch { return false; }
        }

        private bool TargetOk(CleanerTarget t)
        {
            if (string.IsNullOrEmpty(t.Base) || !Directory.Exists(t.Root) || !SafeChain(t.Base, t.Root)) return false;
            foreach (var p in ProtectedFolders)
                if (string.Equals(Norm(p), Norm(t.Root), StringComparison.OrdinalIgnoreCase) || IsInside(p, t.Root) || IsInside(t.Root, p)) return false;
            return true;
        }

        private static bool Matches(CleanerTarget t, string name)
        {
            if (t.Prefixes != null && !t.Prefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase))) return false;
            if (t.Suffix != null && !name.EndsWith(t.Suffix, StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        private static bool Eligible(CleanerTarget t, FileInfo f, DateTime now)
        {
            if (!Matches(t, f.Name)) return false;
            if ((f.Attributes & (FileAttributes.ReparsePoint | FileAttributes.ReadOnly | FileAttributes.System)) != 0) return false;
            if (t.MinAgeHours > 0)
            {
                var cut = now.AddHours(-t.MinAgeHours);
                if (f.LastWriteTimeUtc > cut || f.CreationTimeUtc > cut) return false;
            }
            return true;
        }

        public static bool IsLocked(string path)
        {
            try { using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None)) { } return false; }
            catch { return true; }
        }

        private bool Gate(CleanerItem it)
        {
            if (it.Category.NeedsAdmin && !_admin) { it.Available = false; it.Note = "Requires administrator"; return false; }
            if (it.Category.IsWindowsUpdate && UpdateBusy()) { it.Available = false; it.Note = "Skipped: an update is in progress"; return false; }
            return true;
        }

        private List<BgProcessInfo> FindMatchingBackgroundApps()
        {
            var result = new List<BgProcessInfo>();
            var configured = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in (BackgroundAppNames ?? new List<string>()))
            {
                string n = (raw ?? "").Trim();
                if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) n = n.Substring(0, n.Length - 4);
                if (!string.IsNullOrEmpty(n) && !IsProtectedProcess(n)) configured.Add(n);
            }
            if (configured.Count == 0) return result;
            int fgPid = GetForegroundPid();
            int ownPid = 0;
            try { using (var me = Process.GetCurrentProcess()) ownPid = me.Id; } catch { }
            foreach (var p in ListSessionProcesses() ?? new List<BgProcessInfo>())
            {
                if (p == null || p.Pid <= 4 || p.Pid == ownPid || p.Pid == fgPid) continue;
                if (IsProtectedProcess(p.Name)) continue;
                if (configured.Contains(p.Name)) result.Add(p);
            }
            return result;
        }

        /// <summary>Dry run. Nothing is deleted or modified.</summary>
        public CleanerReport Preview()
        {
            var r = new CleanerReport { DryRun = true, FreeRamBefore = GetFreeRam(), FreeDiskBefore = GetFreeDiskC() };
            var now = DateTime.UtcNow;
            foreach (var c in Categories())
            {
                var it = new CleanerItem { Category = c, Note = c.Description };
                r.Items.Add(it);
                if (!Gate(it)) continue;

                if (c.IsRecycleBin)
                {
                    var rb = QueryRecycleBin();
                    if (!rb.Ok) { it.Available = false; it.Note = rb.Error; }
                    else
                    {
                        it.Count = (int)Math.Min(int.MaxValue, rb.ItemCount);
                        it.Bytes = rb.SizeBytes;
                        it.Note = rb.ItemCount == 0
                            ? "Recycle Bin is already empty"
                            : "Permanently deletes " + rb.ItemCount + " item(s) (" + FormatSize(rb.SizeBytes) + ")";
                    }
                }
                else if (c.IsBackgroundApps)
                {
                    it.BgProcesses = FindMatchingBackgroundApps();
                    it.Count = it.BgProcesses.Count;
                    if (it.Count == 0) it.Note = "No matching background apps are currently running";
                    else
                    {
                        var names = it.BgProcesses.Select(p => p.Name + (p.HasVisibleWindow ? " [window]" : "")).Distinct().Take(6);
                        it.Note = it.Count + " running: " + string.Join(", ", names);
                    }
                }
                else if (c.IsMemory)
                {
                    it.Note = _admin
                        ? "Will trim user working sets and purge standby memory list"
                        : "Will trim user working sets (standby list purge requires administrator)";
                }
                else if (c.IsDriveOpt)
                {
                    it.Note = "Will run defrag C: /O (TRIM on SSD)";
                }
                else if (c.IsPowerPlan)
                {
                    string guid, name;
                    GetActivePowerScheme(out guid, out name);
                    it.Note = IsPerformanceScheme(guid, name)
                        ? "Already on performance plan (" + name + ")"
                        : "Current: " + (string.IsNullOrEmpty(name) ? "Unknown" : name) + " -> High/Ultimate performance";
                }
                else if (!c.IsDns)
                {
                    foreach (var t in c.Targets) if (TargetOk(t)) Walk(t, new DirectoryInfo(t.Root), it, now, 0);
                }
            }
            SiemUtil.Log(_audit, "cleaner", "CLEANER_PREVIEW", "cleaner", r.Summary);
            return r;
        }

        private static void Walk(CleanerTarget t, DirectoryInfo d, CleanerItem it, DateTime now, int depth)
        {
            if (depth > 32) return;
            FileSystemInfo[] entries;
            try { entries = d.GetFileSystemInfos(); } catch { return; }
            foreach (var e in entries)
            {
                try
                {
                    if ((e.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if (e.Name.StartsWith("hashago", StringComparison.OrdinalIgnoreCase)) continue;
                    var sub = e as DirectoryInfo;
                    if (sub != null) { if (t.Recursive) Walk(t, sub, it, now, depth + 1); continue; }
                    var f = (FileInfo)e;
                    if (!Eligible(t, f, now)) continue;
                    if (IsLocked(f.FullName)) { it.Skipped++; continue; }
                    it.Files.Add(new CleanerFile { Path = f.FullName, Size = f.Length, Target = t });
                    it.Bytes += f.Length; it.Count++;
                }
                catch { }
            }
        }

        public CleanerReport Clean(CleanerReport preview, IEnumerable<string> ids)
        {
            return Clean(preview, ids, false);
        }

        /// <summary>Executes only chosen categories from the preview. When dryRun is true, simulates every action without changing anything.</summary>
        public CleanerReport Clean(CleanerReport preview, IEnumerable<string> ids, bool dryRun)
        {
            var want = new HashSet<string>(ids ?? new string[0]);
            var r = new CleanerReport { DryRun = dryRun, FreeRamBefore = GetFreeRam(), FreeDiskBefore = GetFreeDiskC() };
            r.LogLines.Add("HashaGO Cleaner run " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + (dryRun ? " [PREVIEW ONLY / DRY RUN]" : ""));
            if (preview == null) return r;
            var known = Categories().ToDictionary(c => c.Id);
            var now = DateTime.UtcNow;

            foreach (var p in preview.Items)
            {
                CleanerCategory c;
                if (!want.Contains(p.Category.Id) || !known.TryGetValue(p.Category.Id, out c)) continue;
                var it = new CleanerItem { Category = c, Skipped = p.Skipped };
                r.Items.Add(it);
                if (!Gate(it)) { r.LogLines.Add("[SKIP] " + c.Name + ": " + it.Note); continue; }

                if (c.IsDns)
                {
                    if (dryRun) { it.Done = true; it.Note = "[DRY RUN] Would flush DNS resolver cache"; }
                    else { it.Done = FlushDns(); it.Note = it.Done ? "Flushed" : "Could not flush"; }
                    r.LogLines.Add((dryRun ? "[WHATIF] " : "[DNS] ") + it.Note);
                }
                else if (c.IsRecycleBin)
                {
                    if (p.Count == 0) { it.Done = true; it.Note = "Already empty"; }
                    else if (dryRun)
                    {
                        it.Done = true; it.Count = p.Count; it.Bytes = p.Bytes;
                        it.Note = "[DRY RUN] Would permanently delete " + p.Count + " item(s) (" + FormatSize(p.Bytes) + ")";
                    }
                    else
                    {
                        it.Done = EmptyRecycleBin();
                        if (it.Done) { it.Count = p.Count; it.Bytes = p.Bytes; it.Note = "Emptied (" + p.Count + " items, " + FormatSize(p.Bytes) + ")"; }
                        else { it.Note = "Could not empty Recycle Bin"; }
                    }
                    r.LogLines.Add("[RECYCLE] " + it.Note);
                }
                else if (c.IsBackgroundApps)
                {
                    int closed = 0, skipped = 0;
                    var procs = p.BgProcesses != null && p.BgProcesses.Count > 0 ? p.BgProcesses : FindMatchingBackgroundApps();
                    foreach (var bp in procs)
                    {
                        if (IsProtectedProcess(bp.Name)) { skipped++; continue; }
                        if (dryRun)
                        {
                            closed++;
                            r.LogLines.Add("[WHATIF] Would close " + bp.Name + " (PID " + bp.Pid + ")" + (bp.HasVisibleWindow ? " after confirmation" : ""));
                            continue;
                        }
                        if (bp.HasVisibleWindow)
                        {
                            bool ok = ConfirmCloseWindowedApp != null && ConfirmCloseWindowedApp(bp.Name, bp.WindowTitle);
                            if (!ok) { skipped++; r.LogLines.Add("[SKIP] Kept windowed app " + bp.Name); continue; }
                        }
                        if (CloseProcess(bp.Pid, bp.HasVisibleWindow)) { closed++; r.LogLines.Add("[OK] Closed " + bp.Name + " (PID " + bp.Pid + ")"); }
                        else { skipped++; r.LogLines.Add("[SKIP] Could not close " + bp.Name + " (PID " + bp.Pid + ")"); }
                    }
                    it.Count = closed; it.Skipped = skipped; it.Done = true;
                    it.Note = dryRun
                        ? "[DRY RUN] Would close " + closed + " process(es)"
                        : "Closed " + closed + " process(es), " + skipped + " skipped";
                }
                else if (c.IsMemory)
                {
                    if (dryRun)
                    {
                        it.Done = true;
                        it.Note = _admin ? "[DRY RUN] Would trim working sets and purge standby list" : "[DRY RUN] Would trim user working sets";
                    }
                    else
                    {
                        int trimmed = TrimWorkingSets();
                        string note = "Trimmed " + trimmed + " processes";
                        if (_admin)
                        {
                            var pr = PurgeStandbyMemory();
                            if (!string.IsNullOrEmpty(pr.Error)) note += "; standby error: " + pr.Error;
                            else if (pr.StandbyStatus == 0) note += "; standby list purged";
                            else note += "; standby status 0x" + pr.StandbyStatus.ToString("X8");
                        }
                        else note += " (standby purge requires admin)";
                        it.Done = true; it.Note = note;
                    }
                    r.LogLines.Add("[MEMORY] " + it.Note);
                }
                else if (c.IsDriveOpt)
                {
                    if (dryRun) { it.Done = true; it.Note = "[DRY RUN] Would run defrag C: /O"; }
                    else
                    {
                        var cr = RunDefrag();
                        it.Done = cr.ExitCode == 0;
                        it.Note = it.Done ? "defrag C: /O completed" : "defrag exited with code " + cr.ExitCode;
                    }
                    r.LogLines.Add("[DEFRAG] " + it.Note);
                }
                else if (c.IsPowerPlan)
                {
                    it.Note = ApplyPerformancePowerPlan(dryRun, out it.Done);
                    r.LogLines.Add("[POWER] " + it.Note);
                }
                else
                {
                    if (dryRun)
                    {
                        it.Count = p.Count; it.Bytes = p.Bytes; it.Done = true;
                        it.Note = "[DRY RUN] Would delete " + p.Count + " files (" + FormatSize(p.Bytes) + ")";
                        r.LogLines.Add("[WHATIF] " + c.Name + ": " + it.Note);
                        continue;
                    }
                    var allowed = c.Targets.Where(TargetOk).ToDictionary(t => Norm(t.Root), StringComparer.OrdinalIgnoreCase);
                    var dirs = new Dictionary<string, CleanerTarget>(StringComparer.OrdinalIgnoreCase);
                    var okDirs = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                    foreach (var cf in p.Files)
                    {
                        try
                        {
                            CleanerTarget t;
                            if (cf.Target == null || !allowed.TryGetValue(Norm(cf.Target.Root), out t)) { it.Skipped++; continue; }
                            string dir = Path.GetDirectoryName(cf.Path);
                            if (string.IsNullOrEmpty(dir)) { it.Skipped++; continue; }
                            bool ok;
                            if (!okDirs.TryGetValue(dir, out ok))
                            {
                                ok = string.Equals(Norm(dir), Norm(t.Root), StringComparison.OrdinalIgnoreCase) || SafeChain(t.Root, dir);
                                okDirs[dir] = ok;
                            }
                            if (!ok) { it.Skipped++; continue; }
                            var f = new FileInfo(cf.Path);
                            if (!f.Exists || !Eligible(t, f, now) || IsLocked(cf.Path)) { it.Skipped++; continue; }
                            long len = f.Length;
                            f.Delete();
                            it.Count++; it.Bytes += len;
                            if (!string.Equals(Norm(dir), Norm(t.Root), StringComparison.OrdinalIgnoreCase)) dirs[dir] = t;
                        }
                        catch { it.Skipped++; }
                    }
                    foreach (var kv in dirs.OrderByDescending(x => x.Key.Length)) PruneEmpty(kv.Key, kv.Value.Root);
                    it.Done = true;
                    it.Note = "Removed " + it.Count + " files (" + FormatSize(it.Bytes) + "), " + it.Skipped + " skipped";
                    r.LogLines.Add("[OK] " + c.Name + ": " + it.Note);
                }
            }

            r.FreeRamAfter = GetFreeRam();
            r.FreeDiskAfter = GetFreeDiskC();
            r.LogLines.Add("Summary: " + r.Summary);
            r.LogFilePath = WriteRunLog(r);
            SiemUtil.Log(_audit, "cleaner", dryRun ? "CLEANER_DRYRUN" : "CLEANER_RUN", "cleaner", r.Summary);
            return r;
        }

        private string WriteRunLog(CleanerReport r)
        {
            if (string.IsNullOrEmpty(_appDataDir)) return "";
            try
            {
                string logDir = Path.Combine(_appDataDir, "logs");
                Directory.CreateDirectory(logDir);
                string file = Path.Combine(logDir, "cleaner-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + (r.DryRun ? "-dryrun" : "") + ".log");
                File.WriteAllLines(file, r.LogLines.ToArray(), new UTF8Encoding(false));
                return file;
            }
            catch { return ""; }
        }

        private void GetActivePowerScheme(out string guid, out string name)
        {
            guid = ""; name = "";
            var res = RunPowerCfg("/getactivescheme");
            if (res == null || string.IsNullOrEmpty(res.Output)) return;
            var mg = Regex.Match(res.Output, @"([0-9a-fA-F-]{36})");
            if (mg.Success) guid = mg.Groups[1].Value.ToLowerInvariant();
            var mn = Regex.Match(res.Output, @"(([^)]+))");
            if (mn.Success) name = mn.Groups[1].Value.Trim();
        }

        private static bool IsPerformanceScheme(string guid, string name)
        {
            if (string.Equals(guid, HighPerfGuid, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(guid, UltimatePerfGuid, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(name) &&
                (name.IndexOf("High performance", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 name.IndexOf("Ultimate", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 name.IndexOf("Hög prestanda", StringComparison.OrdinalIgnoreCase) >= 0)) return true;
            return false;
        }

        private string ApplyPerformancePowerPlan(bool dryRun, out bool done)
        {
            done = false;
            string actGuid, actName;
            GetActivePowerScheme(out actGuid, out actName);
            if (IsPerformanceScheme(actGuid, actName))
            {
                done = true;
                return "Already active: " + (string.IsNullOrEmpty(actName) ? actGuid : actName);
            }
            var listRes = RunPowerCfg("/list");
            string listOut = listRes != null ? (listRes.Output ?? "") : "";
            string target = null;
            if (listOut.IndexOf(UltimatePerfGuid, StringComparison.OrdinalIgnoreCase) >= 0) target = UltimatePerfGuid;
            else if (listOut.IndexOf(HighPerfGuid, StringComparison.OrdinalIgnoreCase) >= 0) target = HighPerfGuid;

            if (target == null)
            {
                if (dryRun) { done = true; return "[DRY RUN] Would duplicate and activate High performance plan (requires admin)"; }
                if (!_admin) return "High performance plan not present; creating it requires administrator";
                var dup = RunPowerCfg("-duplicatescheme " + HighPerfGuid);
                var m = Regex.Match(dup != null ? (dup.Output ?? "") : "", @"([0-9a-fA-F-]{36})");
                if (m.Success) target = m.Groups[1].Value.ToLowerInvariant();
                else return "Could not create High performance power plan";
            }

            if (dryRun) { done = true; return "[DRY RUN] Would switch from " + actName + " to performance plan (" + target + ")"; }
            var sw = RunPowerCfg("/setactive " + target);
            if (sw != null && sw.ExitCode == 0)
            {
                done = true;
                if (!string.IsNullOrEmpty(actGuid))
                {
                    LastPowerPlanUndo = new PowerPlanState { PreviousGuid = actGuid, PreviousName = actName, SavedUtc = DateTime.UtcNow.ToString("o") };
                    SavePowerUndo();
                }
                return "Switched from " + actName + " to performance plan (undoable)";
            }
            return "Could not switch power plan";
        }

        public string RestorePreviousPowerPlan()
        {
            if (LastPowerPlanUndo == null || string.IsNullOrEmpty(LastPowerPlanUndo.PreviousGuid))
                return "No previous power plan recorded to restore.";
            var sw = RunPowerCfg("/setactive " + LastPowerPlanUndo.PreviousGuid);
            if (sw != null && sw.ExitCode == 0)
            {
                string name = string.IsNullOrEmpty(LastPowerPlanUndo.PreviousName) ? LastPowerPlanUndo.PreviousGuid : LastPowerPlanUndo.PreviousName;
                LastPowerPlanUndo = null;
                SavePowerUndo();
                SiemUtil.Log(_audit, "cleaner", "CLEANER_POWER_UNDO", "cleaner", "Restored power plan: " + name);
                return "Restored power plan: " + name;
            }
            return "Could not restore previous power plan.";
        }

        private string PowerUndoPath() { return string.IsNullOrEmpty(_appDataDir) ? "" : Path.Combine(_appDataDir, "cleaner-power-undo.json"); }

        private void LoadPowerUndo()
        {
            string p = PowerUndoPath();
            if (string.IsNullOrEmpty(p) || !File.Exists(p)) return;
            try { LastPowerPlanUndo = _json.Deserialize<PowerPlanState>(File.ReadAllText(p, Encoding.UTF8)); }
            catch { LastPowerPlanUndo = null; }
        }

        private void SavePowerUndo()
        {
            string p = PowerUndoPath();
            if (string.IsNullOrEmpty(p)) return;
            try
            {
                if (LastPowerPlanUndo == null) { if (File.Exists(p)) File.Delete(p); return; }
                Directory.CreateDirectory(_appDataDir);
                File.WriteAllText(p, _json.Serialize(LastPowerPlanUndo), new UTF8Encoding(false));
            }
            catch { }
        }

        private static void PruneEmpty(string dir, string stopAt)
        {
            try
            {
                string cur = Path.GetFullPath(dir).TrimEnd('\\'), stop = Norm(stopAt);
                while (!string.IsNullOrEmpty(cur) && !string.Equals(cur + "\\", stop, StringComparison.OrdinalIgnoreCase) && IsInside(stopAt, cur))
                {
                    if (IsLink(cur) || Directory.EnumerateFileSystemEntries(cur).Any()) break;
                    Directory.Delete(cur, false);
                    cur = Path.GetDirectoryName(cur);
                }
            }
            catch { }
        }
    }

    /// <summary>
    /// Gentle, user-driven CPU priority optimizer. Samples top CPU processes, lets the user lower
    /// chosen non-essential background processes to BelowNormal, and restores them with one click.
    /// No registry tweaks, no services disabled, nothing automatic.
    /// </summary>
    public class CpuOptimizer
    {
        private readonly AuditLog _audit;
        private readonly string _undoPath;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();
        public Dictionary<int, CpuPriorityRecord> Lowered { get; private set; }

        public Func<int, List<CpuProcessSample>> SampleProcesses;
        public Func<int, ProcessPriorityClass, bool> SetPriority;

        public CpuOptimizer(AuditLog audit, string appDataDir)
        {
            _audit = audit;
            _undoPath = string.IsNullOrEmpty(appDataDir) ? "" : Path.Combine(appDataDir, "cpu-priority-undo.json");
            Lowered = new Dictionary<int, CpuPriorityRecord>();
            SampleProcesses = DefaultSampleProcesses;
            SetPriority = DefaultSetPriority;
            LoadUndo();
        }

        public static List<CpuProcessSample> DefaultSampleProcesses(int sampleMs)
        {
            var t1 = new Dictionary<int, Tuple<string, TimeSpan, ProcessPriorityClass>>();
            int fgPid = 0;
            try { fgPid = new CleanerEngine(null, "", "", false).GetForegroundPid(); } catch { }
            int ownPid = 0;
            try { using (var me = Process.GetCurrentProcess()) ownPid = me.Id; } catch { }

            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4) continue;
                    t1[p.Id] = Tuple.Create(p.ProcessName ?? "", p.TotalProcessorTime, p.PriorityClass);
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }

            var sw = Stopwatch.StartNew();
            Thread.Sleep(Math.Max(200, sampleMs));
            sw.Stop();
            double denom = sw.Elapsed.TotalMilliseconds * Math.Max(1, Environment.ProcessorCount);

            var list = new List<CpuProcessSample>();
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    Tuple<string, TimeSpan, ProcessPriorityClass> prev;
                    if (!t1.TryGetValue(p.Id, out prev)) continue;
                    double deltaMs = (p.TotalProcessorTime - prev.Item2).TotalMilliseconds;
                    double pct = denom > 0 ? Math.Max(0, Math.Min(100.0, (deltaMs / denom) * 100.0)) : 0;
                    list.Add(new CpuProcessSample
                    {
                        Pid = p.Id,
                        Name = prev.Item1,
                        CpuPercent = Math.Round(pct, 1),
                        Priority = p.PriorityClass,
                        IsProtected = p.Id == ownPid || CleanerEngine.IsProtectedProcess(prev.Item1),
                        IsForeground = p.Id == fgPid
                    });
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            return list.OrderByDescending(x => x.CpuPercent).Take(25).ToList();
        }

        private static bool DefaultSetPriority(int pid, ProcessPriorityClass prio)
        {
            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    p.PriorityClass = prio;
                    return true;
                }
            }
            catch { return false; }
        }

        public string LowerSelected(IEnumerable<CpuProcessSample> chosen)
        {
            int ok = 0, skipped = 0;
            foreach (var s in chosen ?? new CpuProcessSample[0])
            {
                if (s == null || !s.CanLower || CleanerEngine.IsProtectedProcess(s.Name)) { skipped++; continue; }
                if (!Lowered.ContainsKey(s.Pid))
                    Lowered[s.Pid] = new CpuPriorityRecord { Pid = s.Pid, Name = s.Name, OriginalPriority = s.Priority.ToString() };
                if (SetPriority(s.Pid, ProcessPriorityClass.BelowNormal)) ok++;
                else { Lowered.Remove(s.Pid); skipped++; }
            }
            SaveUndo();
            string msg = "Lowered priority to BelowNormal for " + ok + " process(es)" + (skipped > 0 ? ", " + skipped + " skipped" : "") + ".";
            SiemUtil.Log(_audit, "cleaner", "CPU_LOWER_PRIORITY", "cpu", msg);
            return msg;
        }

        public string UndoAll()
        {
            if (Lowered.Count == 0) return "No lowered process priorities to restore.";
            int ok = 0, missing = 0;
            foreach (var rec in Lowered.Values.ToList())
            {
                ProcessPriorityClass orig;
                if (!Enum.TryParse(rec.OriginalPriority, out orig)) orig = ProcessPriorityClass.Normal;
                if (SetPriority(rec.Pid, orig)) ok++; else missing++;
            }
            Lowered.Clear();
            SaveUndo();
            string msg = "Restored priority for " + ok + " process(es)" + (missing > 0 ? " (" + missing + " already exited)" : "") + ".";
            SiemUtil.Log(_audit, "cleaner", "CPU_UNDO_PRIORITY", "cpu", msg);
            return msg;
        }

        private void LoadUndo()
        {
            if (string.IsNullOrEmpty(_undoPath) || !File.Exists(_undoPath)) return;
            try
            {
                var list = _json.Deserialize<List<CpuPriorityRecord>>(File.ReadAllText(_undoPath, Encoding.UTF8));
                if (list != null) foreach (var r in list) Lowered[r.Pid] = r;
            }
            catch { }
        }

        private void SaveUndo()
        {
            if (string.IsNullOrEmpty(_undoPath)) return;
            try
            {
                if (Lowered.Count == 0) { if (File.Exists(_undoPath)) File.Delete(_undoPath); return; }
                string dir = Path.GetDirectoryName(_undoPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.WriteAllText(_undoPath, _json.Serialize(Lowered.Values.ToList()), new UTF8Encoding(false));
            }
            catch { }
        }
    }
}
