using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace HashaGoAiManager
{
    public static partial class SelfTests
    {
        private static void RunV322Tests(string tmpDir, Action<bool, string> A)
        {
            string b = Path.Combine(tmpDir, "v322");
            string loc = "", win = "", pd = "", appd = "";
            int n = 0;
            Func<bool, CleanerEngine> makeCleaner = admin =>
            {
                string d = Path.Combine(b, "c" + (++n));
                loc = Path.Combine(d, "L"); win = Path.Combine(d, "W"); pd = Path.Combine(d, "PD"); appd = Path.Combine(d, "APP");
                Directory.CreateDirectory(loc); Directory.CreateDirectory(win); Directory.CreateDirectory(pd); Directory.CreateDirectory(appd);
                return new CleanerEngine(null, loc, win, admin, pd, appd)
                {
                    FlushDns = () => true,
                    UpdateBusy = () => false,
                    QueryRecycleBin = () => new RecycleBinStats { Ok = true, ItemCount = 3, SizeBytes = 4096 },
                    EmptyRecycleBin = () => true,
                    ListSessionProcesses = () => new List<BgProcessInfo>(),
                    GetForegroundPid = () => 0,
                    CloseProcess = (pid, hw) => true,
                    TrimWorkingSets = () => 12,
                    PurgeStandbyMemory = () => new MemoryPurgeResult { PrivilegeOk = true, ModifiedStatus = 0, StandbyStatus = 0 },
                    RunDefrag = () => new CommandResult { ExitCode = 0, Output = "Success" },
                    RunPowerCfg = args =>
                    {
                        if (args.Contains("/getactivescheme")) return new CommandResult { ExitCode = 0, Output = "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)" };
                        if (args.Contains("/list")) return new CommandResult { ExitCode = 0, Output = "GUID: " + CleanerEngine.HighPerfGuid + " (High performance)" };
                        return new CommandResult { ExitCode = 0, Output = "OK" };
                    },
                    GetFreeRam = () => 4L * 1024 * 1024 * 1024,
                    GetFreeDiskC = () => 50L * 1024 * 1024 * 1024
                };
            };
            Func<CleanerReport, string, CleanerItem> get = (r, id) => r.Items.First(i => i.Category.Id == id);

            Check(A, "144. Crash dumps and WER categories cover user and admin paths", () =>
            {
                var eUser = makeCleaner(false);
                string f1 = MkFile(loc, @"CrashDumps\app.dmp", 256, 0);
                string f2 = MkFile(loc, @"Microsoft\Windows\WER\ReportArchive\r1.wer", 128, 0);
                string f3 = MkFile(pd, @"Microsoft\Windows\WER\ReportQueue\sys.wer", 512, 0);
                var pUser = eUser.Preview();
                var userWer = get(pUser, "crash-wer");
                var sysWerUser = get(pUser, "sys-wer");

                var eAdmin = makeCleaner(true);
                string f4 = MkFile(pd, @"Microsoft\Windows\WER\ReportQueue\sys2.wer", 512, 0);
                var pAdmin = eAdmin.Preview();
                var sysWerAdmin = get(pAdmin, "sys-wer");
                var cRes = eAdmin.Clean(pAdmin, new[] { "sys-wer" });
                return userWer.Count == 2 && !sysWerUser.Available && sysWerAdmin.Available && sysWerAdmin.Count == 1 && cRes.Count == 1 && !File.Exists(f4) && File.Exists(f1) && File.Exists(f2) && File.Exists(f3);
            });

            Check(A, "145. Recycle Bin is opt-in (default off), previews size, and empties only when selected", () =>
            {
                var e = makeCleaner(false);
                int emptied = 0;
                e.EmptyRecycleBin = () => { emptied++; return true; };
                var cat = e.Categories().First(c => c.Id == "recycle-bin");
                var prev = e.Preview();
                var rb = get(prev, "recycle-bin");
                var dry = e.Clean(prev, new[] { "recycle-bin" }, true);
                var real = e.Clean(prev, new[] { "recycle-bin" }, false);
                return !cat.DefaultOn && rb.Count == 3 && rb.Bytes == 4096 && dry.DryRun && emptied == 1 && real.Count == 3 && real.Bytes == 4096;
            });

            Check(A, "146. Background apps cleaner skips protected & foreground apps and confirms windowed apps", () =>
            {
                var e = makeCleaner(false);
                e.BackgroundAppNames = new List<string> { "Teams", "Widgets", "explorer", "MsMpEng", "Copilot" };
                e.GetForegroundPid = () => 300;
                e.ListSessionProcesses = () => new List<BgProcessInfo>
                {
                    new BgProcessInfo { Pid = 100, Name = "explorer", SessionId = 1 },
                    new BgProcessInfo { Pid = 101, Name = "MsMpEng", SessionId = 1 },
                    new BgProcessInfo { Pid = 200, Name = "Widgets", SessionId = 1, HasVisibleWindow = false },
                    new BgProcessInfo { Pid = 300, Name = "Copilot", SessionId = 1, HasVisibleWindow = false },
                    new BgProcessInfo { Pid = 400, Name = "Teams", SessionId = 1, HasVisibleWindow = true, WindowTitle = "Chat" }
                };
                var closed = new List<int>();
                e.CloseProcess = (pid, hw) => { closed.Add(pid); return true; };
                e.ConfirmCloseWindowedApp = (name, title) => false; // decline closing windowed Teams
                var prev = e.Preview();
                var bg = get(prev, "bg-apps");
                var res = e.Clean(prev, new[] { "bg-apps" }, false);
                return bg.Count == 2 && closed.Count == 1 && closed[0] == 200 && res.Items[0].Count == 1 && res.Items[0].Skipped == 1;
            });

            Check(A, "147. Memory purge, defrag admin gate, and power plan switch + Undo", () =>
            {
                var eUser = makeCleaner(false);
                var pUser = eUser.Preview();
                var defragUser = get(pUser, "drive-opt");

                var eAdmin = makeCleaner(true);
                eAdmin.PurgeStandbyMemory = () => new MemoryPurgeResult { PrivilegeOk = true, ModifiedStatus = 0, StandbyStatus = unchecked((int)0xC0000061) };
                var powerCalls = new List<string>();
                eAdmin.RunPowerCfg = args =>
                {
                    powerCalls.Add(args);
                    if (args.Contains("/getactivescheme")) return new CommandResult { ExitCode = 0, Output = "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)" };
                    if (args.Contains("/list")) return new CommandResult { ExitCode = 0, Output = "GUID: " + CleanerEngine.HighPerfGuid + " (High performance)" };
                    return new CommandResult { ExitCode = 0, Output = "OK" };
                };
                var pAdmin = eAdmin.Preview();
                var res = eAdmin.Clean(pAdmin, new[] { "free-memory", "drive-opt", "power-plan" }, false);
                var memItem = res.Items.First(i => i.Category.Id == "free-memory");
                var defragItem = res.Items.First(i => i.Category.Id == "drive-opt");
                string undoMsg = eAdmin.RestorePreviousPowerPlan();
                return !defragUser.Available && memItem.Note.Contains("0xC0000061") && defragItem.Done &&
                       powerCalls.Any(a => a.Contains("/setactive " + CleanerEngine.HighPerfGuid)) &&
                       powerCalls.Any(a => a.Contains("/setactive 381b4222-f694-41f0-9685-ff5bb260df2e")) &&
                       undoMsg.Contains("Restored");
            });

            Check(A, "148. Cleaner dry run changes nothing, records before/after stats, and writes timestamped log", () =>
            {
                var e = makeCleaner(true);
                string f = MkFile(loc, @"Temp\old.tmp", 2048, 48);
                int defragCalls = 0;
                e.RunDefrag = () => { defragCalls++; return new CommandResult { ExitCode = 0 }; };
                var prev = e.Preview();
                var dry = e.Clean(prev, new[] { "user-temp", "drive-opt" }, true);
                return dry.DryRun && File.Exists(f) && defragCalls == 0 &&
                       dry.FreeRamBefore > 0 && dry.FreeRamAfter > 0 && dry.FreeDiskBefore > 0 && dry.FreeDiskAfter > 0 &&
                       !string.IsNullOrEmpty(dry.LogFilePath) && File.Exists(dry.LogFilePath);
            });

            Check(A, "149. CPU Optimizer skips protected/foreground apps, lowers background app, and restores on Undo", () =>
            {
                string dir = Path.Combine(b, "cpu"); Directory.CreateDirectory(dir);
                var opt = new CpuOptimizer(null, dir);
                var calls = new List<string>();
                opt.SetPriority = (pid, prio) => { calls.Add(pid + ":" + prio); return true; };
                var samples = new List<CpuProcessSample>
                {
                    new CpuProcessSample { Pid = 10, Name = "explorer", CpuPercent = 12, Priority = ProcessPriorityClass.Normal, IsProtected = true },
                    new CpuProcessSample { Pid = 20, Name = "appfg", CpuPercent = 25, Priority = ProcessPriorityClass.Normal, IsForeground = true },
                    new CpuProcessSample { Pid = 30, Name = "indexer", CpuPercent = 18, Priority = ProcessPriorityClass.Normal, IsProtected = false, IsForeground = false }
                };
                opt.LowerSelected(samples);
                bool loweredOnly30 = calls.Count == 1 && calls[0] == "30:BelowNormal" && opt.Lowered.ContainsKey(30);
                // Verify persistence reload + undo
                var opt2 = new CpuOptimizer(null, dir);
                opt2.SetPriority = (pid, prio) => { calls.Add("undo:" + pid + ":" + prio); return true; };
                opt2.UndoAll();
                return loweredOnly30 && calls.Contains("undo:30:Normal") && opt2.Lowered.Count == 0;
            });

            Check(A, "150. Allowlisted high-risk process is excluded from Unsafe/High risk & Needs review, but keeps risk details", () =>
            {
                var rep = new ScanReport();
                var allowedProc = new ProcessFinding
                {
                    Id = "proc:kimi.exe", Pid = 4200, Name = "Kimi.exe", Category = "ai_client",
                    RiskScore = 75, RiskLevel = "high", Verdict = "unsafe", Reason = "Test high score",
                    Decision = new PolicyDecision { Status = EffectiveStatus.Allowlisted, SwedishLabel = "ALLOWED (Allowlisted)" }
                };
                rep.Processes.Add(allowedProc);
                int unsafeCnt = DashboardFilters.Count(rep, DashboardFilters.Osakra);
                int highCnt = DashboardFilters.Count(rep, DashboardFilters.Hogrisk);
                int trustedCnt = DashboardFilters.Count(rep, DashboardFilters.Trovardiga);
                var nr = DashboardFilters.ComputeNeedsReview(rep);
                var items = DashboardFilters.Select(rep, DashboardFilters.Poster);
                return unsafeCnt == 0 && highCnt == 0 && trustedCnt == 1 && !nr.NeedsReview &&
                       items.Count == 1 && items[0].Verdict == "Allowed by you" && items[0].Risk.Contains("75");
            });

            Check(A, "151. Allowlist NEVER silences reverse tunnels, masquerading, or binary SHA-256 changes", () =>
            {
                var dir = Path.Combine(b, "pol"); Directory.CreateDirectory(dir);
                var pol = new PolicyEngine(dir);
                pol.SetAllow("proc:c:\\app\\tool.exe", "trovardig", "aaaa1111");
                bool savedHashOk = string.Equals(pol.GetAllowedSha256("proc:c:\\app\\tool.exe"), "aaaa1111", StringComparison.OrdinalIgnoreCase);

                var rep = new ScanReport();
                var tunnelProc = new ProcessFinding
                {
                    Id = "proc:ngrok.exe", Pid = 5001, Name = "ngrok.exe", IsTunnel = true, IsRemoteAccess = true,
                    RiskScore = 85, RiskLevel = "critical", Verdict = "unsafe",
                    Decision = new PolicyDecision { Status = EffectiveStatus.Allowlisted }
                };
                var spoofProc = new ProcessFinding
                {
                    Id = "proc:svchost.exe", Pid = 5002, Name = "svchost.exe", Category = "spoofing",
                    RiskScore = 80, RiskLevel = "critical", Verdict = "unsafe",
                    Decision = new PolicyDecision { Status = EffectiveStatus.Allowlisted }
                };
                var changedHashProc = new ProcessFinding
                {
                    Id = "proc:c:\\app\\tool.exe", Pid = 5003, Name = "tool.exe", HashChangedSinceAllow = true,
                    RiskScore = 30, RiskLevel = "medium", Verdict = "unknown",
                    Decision = new PolicyDecision { Status = EffectiveStatus.Allowlisted }
                };
                rep.Processes.Add(tunnelProc);
                rep.Processes.Add(spoofProc);
                rep.Processes.Add(changedHashProc);

                var nr = DashboardFilters.ComputeNeedsReview(rep);
                int highCnt = DashboardFilters.Count(rep, DashboardFilters.Hogrisk);
                return savedHashOk && nr.NeedsReview && highCnt == 3 &&
                       !DashboardFilters.IsAllowlistedWithoutIntegrityIssue(tunnelProc) &&
                       !DashboardFilters.IsAllowlistedWithoutIntegrityIssue(spoofProc) &&
                       !DashboardFilters.IsAllowlistedWithoutIntegrityIssue(changedHashProc);
            });

            Check(A, "152. ComputeNeedsReview lists multiple causes with counts and target tabs", () =>
            {
                var rep = new ScanReport();
                rep.Processes.Add(new ProcessFinding { Pid = 1, Name = "bad.exe", Verdict = "unsafe", RiskScore = 75, RiskLevel = "high", Decision = new PolicyDecision { Status = EffectiveStatus.Monitored } });
                rep.Models.Add(new ModelScanFinding { FileName = "evil.pkl", Verdict = "unsafe", RiskScore = 90, RiskLevel = "critical" });
                rep.Alerts.Add(new ThreatAlert { Severity = "HIGH", Category = "Exposed AI port", Title = "Open port", Score = 78 });
                var nr = DashboardFilters.ComputeNeedsReview(rep);
                return nr.NeedsReview && nr.UnsafeProcCount == 1 && nr.HighRiskProcCount == 1 && nr.UnsafeModelCount == 1 && nr.AlertCount == 1 &&
                       nr.Causes.Count == 4 && nr.Causes.Any(c => c.TargetTab == "Processes") && nr.Causes.Any(c => c.TargetTab == "Models & MCP");
            });

            Check(A, "153. Moonshot AI EV certificate publisher name is trusted", () =>
            {
                var db = new SignatureDb();
                return db.IsPublisherTrusted("Moonshot") && db.IsPublisherTrusted("北京月之暗面科技有限公司");
            });
        }
    }
}
