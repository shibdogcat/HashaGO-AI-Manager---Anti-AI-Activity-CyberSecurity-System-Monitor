using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HashaGoAiManager
{
    public static class NativeProcessOps
    {
        [DllImport("ntdll.dll")]
        private static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("ntdll.dll")]
        private static extern int NtResumeProcess(IntPtr processHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private const uint PROCESS_SUSPEND_RESUME = 0x0800;

        public static bool SuspendProcess(int pid)
        {
            // v2.1.1: never freeze GUI / Chromium / WebView2 / Copilot / Windows-integrated
            // processes or anything that owns a top-level window — that stalls the whole desktop.
            if (SuspendSafety.IsUnsafeToSuspendPid(pid)) return false;
            IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
            if (h == IntPtr.Zero) return false;
            try { return NtSuspendProcess(h) == 0; }
            finally { CloseHandle(h); }
        }

        public static bool ResumeProcess(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
            if (h == IntPtr.Zero) return false;
            try { return NtResumeProcess(h) == 0; }
            finally { CloseHandle(h); }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

        public static bool VerifyAuthenticode(string filePath, out string publisher)
        {
            publisher = "";
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return false;
            try
            {
                var fileInfo = new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                    pcwszFilePath = filePath,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };
                IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf(fileInfo));
                try
                {
                    Marshal.StructureToPtr(fileInfo, pFile, false);
                    var data = new WINTRUST_DATA
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                        dwUIChoice = 2,
                        fdwRevocationChecks = 0,
                        dwUnionChoice = 1,
                        pFile = pFile,
                        dwStateAction = 1,
                        dwProvFlags = 0x00000010 | 0x00000200
                    };
                    uint res = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);
                    data.dwStateAction = 2;
                    WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

                    if (res == 0)
                    {
                        try
                        {
                            var cert = X509Certificate.CreateFromSignedFile(filePath);
                            var c2 = new X509Certificate2(cert);
                            publisher = c2.GetNameInfo(X509NameType.SimpleName, false) ?? c2.Subject;
                        }
                        catch { publisher = "Verified signature"; }
                        return true;
                    }
                }
                finally { Marshal.FreeHGlobal(pFile); }
            }
            catch { }
            // v3.1.1: Windows components are usually signed through a security catalog.
            return CatalogVerifier.Verify(filePath, out publisher);
        }
    }

    public class ProcessGuard
    {
        private class FileSigCacheEntry
        {
            public DateTime LastWriteUtc;
            public bool IsSigned;
            public string Publisher;
            public string Sha256;
        }

        private readonly SignatureDb _sigs;
        private readonly PolicyEngine _policy;
        private readonly ConcurrentDictionary<string, FileSigCacheEntry> _fileCache = new ConcurrentDictionary<string, FileSigCacheEntry>(StringComparer.OrdinalIgnoreCase);
        public SuspendedPidSet SuspendedPids { get; private set; }
        /// <summary>All processes from the latest scan (for behavioral rules).</summary>
        public List<ProcessFinding> AllProcesses { get; private set; }
        public string LastError { get; private set; }

        public ProcessGuard(SignatureDb sigs, PolicyEngine policy)
        {
            _sigs = sigs;
            _policy = policy;
            SuspendedPids = new SuspendedPidSet();
            AllProcesses = new List<ProcessFinding>();
        }

        public List<ProcessFinding> ScanProcesses()
        {
            var findings = new List<ProcessFinding>();
            var all = new List<ProcessFinding>();
            var selfPids = new HashSet<int>();
            LastError = null;
            string wmiErr;
            var wmiMap = QueryWmiProcessMeta(out wmiErr);
            if (wmiErr != null) LastError = "WMI: " + wmiErr;
            foreach (var kv in wmiMap)
                if (SuspendSafety.NormalizeName(kv.Value.ExePath) == "hashago-ai-manager" && _sigs.IsSelfProtected("hashago-ai-manager", kv.Value.ExePath, kv.Key)) selfPids.Add(kv.Key);
            using (var me = Process.GetCurrentProcess()) selfPids.Add(me.Id);
            var nameByPid = new Dictionary<int, string>();
            var procs = Process.GetProcesses();
            foreach (var p in procs)
            {
                try { nameByPid[p.Id] = p.ProcessName; } catch { }
            }

            foreach (var p in procs)
            {
                try
                {
                    int pid = p.Id;
                    if (pid <= 4) continue;
                    string procName = p.ProcessName;
                    string exeName = procName + ".exe";
                    string exePath = "";
                    string cmdLine = "";
                    int parentPid = 0;

                    WmiProcMeta meta;
                    if (wmiMap.TryGetValue(pid, out meta))
                    {
                        exePath = meta.ExePath ?? "";
                        cmdLine = meta.CommandLine ?? "";
                        parentPid = meta.ParentPid;
                    }
                    if (string.IsNullOrEmpty(exePath))
                    {
                        try { if (p.MainModule != null) exePath = p.MainModule.FileName ?? ""; } catch { }
                    }

                    bool selfProt = _sigs.IsSelfProtected(procName, exePath, pid); // v3.0.1: name + verified path + PID
                    string parentName;
                    nameByPid.TryGetValue(parentPid, out parentName);
                    parentName = parentName ?? "";
                    // Own helper processes (firewall, schtasks) started by a verified HashaGO instance.
                    if (!selfProt && selfPids.Contains(parentPid) && IsOwnHelper(procName, exePath, cmdLine)) selfProt = true;

                    var pf = Classify(pid, exeName, exePath, cmdLine, parentPid, parentName, selfProt);
                    if (pf != null)
                    {
                        pf.StartTicks = SuspendedPidSet.StartTicks(pid);
                        pf.IsSuspended = SuspendedPids.Contains(pid);
                        findings.Add(pf);
                        all.Add(pf);
                    }
                    else
                    {
                        all.Add(new ProcessFinding { Id = "proc:" + exeName.ToLowerInvariant(), Pid = pid, ParentPid = parentPid, ParentName = parentName, Name = exeName, ExePath = exePath, CommandLine = cmdLine, IsSelfProtected = selfProt, Category = "", RiskLevel = "low", Verdict = "unknown", Reason = "" });
                    }
                }
                catch (InvalidOperationException) { } // the process had exited
                catch (Exception ex) { LastError = ex.Message; }
                finally { p.Dispose(); }
            }
            AllProcesses = all;
            return findings;
        }

        private static bool IsOwnHelper(string procName, string exePath, string cmdLine)
        {
            string n = SuspendSafety.NormalizeName(procName);
            if (n != "powershell" && n != "netsh" && n != "ipconfig" && n != "schtasks" && n != "arp") return false;
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (!string.IsNullOrEmpty(exePath) && !SignatureDb.IsPathUnder(exePath, sys)) return false;
            return n != "powershell" || string.IsNullOrEmpty(cmdLine) || LockdownEnforcer.IsOwnFirewallCommand(cmdLine);
        }

        /// <summary>Classifies a process. Returns null if it is of no interest.</summary>
        public ProcessFinding Classify(int pid, string exeName, string exePath, string cmdLine, int parentPid, string parentName, bool selfProt)
        {
            exePath = exePath ?? ""; cmdLine = cmdLine ?? ""; parentName = parentName ?? "";
            string lowExe = exeName.ToLowerInvariant();
            bool generic = SignatureDb.IsGenericInterpreter(exeName);
            bool shell = SignatureDb.IsShell(exeName);
            var sig = _sigs.MatchProcess(exeName, cmdLine, exePath);
            string tunnel = selfProt ? null : TunnelDetector.Detect(exeName, cmdLine);
            if (tunnel == null && !selfProt && _sigs.TunnelProcessNames.Contains(exeName)) tunnel = SuspendSafety.NormalizeName(exeName);
            if (tunnel == null && !selfProt) tunnel = TunnelDetector.DetectBinary(exeName);
            bool spoofed = !selfProt && _sigs.IsSpoofedSystemName(exeName, exePath, pid);

            string aiPat = (generic && !selfProt) ? _sigs.FindAiPattern(cmdLine) : null;
            bool sigAi = sig != null && sig.IsAi;
            bool isScript = generic && !selfProt && (sigAi || aiPat != null) && (shell || !sigAi);

            string id = string.IsNullOrEmpty(exePath) ? ("proc:" + lowExe) : ("proc:" + exePath.ToLowerInvariant());
            bool hasOverride = _policy.Overrides.ContainsKey(id);
            if (sig == null && !isScript && !hasOverride && tunnel == null && !spoofed) return null;

            bool confirmedAi = !selfProt && (sigAi || isScript);
            // A saved rule does not turn a generic interpreter into AI.
            bool isAi = confirmedAi || (hasOverride && !selfProt && !generic);
            bool isRemote = tunnel != null || (sig != null && sig.IsRemoteAccess);
            string cat = isScript ? "ai_script" : (sig != null ? sig.Category : (tunnel != null ? "tunnel" : (spoofed ? "spoofing" : "overridden")));

            bool isSigned = false; string publisher = ""; string sha256 = "";
            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            {
                var info = GetCachedFileInfo(exePath);
                isSigned = info.IsSigned; publisher = info.Publisher; sha256 = info.Sha256;
            }

            int score = 0;
            var reasons = new List<string>();
            if (spoofed) { score += 45; reasons.Add("System name running from the wrong location (suspected masquerading)"); }
            if (tunnel != null) { score += 60; reasons.Add("Tunnel discovered: " + tunnel); }
            else if (isRemote) { score += 30; reasons.Add("Remote access: " + sig.Name); }
            if (isScript) { score += 25; reasons.Add("AI script (pattern: " + (aiPat ?? sig.Name) + ")"); }
            if (!isSigned && !string.IsNullOrEmpty(exePath)) { score += 25; reasons.Add("Unsigned binary"); }
            else if (isSigned && !_sigs.IsPublisherTrusted(publisher)) { score += 10; reasons.Add("Unknown publisher: " + publisher); }
            string lowParent = SuspendSafety.NormalizeName(parentName);
            if (lowParent == "cmd" || lowParent == "powershell" || lowParent == "pwsh" || lowParent == "wscript" || lowParent == "mshta")
            { score += 20; reasons.Add("Started via shell (" + parentName + ")"); }
            if (sig != null && (sig.Risk == "high" || sig.Risk == "critical")) score += 15;
            else if (sig != null && sig.Risk == "medium") score += 8;

            score = Math.Min(100, score);
            string riskLevel = score >= 60 ? "critical" : (score >= 40 ? "high" : (score >= 20 ? "medium" : "low"));
            string verdict = (isSigned && _sigs.IsPublisherTrusted(publisher) && score < 25) ? "trusted" : (score >= 40 ? "unsafe" : "unknown");
            var decision = _policy.Evaluate(id, isAi, selfProt, verdict);
            bool hashChanged = false;
            if (decision != null && decision.Status == EffectiveStatus.Allowlisted && !string.IsNullOrEmpty(sha256))
            {
                string savedHash = _policy.GetAllowedSha256(id);
                if (!string.IsNullOrEmpty(savedHash) && !string.Equals(savedHash, sha256, StringComparison.OrdinalIgnoreCase))
                {
                    hashChanged = true;
                    reasons.Add("Binary SHA-256 changed since allowlist rule was saved");
                }
            }
            return new ProcessFinding
            {
                HashChangedSinceAllow = hashChanged,
                Id = id, Pid = pid, ParentPid = parentPid, ParentName = parentName, Name = exeName, ExePath = exePath,
                CommandLine = cmdLine, Category = cat, IsAi = isAi, IsConfirmedAi = confirmedAi, IsRemoteAccess = isRemote,
                IsTunnel = tunnel != null, IsSelfProtected = selfProt, IsSigned = isSigned,
                Publisher = isSigned ? publisher : "Unsigned", Sha256 = sha256, RiskScore = score, RiskLevel = riskLevel,
                Verdict = verdict, Reason = reasons.Count > 0 ? string.Join(" · ", reasons) : (sig != null ? sig.Name : "Monitored AI process"),
                Decision = decision
            };
        }

        private FileSigCacheEntry GetCachedFileInfo(string path)
        {
            DateTime mtime = DateTime.MinValue;
            try { mtime = File.GetLastWriteTimeUtc(path); } catch { }

            FileSigCacheEntry existing;
            if (_fileCache.TryGetValue(path, out existing) && existing.LastWriteUtc == mtime)
                return existing;

            string pub;
            bool signed = NativeProcessOps.VerifyAuthenticode(path, out pub);
            string hash = ComputeSha256(path);
            var entry = new FileSigCacheEntry { LastWriteUtc = mtime, IsSigned = signed, Publisher = pub ?? "", Sha256 = hash };
            _fileCache[path] = entry;
            return entry;
        }

        private static string ComputeSha256(string path)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var sha = SHA256.Create())
                {
                    byte[] h = sha.ComputeHash(fs);
                    var sb = new StringBuilder(64);
                    foreach (byte b in h) sb.Append(b.ToString("x2"));
                    return sb.ToString();
                }
            }
            catch { return ""; }
        }

        private class WmiProcMeta
        {
            public string ExePath;
            public string CommandLine;
            public int ParentPid;
        }

        private static Dictionary<int, WmiProcMeta> QueryWmiProcessMeta(out string error)
        {
            var dict = new Dictionary<int, WmiProcMeta>();
            error = null;
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT ProcessId, ParentProcessId, ExecutablePath, CommandLine FROM Win32_Process"))
                using (var results = searcher.Get())
                {
                    foreach (ManagementObject obj in results)
                    {
                        try
                        {
                            int pid = Convert.ToInt32(obj["ProcessId"]);
                            int ppid = obj["ParentProcessId"] != null ? Convert.ToInt32(obj["ParentProcessId"]) : 0;
                            dict[pid] = new WmiProcMeta
                            {
                                ParentPid = ppid,
                                ExePath = obj["ExecutablePath"] != null ? obj["ExecutablePath"].ToString() : "",
                                CommandLine = obj["CommandLine"] != null ? obj["CommandLine"].ToString() : ""
                            };
                        }
                        catch { }
                    }
                }
            }
            catch (Exception ex) { error = ex.Message; }
            return dict;
        }
    }

    /// <summary>
    /// v2.1.1: Decides whether a process must never be frozen with NtSuspendProcess.
    /// GUI / Chromium / WebView2 / Electron / Copilot / Windows shell & Defender processes
    /// hold windows, hotkeys and DWM/explorer ties; freezing them stalls the whole desktop.
    /// </summary>
    public static class SuspendSafety
    {
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        // Substring match on the lowercase process name (without path).
        private static readonly string[] GuiOrIntegratedTokens =
        {
            "copilot", "msedge", "webview", "chrome", "brave", "firefox", "opera", "vivaldi",
            "defender", "msmpeng", "nissrv", "securityhealth", "smartscreen",
            "searchhost", "searchapp", "shellexperiencehost", "startmenuexperiencehost",
            "widgetboard", "widgetservice", "widgets", "applicationframehost",
            "workloadsessionshost", "aixhost", "electron", "cursor", "claude", "chatgpt", "kimi",
            "explorer", "dwm", "sihost", "textinputhost", "runtimebroker", "systemsettings",
            "lockapp", "dllhost", "taskmgr", "notepad", "teams", "slack", "discord", "code",
            "grok", "hashago", "lm studio", "lmstudio", "jan", "msty", "anythingllm", "gpt4all",
            "perplexity", "gemini", "poe", "windsurf", "antigravity", "mstsc", "anydesk", "teamviewer"
        };

        // Exact names that are too short for substring matching.
        private static readonly HashSet<string> GuiExactNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "code", "cursor", "jan", "poe", "opera", "brave"
        };

        // Pure headless / CLI / daemon AI engines that are safe to pause (only if they own no window).
        private static readonly string[] HeadlessEngineTokens =
        {
            "ollama", "llama-server", "llama_server", "llamafile", "vllm", "koboldcpp", "text-generation",
            "whisper-server", "rpc-server"
        };

        public static string NormalizeName(string name)
        {
            string n = (name ?? "").Trim().ToLowerInvariant();
            int cut = n.LastIndexOfAny(new[] { '\\', '/' });
            if (cut >= 0) n = n.Substring(cut + 1);
            if (n.EndsWith(".exe")) n = n.Substring(0, n.Length - 4);
            return n;
        }

        public static bool IsDefenderComponent(string name, string exePath)
        {
            string n = NormalizeName(name);
            if (n.Contains("defender") || n == "msmpeng" || n == "nissrv" || n == "securityhealthservice" ||
                n == "securityhealthsystray" || n == "smartscreen" || n == "mssense" || n == "mpcmdrun")
                return true;
            string p = (exePath ?? "").ToLowerInvariant();
            return p.Contains(@"\windows defender\") || p.Contains(@"\microsoft\windows defender\") ||
                   p.Contains(@"\windows defender advanced threat protection\");
        }

        public static bool IsHeadlessEngineName(string name)
        {
            string n = NormalizeName(name);
            foreach (var t in HeadlessEngineTokens)
                if (n.Contains(t)) return true;
            return false;
        }

        public static bool IsGuiOrSystemIntegratedName(string name, string exePath)
        {
            if (IsDefenderComponent(name, exePath)) return true;
            string n = NormalizeName(name);
            if (n.Length == 0) return false;
            if (IsHeadlessEngineName(n)) return false;
            if (GuiExactNames.Contains(n)) return true;
            foreach (var t in GuiOrIntegratedTokens)
            {
                if (t == "code" || t == "jan" || t == "poe" || t == "opera" || t == "brave" || t == "cursor") continue; // exact only
                if (n.Contains(t)) return true;
            }
            string p = (exePath ?? "").ToLowerInvariant();
            if (p.Contains(@"\windowsapps\") || p.Contains(@"\windows\systemapps\") || p.Contains(@"\windows\immersivecontrolpanel\"))
                return true;
            return false;
        }

        /// <summary>Pure decision used by self-tests: name/path + known window handle.</summary>
        public static bool IsUnsafeToSuspend(string name, string exePath, IntPtr mainWindowHandle)
        {
            if (IsDefenderComponent(name, exePath)) return true;
            if (mainWindowHandle != IntPtr.Zero) return true;
            if (IsGuiOrSystemIntegratedName(name, exePath)) return true;
            return false;
        }

        public static bool IsUnsafeToSuspend(ProcessFinding pf)
        {
            if (pf == null) return true;
            if (pf.IsSelfProtected) return true;
            if (IsUnsafeToSuspend(pf.Name, pf.ExePath, IntPtr.Zero)) return true;
            return OwnsTopLevelWindow(pf.Pid);
        }

        public static bool IsUnsafeToSuspendPid(int pid)
        {
            string name = "";
            string path = "";
            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    name = p.ProcessName;
                    try { if (p.MainModule != null) path = p.MainModule.FileName ?? ""; } catch { }
                    if (p.MainWindowHandle != IntPtr.Zero) return true;
                }
            }
            catch { }
            if (IsUnsafeToSuspend(name, path, IntPtr.Zero)) return true;
            return OwnsTopLevelWindow(pid);
        }

        /// <summary>True if the process owns any visible top-level window (or a hidden WinForms/WPF main window).</summary>
        public static bool OwnsTopLevelWindow(int pid)
        {
            if (pid <= 4) return false;
            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    if (p.MainWindowHandle != IntPtr.Zero) return true;
                }
            }
            catch { }

            bool found = false;
            try
            {
                EnumWindows(delegate(IntPtr h, IntPtr l)
                {
                    uint wpid;
                    GetWindowThreadProcessId(h, out wpid);
                    if (wpid != (uint)pid) return true;
                    if (IsWindowVisible(h)) { found = true; return false; }
                    var sb = new StringBuilder(128);
                    GetClassName(h, sb, 128);
                    string cls = sb.ToString();
                    if (cls.StartsWith("WindowsForms10.Window", StringComparison.OrdinalIgnoreCase) ||
                        cls.StartsWith("HwndWrapper[", StringComparison.OrdinalIgnoreCase) ||
                        cls.StartsWith("Chrome_WidgetWin", StringComparison.OrdinalIgnoreCase))
                    {
                        found = true;
                        return false;
                    }
                    return true;
                }, IntPtr.Zero);
            }
            catch { }
            return found;
        }
    }
}
