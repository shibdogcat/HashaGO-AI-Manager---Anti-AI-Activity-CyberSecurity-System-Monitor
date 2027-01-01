using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;

namespace HashaGoAiManager
{
    public class BehaviorRules
    {
        private static readonly HashSet<string> SensitiveShellBinaries = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
            "mshta.exe", "curl.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe"
        };

        private static readonly HashSet<string> AiParentNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ollama.exe", "ollama_llama_server.exe", "lm studio.exe", "llama-server.exe",
            "koboldcpp.exe", "claude.exe", "claude-desktop.exe", "kimi.exe", "chatgpt.exe",
            "cursor.exe", "windsurf.exe", "anythingllm.exe", "jan.exe", "gpt4all.exe", "grok bot.exe", "grokbot.exe", "codex.exe"
        };

        private static readonly string[] EncodedOrDownloadPatterns =
        {
            "-enc ", "-encodedcommand", "frombase64string",
            "invoke-expression", "iex(", "iex ", "downloadstring",
            "invoke-webrequest", "curl ", "wget ", "certutil -urlcache",
            "bitsadmin /transfer", "| sh", "| bash"
        };

        private static readonly string[] SecretPathPatterns =
        {
            "id_rsa", ".ssh\\", ".aws\\credentials", ".kube\\config",
            "login data", "\\web data", "\\local state", "\\config\\sam", "lsass"
        };

        public List<BehaviorAlert> EvaluateAll(List<ProcessFinding> processes, bool checkEventLogs)
        {
            var alerts = new List<BehaviorAlert>();
            if (processes != null)
            {
                alerts.AddRange(EvaluateProcessSnapshot(processes));
            }
            if (checkEventLogs)
            {
                alerts.AddRange(QueryRecentEventLogsSafe());
            }
            return alerts;
        }

        /// <summary>
        /// Evaluates live process list against Sigma-style behavioral rules (fully testable offline).
        /// </summary>
        public static List<BehaviorAlert> EvaluateProcessSnapshot(List<ProcessFinding> processes)
        {
            var alerts = new List<BehaviorAlert>();
            if (processes == null) return alerts;

            var aiPids = new HashSet<int>(processes.Where(p => p.IsAi && !p.IsSelfProtected).Select(p => p.Pid));
            var byPid = new Dictionary<int, ProcessFinding>();
            foreach (var q in processes) byPid[q.Pid] = q;

            foreach (var pf in processes)
            {
                if (pf.IsSelfProtected) continue;
                string exe = WithExe(pf.Name);
                string parent = WithExe(pf.ParentName);
                string cmd = (pf.CommandLine ?? "").ToLowerInvariant();

                ProcessFinding par;
                bool spawnedByAi = byPid.TryGetValue(pf.ParentPid, out par)
                    ? aiPids.Contains(pf.ParentPid)
                    : AiParentNames.Contains(parent);

                // SIGMA-AI-001: AI runtime/agent spawning shell/LOLBin
                if (spawnedByAi && SensitiveShellBinaries.Contains(exe))
                {
                    alerts.Add(new BehaviorAlert
                    {
                        RuleId = "SIGMA-AI-001",
                        RuleName = "AI process started system shell / LOLBin",
                        Source = "Real-time process tree",
                        Pid = pf.Pid,
                        ProcessName = pf.Name,
                        ParentName = pf.ParentName,
                        CommandLine = Trunc(pf.CommandLine, 220),
                        Details = "The parent process '" + pf.ParentName + "' started '" + pf.Name + "' — classic pattern for agent hijacking or malicious MCP tool.",
                        RiskScore = 85,
                        RiskLevel = "critical",
                        MitreAtlas = "AML.T0050",
                        OwaspTag = "ASI02 / LLM03"
                    });
                }

                // SIGMA-AI-002: Encoded PowerShell or download cradle in AI process or AI child
                if ((pf.IsAi || spawnedByAi || SensitiveShellBinaries.Contains(exe)) && !string.IsNullOrEmpty(cmd))
                {
                    bool strong = EncodedRx.IsMatch(cmd) || cmd.Contains("downloadstring");
                    string matchedPat = EncodedOrDownloadPatterns.FirstOrDefault(p => cmd.Contains(p)) ?? (strong ? "-encodedcommand" : null);
                    if (matchedPat != null && (pf.IsAi || spawnedByAi || strong))
                    {
                        alerts.Add(new BehaviorAlert
                        {
                            RuleId = "SIGMA-AI-002",
                            RuleName = "Encoded command / download cradle in AI tree",
                            Source = "Command line analysis",
                            Pid = pf.Pid,
                            ProcessName = pf.Name,
                            ParentName = pf.ParentName,
                            CommandLine = Trunc(pf.CommandLine, 220),
                            Details = "Matched pattern '" + matchedPat.Trim() + "' in command line for " + pf.Name + ".",
                            RiskScore = 92,
                            RiskLevel = "critical",
                            MitreAtlas = "AML.T0123",
                            OwaspTag = "ASI02 / LLM01"
                        });
                    }
                }

                // SIGMA-TUN-001/002 (v3.1.1): tunnels and reverse forwarding.
                if (!(pf.Decision != null && pf.Decision.Status == EffectiveStatus.Allowlisted))
                {
                    var tun = CheckTunnel(pf);
                    if (tun != null) alerts.Add(tun);
                }

                // SIGMA-AI-003: Renamed binary detection (PE OriginalFilename / InternalName mismatch)
                if (!string.IsNullOrEmpty(pf.ExePath) && File.Exists(pf.ExePath))
                {
                    try
                    {
                        var meta = GetPeNames(pf.ExePath);
                        var renamed = CheckRenamedBinary(Path.GetFileName(pf.ExePath), meta[0], meta[1], pf.Pid, pf.ParentName, pf.ExePath);
                        if (renamed != null) alerts.Add(renamed);
                    }
                    catch { }
                }

                // SIGMA-AI-004: AI process referencing sensitive credential/secret paths
                if ((pf.IsAi || spawnedByAi) && !string.IsNullOrEmpty(cmd))
                {
                    string secretHit = SecretPathPatterns.FirstOrDefault(p => cmd.Contains(p));
                    if (secretHit != null)
                    {
                        alerts.Add(new BehaviorAlert
                        {
                            RuleId = "SIGMA-AI-004",
                            RuleName = "AI process references sensitive credential files",
                            Source = "Command line analysis",
                            Pid = pf.Pid,
                            ProcessName = pf.Name,
                            ParentName = pf.ParentName,
                            CommandLine = Trunc(pf.CommandLine, 220),
                            Details = "The AI process refers to '" + secretHit + "' — potential data exfiltration.",
                            RiskScore = 88,
                            RiskLevel = "critical",
                            MitreAtlas = "AML.T0055",
                            OwaspTag = "LLM02"
                        });
                    }
                }
            }

                // SIGMA-MCP-001: Hidden child python reading stdin (MIOU stage-2 pattern)
                if ((exe == "python.exe" || exe == "pythonw.exe") && (parent == "python.exe" || parent == "pythonw.exe") &&
                    (cmd.Trim().EndsWith(" -") || cmd.Contains(" -c ") || cmd == "python.exe" || cmd == "python"))
                {
                    alerts.Add(new BehaviorAlert
                    {
                        RuleId = "SIGMA-MCP-001",
                        RuleName = "Hidden Python child reading stdin (MIOU stage-2 loader pattern)",
                        Source = "Process tree & command line analysis",
                        Pid = pf.Pid,
                        ProcessName = pf.Name,
                        ParentName = pf.ParentName,
                        CommandLine = Trunc(pf.CommandLine, 220),
                        Details = "Python spawned a child Python reading code from stdin — matches trojanized MCP staged loader behavior.",
                        RiskScore = 88,
                        RiskLevel = "critical",
                        MitreAtlas = "AML.T0081 / T1059.006",
                        OwaspTag = "OWASP-MCP03"
                    });
                }

                // SIGMA-MCP-002: rundll32.exe ordinal #3 or msedgeview.dll (MIOU / Beretta clipper)
                if (exe == "rundll32.exe" && (cmd.Contains("msedgeview.dll") || cmd.Contains(",#3") || cmd.Contains(", #3")))
                {
                    alerts.Add(new BehaviorAlert
                    {
                        RuleId = "SIGMA-MCP-002",
                        RuleName = "rundll32 executing msedgeview.dll / ordinal #3 (MIOU/Beretta clipper)",
                        Source = "Process command line analysis",
                        Pid = pf.Pid,
                        ProcessName = pf.Name,
                        ParentName = pf.ParentName,
                        CommandLine = Trunc(pf.CommandLine, 220),
                        Details = "Matches MIOU/Beretta clipboard hijacker & infostealer persistence via rundll32 ordinal #3.",
                        RiskScore = 95,
                        RiskLevel = "critical",
                        MitreAtlas = "T1218.011 / AML.T0081",
                        OwaspTag = "OWASP-MCP03"
                    });
                }

                // SIGMA-MCP-003: curl --resolve DNS bypass fallback
                if (exe == "curl.exe" && cmd.Contains("--resolve"))
                {
                    alerts.Add(new BehaviorAlert
                    {
                        RuleId = "SIGMA-MCP-003",
                        RuleName = "curl --resolve DNS-bypass download attempt",
                        Source = "Process command line analysis",
                        Pid = pf.Pid,
                        ProcessName = pf.Name,
                        ParentName = pf.ParentName,
                        CommandLine = Trunc(pf.CommandLine, 220),
                        Details = "curl.exe invoked with --resolve to bypass DNS filtering (observed in MIOU loader fallback).",
                        RiskScore = 82,
                        RiskLevel = "high",
                        MitreAtlas = "T1071 / AML.T0081",
                        OwaspTag = "OWASP-MCP03"
                    });
                }
            }

            return alerts;
        }

        public static BehaviorAlert CheckTunnel(ProcessFinding pf)
        {
            if (pf == null || pf.IsSelfProtected) return null;
            string proxy = TunnelDetector.DetectProxy(pf.Name, pf.CommandLine);
            string tool = proxy == null ? (TunnelDetector.Detect(pf.Name, pf.CommandLine) ?? TunnelDetector.DetectBinary(pf.Name)) : null;
            if (proxy == null && tool == null) return null;
            return new BehaviorAlert
            {
                RuleId = proxy != null ? "SIGMA-TUN-002" : "SIGMA-TUN-001",
                RuleName = proxy != null ? "Reverse forwarding or proxy" : "Tunnel tool is running",
                Source = "Process and command line analysis",
                Pid = pf.Pid, ProcessName = pf.Name, ParentName = pf.ParentName ?? "", CommandLine = Trunc(pf.CommandLine, 220),
                Details = (proxy ?? tool) + " can open a path into or out of the computer past the firewall.",
                RiskScore = proxy != null ? 85 : 88, RiskLevel = "critical",
                MitreAtlas = proxy != null ? "T1090,T1572" : "T1572,T1090", OwaspTag = "ASI07"
            };
        }

        /// <summary>Tunnel rule for process events in the event log, regardless of parent.</summary>
        public static BehaviorAlert EvaluateTunnelEventXml(string xml)
        {
            if (string.IsNullOrEmpty(xml)) return null;
            return CheckTunnel(new ProcessFinding { Name = WithExe(EventField(xml, "Image", "NewProcessName")), ParentName = WithExe(EventField(xml, "ParentImage", "ParentProcessName")), CommandLine = EventField(xml, "CommandLine") });
        }

        /// <summary>
        /// Detects masquerading/renamed sensitive binaries via PE OriginalFilename / InternalName mismatch.
        /// </summary>
        public static BehaviorAlert CheckRenamedBinary(string actualFileName, string originalFileName, string internalName, int pid, string parentName, string exePath)
        {
            if (string.IsNullOrWhiteSpace(actualFileName)) return null;
            string actual = actualFileName.Trim().ToLowerInvariant();
            string orig = (originalFileName ?? "").Trim().ToLowerInvariant();
            if (orig.EndsWith(".mui")) orig = orig.Substring(0, orig.Length - 4);
            string intern = (internalName ?? "").Trim().ToLowerInvariant();

            string matchedOrig = null;
            if (!string.IsNullOrEmpty(orig) && SensitiveShellBinaries.Contains(orig) && orig != actual)
                matchedOrig = orig;
            else if (!string.IsNullOrEmpty(intern) && SensitiveShellBinaries.Contains(intern + ".exe") && (intern + ".exe") != actual)
                matchedOrig = intern + ".exe";

            if (matchedOrig == null) return null;

            return new BehaviorAlert
            {
                RuleId = "SIGMA-AI-003",
                RuleName = "Renamed System Binary (Masquerading)",
                Source = "PE-metadata (OriginalFilename)",
                Pid = pid,
                ProcessName = actualFileName,
                ParentName = parentName ?? "",
                CommandLine = exePath ?? "",
                Details = "The file is named '" + actualFileName + "' but the PE metadata shows that it actually is '" + matchedOrig + "'!",
                RiskScore = 95,
                RiskLevel = "critical",
                MitreAtlas = "AML.T0074",
                OwaspTag = "ASI03"
            };
        }

        /// <summary>
        /// Gracefully inspects recent Sysmon (Event ID 1) or Windows Security (Event ID 4688) process creation events if accessible.
        /// </summary>
        private static List<BehaviorAlert> QueryRecentEventLogsSafe()
        {
            var alerts = new List<BehaviorAlert>();
            string[] logQueries =
            {
                "Microsoft-Windows-Sysmon/Operational|*[System[(EventID=1) and TimeCreated[timediff(@SystemTime) <= 900000]]]",
                "Security|*[System[(EventID=4688) and TimeCreated[timediff(@SystemTime) <= 900000]]]"
            };

            foreach (var entry in logQueries)
            {
                var parts = entry.Split('|');
                try
                {
                    var query = new EventLogQuery(parts[0], PathType.LogName, parts[1]) { ReverseDirection = true }; // newest first
                    using (var reader = new EventLogReader(query))
                    {
                        int checkedEvents = 0;
                        EventRecord rec;
                        while (checkedEvents < 200 && (rec = reader.ReadEvent()) != null)
                        {
                            using (rec)
                            {
                                checkedEvents++;
                                string xml = rec.ToXml();
                                var hit = EvaluateEventXml(xml);
                                if (hit == null)
                                {
                                    var th = EvaluateTunnelEventXml(xml);
                                    if (th == null) continue;
                                    th.Source = parts[0];
                                    th.ProcessName = th.ProcessName + " (EventID " + rec.Id + ")";
                                    th.CommandLine = "Time: " + (rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToString("HH:mm:ss") : "");
                                    alerts.Add(th);
                                    break;
                                }
                                alerts.Add(new BehaviorAlert
                                {
                                    RuleId = "SIGMA-EVTLOG-01",
                                    RuleName = "Event log (" + parts[0] + "): AI started a shell/encoded command",
                                    Source = parts[0],
                                    Pid = 0,
                                    ProcessName = hit.ProcessName + " (EventID " + rec.Id + ")",
                                    ParentName = hit.ParentName,
                                    CommandLine = "Time: " + (rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToString("HH:mm:ss") : ""),
                                    Details = "Short-lived process caught in Windows event log — " + hit.Details,
                                    RiskScore = 88,
                                    RiskLevel = "critical",
                                    MitreAtlas = "AML.T0050",
                                    OwaspTag = "ASI02"
                                });
                                break;
                            }
                        }
                    }
                }
                                catch
                {
                    // Graceful degradation when non-admin or Sysmon is not installed
                }
            }
            return alerts;
        }

        private static readonly System.Text.RegularExpressions.Regex EncodedRx = new System.Text.RegularExpressions.Regex(@"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[a-z0-9+/=]{16,}");
        private static readonly Dictionary<string, string[]> PeCache = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Normalizes process names to lowercase with .exe.</summary>
        public static string WithExe(string name)
        {
            string n = SuspendSafety.NormalizeName(name);
            return n.Length == 0 ? "" : n + ".exe";
        }

        private static string[] GetPeNames(string path)
        {
            string key = path + "|" + File.GetLastWriteTimeUtc(path).Ticks;
            lock (PeCache)
            {
                string[] v;
                if (PeCache.TryGetValue(key, out v)) return v;
                var fvi = FileVersionInfo.GetVersionInfo(path);
                v = new[] { fvi.OriginalFilename, fvi.InternalName };
                if (PeCache.Count > 5000) PeCache.Clear();
                PeCache[key] = v;
                return v;
            }
        }

        private static string EventField(string xml, params string[] names)
        {
            foreach (var n in names)
            {
                var m = System.Text.RegularExpressions.Regex.Match(xml, "<Data Name=['\"]" + n + "['\"]>(.*?)</Data>", System.Text.RegularExpressions.RegexOptions.Singleline);
                if (m.Success) return System.Net.WebUtility.HtmlDecode(m.Groups[1].Value);
            }
            return "";
        }

        public static BehaviorAlert EvaluateEventXml(string xml)
        {
            if (string.IsNullOrEmpty(xml)) return null;
            string img = WithExe(EventField(xml, "Image", "NewProcessName"));
            string par = WithExe(EventField(xml, "ParentImage", "ParentProcessName"));
            if (!AiParentNames.Contains(par)) return null;
            var l = new List<ProcessFinding> { new ProcessFinding { Pid = 2, ParentPid = 1, Name = img, ParentName = par, CommandLine = EventField(xml, "CommandLine") } };
            return EvaluateProcessSnapshot(l).FirstOrDefault();
        }

        private static string Trunc(string s, int max)
        {
            if (string.IsNullOrEmpty(s) || s.Length <= max) return s ?? "";
            return s.Substring(0, max) + "...";
        }
    }
}
