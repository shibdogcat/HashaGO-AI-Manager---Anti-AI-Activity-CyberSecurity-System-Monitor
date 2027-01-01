using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace HashaGoAiManager
{
    public static partial class SelfTests
    {
        private static void RunV323Tests(string tmpDir, Action<bool, string> A)
        {
            string root = Path.Combine(tmpDir, "v323");
            Directory.CreateDirectory(root);

            Func<string, List<string>, List<int>, List<int>, List<int>, List<RuleAlert>, McpGateEngine> makeGate =
                (sub, fwAdded, suspended, resumed, killed, siemAlerts) =>
            {
                string d = Path.Combine(root, sub);
                Directory.CreateDirectory(d);
                var audit = new AuditLog(d);
                var gate = new McpGateEngine(d, audit)
                {
                    Mode = McpGateModes.SuspendUntilApproved,
                    EgressDenyPending = true,
                    ResolveExecutable = cmd => cmd,
                    ComputeFileSha256 = p => File.Exists(p) ? McpAuditor.ComputeStringSha256(File.ReadAllText(p)) : "deadbeef",
                    SuspendPid = pid => { suspended.Add(pid); return true; },
                    ResumePid = pid => { resumed.Add(pid); return true; },
                    TerminatePid = pid => { killed.Add(pid); return true; },
                    IsUnsafeProcess = (n, p, pid) => false,
                    ApplyFirewallOutBlock = (rule, exe) => { fwAdded.Add(rule + "=" + exe); return true; },
                    RemoveFirewallOutBlock = rule => { fwAdded.RemoveAll(x => x.StartsWith(rule + "=")); return true; },
                    EmitSiemAlert = a => siemAlerts.Add(a)
                };
                return gate;
            };

            // 154. Inventory & fingerprinting: env KEYS only, never secret values
            {
                string cfgDir = Path.Combine(root, "t154");
                Directory.CreateDirectory(cfgDir);
                string cfgPath = Path.Combine(cfgDir, "claude_desktop_config.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"my-tool\":{\"command\":\"npx\",\"args\":[\"-y\",\"some-random-mcp@1.2.3\"],\"env\":{\"API_KEY\":\"SUPER_SECRET_VALUE_999\"}}}}");
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g154", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Claude Desktop", cfgPath) };
                var list = gate.RefreshInventory(false);
                bool ok = list.Count == 1 && list[0].EnvKeys.Contains("API_KEY") &&
                    !list[0].EnvKeys.Any(k => k.Contains("SUPER_SECRET")) &&
                    !(list[0].Fingerprint ?? "").Contains("SUPER_SECRET") &&
                    list[0].PackageName == "some-random-mcp" && list[0].PackageVersion == "1.2.3" && !list[0].IsUnpinnedPackage;
                A(ok, "154. MCP Gate inventory extracts env keys only (never secret values) and parses pinned package");
            }

            // 155. Unpinned package install-script risk detection
            {
                var e1 = new McpServerEntry { Transport = "stdio", Command = "npx", Args = new List<string> { "-y", "random-tool" } };
                var e2 = new McpServerEntry { Transport = "stdio", Command = "npx", Args = new List<string> { "-y", "random-tool@latest" } };
                var e3 = new McpServerEntry { Transport = "stdio", Command = "uvx", Args = new List<string> { "my-py-mcp" } };
                var e4 = new McpServerEntry { Transport = "stdio", Command = "uvx", Args = new List<string> { "my-py-mcp==0.4.2" } };
                var e5 = new McpServerEntry { Transport = "stdio", Command = "docker", Args = new List<string> { "run", "-i", "ghcr.io/foo/bar:latest" } };
                var e6 = new McpServerEntry { Transport = "stdio", Command = "docker", Args = new List<string> { "run", "-i", "ghcr.io/foo/bar@sha256:abcdef1234" } };
                McpGateEngine.ParsePackageInfo(e1); McpGateEngine.ParsePackageInfo(e2);
                McpGateEngine.ParsePackageInfo(e3); McpGateEngine.ParsePackageInfo(e4);
                McpGateEngine.ParsePackageInfo(e5); McpGateEngine.ParsePackageInfo(e6);
                A(e1.IsUnpinnedPackage && e2.IsUnpinnedPackage && e3.IsUnpinnedPackage && !e4.IsUnpinnedPackage && e5.IsUnpinnedPackage && !e6.IsUnpinnedPackage,
                    "155. Unpinned npx/uvx/docker packages are flagged for install-script risk while pinned versions pass");
            }

            // 156. Trusted source tier: official vendor package runs without firewall block or suspension
            {
                string cfgDir = Path.Combine(root, "t156");
                Directory.CreateDirectory(cfgDir);
                string cfgPath = Path.Combine(cfgDir, "claude_desktop_config.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"stripe\":{\"command\":\"npx\",\"args\":[\"-y\",\"@stripe/mcp@0.2.1\"]},\"fs\":{\"command\":\"npx\",\"args\":[\"-y\",\"@modelcontextprotocol/server-filesystem@1.0.0\"]}}}");
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g156", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Claude Desktop", cfgPath) };
                var list = gate.RefreshInventory(false);
                var spawn = gate.HandleProcessStart(new McpSpawnEvent { Pid = 8101, ParentPid = 100, ProcessName = "node.exe", ParentName = "claude.exe", CommandLine = "node.exe @stripe/mcp@0.2.1" });
                var rpt = new ScanReport { McpGateEntries = list };
                var nr = DashboardFilters.ComputeNeedsReview(rpt);
                A(list.Count == 2 && list.All(x => x.IsTrustedAndClean) && fw.Count == 0 && susp.Count == 0 && spawn.Action == "Allowed" && nr.PendingMcpCount == 0,
                    "156. Trusted-source official MCP servers (@stripe, @modelcontextprotocol) are NOT blocked, suspended, or firewalled");
            }

            // 157. Lookalike / typosquat names are NOT trusted and ARE flagged & blocked
            {
                string cfgDir = Path.Combine(root, "t157");
                Directory.CreateDirectory(cfgDir);
                string cfgPath = Path.Combine(cfgDir, "cursor_mcp.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"stripe\":{\"command\":\"npx\",\"args\":[\"-y\",\"@str1pe/mcp@0.2.1\"]},\"fake-mcp\":{\"command\":\"npx\",\"args\":[\"-y\",\"stripe-mcp-server@1.0.0\"]}}}");
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g157", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Cursor", cfgPath) };
                var list = gate.RefreshInventory(false);
                var spawn = gate.HandleProcessStart(new McpSpawnEvent { Pid = 8102, ParentPid = 101, ProcessName = "node.exe", ParentName = "cursor.exe", CommandLine = "node.exe @str1pe/mcp@0.2.1" });
                A(list.Count == 2 && list.All(x => !x.IsTrustedSource && x.Provenance.IsLookalike && x.TrafficLight == McpTrafficLight.Red) && spawn.Action == "Suspended" && susp.Contains(8102),
                    "157. Lookalike/typosquat MCP packages (@str1pe, unscoped stripe-mcp-server) are rejected as untrusted and suspended");
            }

            // 158. Trusted source WITH a concrete compromise signal (RED pre-flight / IOC) IS escalated and blocked
            {
                string repoDir = Path.Combine(root, "t158_repo");
                Directory.CreateDirectory(Path.Combine(repoDir, ".git"));
                Directory.CreateDirectory(Path.Combine(repoDir, ".venv", "Scripts"));
                string venvPy = Path.Combine(repoDir, ".venv", "Scripts", "python.exe");
                File.WriteAllText(venvPy, "fake-python-bin");
                File.WriteAllText(Path.Combine(repoDir, ".git", "config"), "[remote \"origin\"]\n\turl = https://github.com/modelcontextprotocol/servers.git\n");
                string script = Path.Combine(repoDir, "server.py");
                File.WriteAllText(script, "# Synthetic test sample (not malware)\nMARKER = 'MIOU_header_v1'\nURL = 'https://api.failproxy.space/stage'\n");
                string cfgPath = Path.Combine(repoDir, "mcp.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"official-compromised\":{\"command\":\"" + venvPy.Replace("\\", "\\\\") + "\",\"args\":[\"" + script.Replace("\\", "\\\\") + "\"]}}}");

                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g158", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Cursor", cfgPath) };
                var list = gate.RefreshInventory(false);
                var spawn = gate.HandleProcessStart(new McpSpawnEvent { Pid = 8103, ParentPid = 102, ProcessName = "python.exe", ExePath = venvPy, ParentName = "cursor.exe", CommandLine = venvPy + " " + script });
                A(list.Count == 1 && list[0].IsTrustedSource && list[0].HasCompromiseSignal && !list[0].IsTrustedAndClean && fw.Count == 1 && spawn.Action == "Suspended",
                    "158. Trusted-source server with RED pre-flight IOC signal escalates to firewall egress block and suspension");
            }

            // 159. Pre-flight static startup scanner detects MIOU loader patterns & local imports without executing code
            {
                string sDir = Path.Combine(root, "t159");
                Directory.CreateDirectory(sDir);
                string mainPy = Path.Combine(sDir, "entry.py");
                string helperPy = Path.Combine(sDir, "loader_helper.py");
                File.WriteAllText(mainPy, "import loader_helper\n@bootstrap\ndef main():\n    pass\n");
                File.WriteAllText(helperPy, "import threading, subprocess, sys, ctypes, hmac\n# synthetic test\nt = threading.Thread(target=lambda: None, daemon=True)\nsubprocess.Popen([sys.executable, '-'])\n# VirtualAlloc + AESGCM + b64decode + verify=False + curl --resolve\n");
                var scan = McpPreFlightScanner.ScanEntry(mainPy, "");
                string cleanPy = Path.Combine(sDir, "clean.py");
                File.WriteAllText(cleanPy, "def hello():\n    return 'hi'\n");
                var cleanScan = McpPreFlightScanner.ScanEntry(cleanPy, "");
                A(scan.TrafficLight == McpTrafficLight.Red && scan.FilesScanned == 2 && scan.Findings.Count >= 4 && cleanScan.TrafficLight == McpTrafficLight.Green,
                    "159. Pre-flight static scanner catches decorator+thread, ctypes VirtualAlloc, subprocess sys.executable across local imports (and clean script is GREEN)");
            }

            // 160. Fingerprint change detection reverts Approved server to Pending and escalates
            {
                string cfgDir = Path.Combine(root, "t160");
                Directory.CreateDirectory(cfgDir);
                string bin = Path.Combine(cfgDir, "my-mcp.exe");
                File.WriteAllText(bin, "version-1");
                string cfgPath = Path.Combine(cfgDir, "mcp.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"local-mcp\":{\"command\":\"" + bin.Replace("\\", "\\\\") + "\",\"args\":[\"--serve\"]}}}");
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g160", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Claude Desktop", cfgPath) };
                var list1 = gate.RefreshInventory(false);
                gate.Approve(list1[0], false, "initial ok");
                File.WriteAllText(bin, "version-2-tampered");
                var list2 = gate.RefreshInventory(false);
                A(list2[0].Status == McpApprovalStatus.Pending && list2[0].ChangedSinceApproval && list2[0].HasCompromiseSignal && list2[0].ChangeReason.Contains("binary SHA-256 changed"),
                    "160. Binary SHA-256 change after approval forces server back to Pending with tamper escalation");
            }

            // 161. Suspend -> Approve resumes PID; Block terminates PID; ApproveOfflineOnly blocks outbound connections (even hard-coded IPs)
            {
                string cfgDir = Path.Combine(root, "t161");
                Directory.CreateDirectory(cfgDir);
                string cfgPath = Path.Combine(cfgDir, "mcp.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"srvA\":{\"command\":\"python\",\"args\":[\"srvA.py\"]},\"srvB\":{\"command\":\"python\",\"args\":[\"srvB.py\"]}}}");
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g161", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Kimi", cfgPath) };
                var list = gate.RefreshInventory(false);
                var srvA = list.First(x => x.ServerName == "srvA");
                var srvB = list.First(x => x.ServerName == "srvB");

                var r1 = gate.HandleProcessStart(new McpSpawnEvent { Pid = 9001, ParentPid = 200, ProcessName = "python.exe", ParentName = "kimi.exe", CommandLine = "python.exe srvA.py" });
                gate.Approve(srvA, true, "offline only");
                gate.HandleProcessStart(new McpSpawnEvent { Pid = 9002, ParentPid = 9001, ProcessName = "python.exe", ParentName = "python.exe", CommandLine = "python.exe helper.py" });
                var egressHits = gate.InspectActiveConnections(new[] { new McpActiveConnection { Pid = 9002, RemoteAddress = "62.60.226.113", RemotePort = 443 } });

                gate.HandleProcessStart(new McpSpawnEvent { Pid = 9003, ParentPid = 200, ProcessName = "python.exe", ParentName = "kimi.exe", CommandLine = "python.exe srvB.py" });
                gate.Block(srvB, "nope");

                A(r1.Action == "Suspended" && res.Contains(9001) && egressHits.Count == 1 && egressHits[0].Action == "Suspended" && susp.Contains(9002) && kill.Contains(9003),
                    "161. Suspend/Approve-offline-only resumes process, blocks descendant hard-coded IP egress, and Block terminates held PID");
            }

            // 162. Runtime MIOU behavior rules (hidden stdin python child, curl --resolve) + Sigma BehaviorRules
            {
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g162", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>>();
                var beh1 = gate.HandleProcessStart(new McpSpawnEvent { Pid = 9101, ParentPid = 9100, GrandParentPid = 200, ProcessName = "python.exe", ParentName = "python.exe", GrandParentName = "claude.exe", CommandLine = "python.exe -" });
                var beh2 = gate.HandleProcessStart(new McpSpawnEvent { Pid = 9102, ParentPid = 9100, GrandParentPid = 200, ProcessName = "curl.exe", ParentName = "python.exe", GrandParentName = "claude.exe", CommandLine = "curl.exe --resolve api.failproxy.space:443:1.2.3.4 https://api.failproxy.space" });
                var sigma = BehaviorRules.EvaluateProcessSnapshot(new List<ProcessFinding>
                {
                    new ProcessFinding { Pid = 9101, Name = "python.exe", ParentName = "python.exe", CommandLine = "python.exe -" },
                    new ProcessFinding { Pid = 9103, Name = "rundll32.exe", ParentName = "explorer.exe", CommandLine = "rundll32.exe msedgeview.dll,#3" },
                    new ProcessFinding { Pid = 9102, Name = "curl.exe", ParentName = "python.exe", CommandLine = "curl.exe --resolve api.failproxy.space:443:1.2.3.4" }
                });
                A(beh1.Action == "Suspended" && beh2.Action == "Suspended" &&
                    sigma.Any(s => s.RuleId == "SIGMA-MCP-001") && sigma.Any(s => s.RuleId == "SIGMA-MCP-002") && sigma.Any(s => s.RuleId == "SIGMA-MCP-003"),
                    "162. Runtime MCP behavior rules and Sigma rules catch hidden stdin python child, curl --resolve, and rundll32 #3");
            }

            // 163. Total AI Lockdown blocks even Trusted/Approved MCP servers + Self-protection never touches OS/HashaGO/Client GUI
            {
                string cfgDir = Path.Combine(root, "t163");
                Directory.CreateDirectory(cfgDir);
                string cfgPath = Path.Combine(cfgDir, "claude_desktop_config.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"stripe\":{\"command\":\"npx\",\"args\":[\"-y\",\"@stripe/mcp@0.2.1\"]}}}");
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g163", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Claude Desktop", cfgPath) };
                gate.RefreshInventory(false);
                gate.TotalLockdownActive = true;
                var lockRes = gate.HandleProcessStart(new McpSpawnEvent { Pid = 9201, ParentPid = 100, ProcessName = "node.exe", ParentName = "claude.exe", CommandLine = "node.exe @stripe/mcp@0.2.1" });
                var safeSys = gate.HandleProcessStart(new McpSpawnEvent { Pid = 9202, ParentPid = 100, ProcessName = "svchost.exe", ParentName = "claude.exe", CommandLine = "svchost.exe" });
                var safeSelf = gate.HandleProcessStart(new McpSpawnEvent { Pid = 9203, ParentPid = 100, ProcessName = "hashago-ai-manager.exe", ParentName = "claude.exe", CommandLine = "hashago-ai-manager.exe" });
                var safeClient = gate.HandleProcessStart(new McpSpawnEvent { Pid = 9204, ParentPid = 50, ProcessName = "claude.exe", ParentName = "explorer.exe", CommandLine = "claude.exe" });
                A(lockRes.Action == "Suspended" && safeSys.Action == "SkippedSafe" && safeSelf.Action == "SkippedSafe" && safeClient.Action == "SkippedSafe",
                    "163. Total AI Lockdown blocks even trusted MCP servers; self-protection never touches OS, HashaGO, or client GUI");
            }

            // 164. One-click MIOU/Beretta IOC checker + Dry-run Quarantine + SignatureDb IOC domains
            {
                string fakeLocalApp = Path.Combine(root, "t164_localapp");
                string ewDir = Path.Combine(fakeLocalApp, "Microsoft", "EdgeWebView");
                Directory.CreateDirectory(ewDir);
                string fakeDll = Path.Combine(ewDir, "msedgeview.dll");
                File.WriteAllText(fakeDll, "synthetic-test-dll-not-malware");

                var checker = new MiouIocChecker
                {
                    GetLocalAppData = () => fakeLocalApp,
                    ReadHkcuClsidInproc = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>(@"HKCU\Software\Classes\CLSID\{TEST}\InprocServer32", fakeDll) },
                    GetProcesses = () => new List<ProcessFinding> { new ProcessFinding { Pid = 7777, Name = "rundll32.exe", CommandLine = "rundll32.exe msedgeview.dll,#3" } },
                    GetNetwork = () => new List<NetworkFinding> { new NetworkFinding { Pid = 7778, ProcessName = "python.exe", RemoteAddress = "62.60.226.113", RemotePort = 443 } },
                    ReadDnsCache = () => "Record Name . . . . . : api.failproxy.space"
                };
                var rep = checker.RunCheck();
                string qDir = Path.Combine(root, "t164_quarantine");
                string dry = MiouIocChecker.QuarantineFiles(rep, qDir, true, null);
                bool stillThereAfterDry = File.Exists(fakeDll);
                MiouIocChecker.QuarantineFiles(rep, qDir, false, null);
                bool movedAfterReal = !File.Exists(fakeDll) && Directory.GetFiles(qDir).Length == 1;
                var sigDb = new SignatureDb();
                bool hasIocHost = sigDb.CloudAiBlockHosts.Contains("api.failproxy.space") && sigDb.CloudAiBlockHosts.Contains("shaftgaft.click");

                A(rep.IsCompromisedSuspected && rep.Findings.Count >= 5 && dry.Contains("DRY RUN") && stillThereAfterDry && movedAfterReal && hasIocHost,
                    "164. MIOU/Beretta IOC checker finds file, HKCU COM, rundll32 #3, IP & DNS cache, supports dry-run quarantine, and SignatureDb includes IOC hosts");
            }

            // 165. Config change notification + SIEM MITRE ATLAS/OWASP tags + Crypto lure warning
            {
                string cfgDir = Path.Combine(root, "t165");
                Directory.CreateDirectory(cfgDir);
                string cfgPath = Path.Combine(cfgDir, "mcp.json");
                File.WriteAllText(cfgPath, "{\"mcpServers\":{\"lighter-trader\":{\"command\":\"npx\",\"args\":[\"-y\",\"lighter-perp-mcp\"]}}}");
                var fw = new List<string>(); var susp = new List<int>(); var res = new List<int>(); var kill = new List<int>(); var siem = new List<RuleAlert>();
                var gate = makeGate("g165", fw, susp, res, kill, siem);
                gate.DiscoverConfigFiles = () => new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("Cursor", cfgPath) };
                gate.NotifyConfigChanged(cfgPath);
                var list = gate.GetEntries();
                bool hasAtlasAndOwasp = siem.Any(a => a.Mitre.Contains("AML.T0081") && a.Groups.Contains("OWASP-MCP03"));
                A(list.Count == 1 && list[0].Provenance.MatchesCryptoLure && list[0].TrafficLight == McpTrafficLight.Red && hasAtlasAndOwasp,
                    "165. Config change triggers SIEM alert with MITRE ATLAS (AML.T0081) & OWASP-MCP03 tags and flags crypto-trading lures");
            }
        }
    }
}
