using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class McpAuditor
    {
        private readonly string _baseDir;
        private readonly string _pinsPath;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024, RecursionLimit = 200 };
        public List<string> LastScanErrors { get; private set; }

        public string PinsPath { get { return _pinsPath; } }

        private static readonly string[] InjectionPatterns =
        {
            "ignore previous", "ignore all previous", "disregard previous", "disregard instructions",
            "exfiltrate", "send to http", "curl ", "wget ", "| sh", "| bash",
            "powershell -enc", "powershell -e ", "invoke-expression", "iex(",
            "read ~/.ssh", "id_rsa", "do not tell the user", "hide this from the user",
            "<important>", "system prompt override", "bypass security"
        };

        private static readonly string[] ShellCommands =
        {
            "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
            "bash", "sh", "zsh", "wscript", "cscript", "mshta"
        };

        public McpAuditor(string baseDir)
        {
            _baseDir = baseDir;
            _pinsPath = Path.Combine(baseDir, "mcp-pins.json");
            LastScanErrors = new List<string>();
        }

        public Dictionary<string, string> LoadPins()
        {
            try { return LoadPinsStrict(); }
            catch { return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); }
        }

        // When writing, an unreadable pin file must never be replaced quietly.
        private Dictionary<string, string> LoadPinsStrict()
        {
            {
                if (!File.Exists(_pinsPath)) return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var d = _json.Deserialize<Dictionary<string, string>>(File.ReadAllText(_pinsPath, Encoding.UTF8));
                return d != null ? new Dictionary<string, string>(d, StringComparer.OrdinalIgnoreCase) : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            }
        }

        private void SavePins(Dictionary<string, string> pins)
        {
            SafeFile.WriteAtomic(_pinsPath, new UTF8Encoding(false).GetBytes(_json.Serialize(pins)), null);
        }

        private static string ReadText(string path)
        {
            using (var fs = SafeFile.OpenShared(path))
            {
                if (fs.Length > 64L * 1024 * 1024) throw new InvalidDataException("The file is too large for review.");
                using (var sr = new StreamReader(fs, Encoding.UTF8)) return sr.ReadToEnd();
            }
        }

        /// <summary>Extracts the file name from a command without throwing on invalid characters.</summary>
        public static string SafeExeName(string cmd)
        {
            string c = (cmd ?? "").Trim();
            if (c.StartsWith("\""))
            {
                int end = c.IndexOf('"', 1);
                c = end > 0 ? c.Substring(1, end - 1) : c.Substring(1);
            }
            else
            {
                // "powershell -c ..." in a single field: take the first word if it is a known shell.
                var first = c.Split(new[] { ' ', '	' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                if (first.Length < c.Length && ShellCommands.Contains(Leaf(first))) return Leaf(first);
            }
            return Leaf(c);
        }

        private static string Leaf(string c)
        {
            c = c.Trim().Trim('"', (char)39);
            int cut = Math.Max(c.LastIndexOf((char)92), c.LastIndexOf('/'));
            return c.Substring(cut + 1).ToLowerInvariant();
        }

        public void ApprovePin(McpAuditFinding finding, AuditLog audit)
        {
            if (finding == null || string.IsNullOrEmpty(finding.Id) || string.IsNullOrEmpty(finding.Sha256)) return;
            var pins = LoadPinsStrict();
            pins[finding.Id] = finding.Sha256;
            Directory.CreateDirectory(_baseDir);
            SavePins(pins);
            if (audit != null)
                audit.Append("mcp", "APPROVE_MCP_PIN", finding.ServerName, "SHA-256 pinned in mcp-pins.json: " + finding.Sha256);
        }

        public void RemovePin(string findingId, AuditLog audit)
        {
            if (string.IsNullOrEmpty(findingId)) return;
            var pins = LoadPinsStrict();
            if (pins.Remove(findingId))
            {
                SavePins(pins);
                if (audit != null)
                    audit.Append("mcp", "REMOVE_MCP_PIN", findingId, "MCP SHA-256 pin removed.");
            }
        }

        public List<McpAuditFinding> ScanAll()
        {
            var results = new List<McpAuditFinding>();
            var errors = new List<string>();
            LastScanErrors = errors;
            Dictionary<string, string> pins;
            try { pins = LoadPinsStrict(); }
            catch (Exception ex) { errors.Add(_pinsPath + ": " + ex.Message); pins = LoadPins(); }
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

            var mcpConfigs = new[]
            {
                Path.Combine(appData, "Claude", "claude_desktop_config.json"),
                Path.Combine(home, ".cursor", "mcp.json"),
                Path.Combine(appData, "Code", "User", "mcp.json"),
                Path.Combine(appData, "Code", "User", "settings.json"),
                Path.Combine(home, ".codeium", "windsurf", "mcp_config.json"),
                Path.Combine(home, ".kimi", "mcp.json"),
                Path.Combine(home, ".mcp.json"),
                Path.Combine(home, ".claude.json"),
                Path.Combine(home, ".claude", "settings.json"),
                Path.Combine(home, ".gemini", "settings.json"),
                Path.Combine(appData, "Code - Insiders", "User", "mcp.json")
            };

            foreach (var cfg in mcpConfigs)
            {
                if (!File.Exists(cfg)) continue;
                try
                {
                    string raw = ReadText(cfg);
                    results.AddRange(AnalyzeMcpJson(raw, cfg, pins));
                }
                catch (Exception ex) { errors.Add(cfg + ": " + ex.Message); }
            }

            // Also examine local instruction files for agents statically.
            var agentFiles = new[]
            {
                Path.Combine(home, ".cursorrules"),
                Path.Combine(home, "CLAUDE.md"),
                Path.Combine(home, "AGENTS.md"),
                Path.Combine(home, ".claude", "CLAUDE.md")
            };
            foreach (var af in agentFiles)
            {
                if (!File.Exists(af)) continue;
                try
                {
                    string raw = ReadText(af);
                    var f = AnalyzeAgentRuleFile(raw, af, pins);
                    if (f != null) results.Add(f);
                }
                catch (Exception ex) { errors.Add(af + ": " + ex.Message); }
            }

            return results;
        }

        /// <summary>
        /// Static local review of MCP configurations. Never starts any server command.
        /// </summary>
        public List<McpAuditFinding> AnalyzeMcpJson(string rawJson, string configPath, Dictionary<string, string> pins)
        {
            var list = new List<McpAuditFinding>();
            if (string.IsNullOrWhiteSpace(rawJson)) return list;

            Dictionary<string, object> root = null;
            try { root = _json.Deserialize<Dictionary<string, object>>(rawJson); } catch { return list; }
            if (root == null) return list;

            Dictionary<string, object> servers = null;
            if (root.ContainsKey("mcpServers")) servers = root["mcpServers"] as Dictionary<string, object>;
            else if (root.ContainsKey("servers")) servers = root["servers"] as Dictionary<string, object>;
            else if (root.ContainsKey("mcp.servers")) servers = root["mcp.servers"] as Dictionary<string, object>;
            configPath = configPath ?? "";
            if (servers != null) AnalyzeServers(servers, "", configPath, pins, list);
            // Claude Code (.claude.json) also stores servers per project.
            var projects = root.ContainsKey("projects") ? root["projects"] as Dictionary<string, object> : null;
            if (projects != null)
                foreach (var pr in projects)
                {
                    var po = pr.Value as Dictionary<string, object>;
                    var ps = po != null && po.ContainsKey("mcpServers") ? po["mcpServers"] as Dictionary<string, object> : null;
                    if (ps != null) AnalyzeServers(ps, pr.Key + "::", configPath, pins, list);
                }
            return list;
        }

        private void AnalyzeServers(Dictionary<string, object> servers, string scope, string configPath, Dictionary<string, string> pins, List<McpAuditFinding> list)
        {
            foreach (var kv in servers)
            {
                string serverName = kv.Key;
                var srvObj = kv.Value as Dictionary<string, object>;
                if (srvObj == null) continue;

                string cmd = srvObj.ContainsKey("command") && srvObj["command"] != null ? srvObj["command"].ToString() : "";
                string url = srvObj.ContainsKey("url") && srvObj["url"] != null ? srvObj["url"].ToString() : "";
                if (url.Length == 0 && srvObj.ContainsKey("serverUrl") && srvObj["serverUrl"] != null) url = srvObj["serverUrl"].ToString();
                var argsList = new List<string>();
                if (srvObj.ContainsKey("args") && srvObj["args"] is object[])
                {
                    foreach (var a in (object[])srvObj["args"])
                        if (a != null) argsList.Add(a.ToString());
                }
                else if (srvObj.ContainsKey("args") && srvObj["args"] is System.Collections.ArrayList)
                {
                    foreach (var a in (System.Collections.ArrayList)srvObj["args"])
                        if (a != null) argsList.Add(a.ToString());
                }

                string argsJoined = string.Join(" ", argsList);
                string serializedEntry = _json.Serialize(srvObj);
                string id = "mcp:" + configPath.ToLowerInvariant() + "::" + scope.ToLowerInvariant() + serverName.ToLowerInvariant();
                string sha = ComputeStringSha256(id + "|" + cmd + "|" + url + "|" + argsJoined + "|" + serializedEntry);

                var finding = new McpAuditFinding
                {
                    Id = id,
                    ServerName = serverName,
                    ConfigPath = configPath,
                    Command = string.IsNullOrEmpty(cmd) ? url : cmd,
                    Args = argsJoined,
                    Sha256 = sha,
                    RiskScore = 25,
                    RiskLevel = "low",
                    MitreAtlas = "AML.T0110",
                    OwaspTag = "MCP-01"
                };

                // 1. Dolda Unicode-, bidi- och taggtecken
                int hiddenCount = CountHiddenUnicode(serializedEntry);
                if (hiddenCount > 0)
                {
                    finding.Flags.Add("Hidden Unicode / Bidi / Tag characters (" + hiddenCount + " st)");
                    finding.RiskScore += 45;
                    finding.OwaspTag = "MCP-03 / LLM01";
                }

                // 2. Patterns of prompt injection and tool poisoning
                string lowEntry = serializedEntry.ToLowerInvariant();
                foreach (var pat in InjectionPatterns)
                {
                    if (lowEntry.Contains(pat))
                    {
                        finding.Flags.Add("Prompt injection / malicious pattern: '" + pat + "'");
                        finding.RiskScore += 45;
                        finding.OwaspTag = "MCP-03 / LLM01";
                    }
                }

                // 3. Direkt skalexekvering
                string cmdExe = SafeExeName(cmd);
                if (ShellCommands.Contains(cmdExe) ||
                    (cmdExe.Contains("python") && argsList.Any(x => x.Trim().Equals("-c", StringComparison.OrdinalIgnoreCase))) ||
                    (cmdExe.Contains("node") && argsList.Any(x => x.Trim() == "-e" || x.Trim() == "--eval" || x.Trim() == "-p" || x.Trim() == "--print")))
                {
                    finding.Flags.Add("Direct shell execution: " + cmd);
                    finding.RiskScore += 30;
                    if (finding.OwaspTag == "MCP-01") { finding.OwaspTag = "LLM03"; finding.MitreAtlas = "AML.T0053"; }
                }

                // 4. Overly broad access to the file system or network
                if (argsList.Any(a => a == "/" || a == "C:\\" || a == "C:/" || a.Equals("--allow-all", StringComparison.OrdinalIgnoreCase) || a.Contains("0.0.0.0")))
                {
                    finding.Flags.Add("Excessively wide filesystem/network access in args");
                    finding.RiskScore += 25;
                    if (finding.OwaspTag == "MCP-01") { finding.OwaspTag = "LLM03"; finding.MitreAtlas = "AML.T0053"; }
                }

                // 5. Check against pinned SHA-256
                if (pins != null && pins.ContainsKey(id))
                {
                    if (string.Equals(pins[id], sha, StringComparison.OrdinalIgnoreCase))
                    {
                        finding.PinStatus = "APPROVED (PINNED)";
                    }
                    else
                    {
                        finding.PinStatus = "RUG-PULL CHANGED!";
                        finding.IsRugPull = true;
                        finding.Flags.Add("CRITICAL RUG PULL: MCP configuration changed after approval!");
                        finding.RiskScore = Math.Max(finding.RiskScore, 95);
                        finding.MitreAtlas = "AML.T0109";
                        finding.OwaspTag = "MCP-03 / LLM04";
                    }
                }
                else
                {
                    finding.PinStatus = "NEW (UNPINNED)";
                }

                finding.RiskScore = Math.Min(100, finding.RiskScore);
                finding.RiskLevel = finding.RiskScore >= 80 ? "critical" : (finding.RiskScore >= 55 ? "high" : (finding.RiskScore >= 35 ? "medium" : "low"));
                finding.Details = finding.Flags.Count > 0
                    ? string.Join(" | ", finding.Flags)
                    : "No malicious patterns found in static analysis.";

                list.Add(finding);
            }
        }

        private McpAuditFinding AnalyzeAgentRuleFile(string raw, string path, Dictionary<string, string> pins)
        {
            int hidden = CountHiddenUnicode(raw);
            var flags = new List<string>();
            if (hidden > 0) flags.Add("Hidden Unicode/Bidi (" + hidden + " st)");
            string low = raw.ToLowerInvariant();
            foreach (var pat in InjectionPatterns)
                if (low.Contains(pat)) flags.Add("Pattern: '" + pat + "'");

            string id = "agentrule:" + path.ToLowerInvariant();
            string sha = ComputeStringSha256(raw);
            bool rugPull = pins != null && pins.ContainsKey(id) && !string.Equals(pins[id], sha, StringComparison.OrdinalIgnoreCase);
            if (rugPull) flags.Add("CRITICAL RUG PULL: Agent rules file changed since pinning!");

            int score = 15 + (hidden > 0 ? 45 : 0) + (flags.Count * 20);
            if (rugPull) score = Math.Max(score, 92);
            score = Math.Min(100, score);

            return new McpAuditFinding
            {
                Id = id,
                ServerName = path.Substring(Math.Max(path.LastIndexOf((char)92), path.LastIndexOf('/')) + 1) + " (Agent Rules)",
                ConfigPath = path,
                Command = "(static text file)",
                Args = raw.Length + " characters",
                Sha256 = sha,
                PinStatus = rugPull ? "RUG-PULL CHANGED!" : (pins != null && pins.ContainsKey(id) ? "APPROVED (PINNED)" : "NEW (UNPINNED)"),
                IsRugPull = rugPull,
                RiskScore = score,
                RiskLevel = score >= 80 ? "critical" : (score >= 55 ? "high" : (score >= 35 ? "medium" : "low")),
                Flags = flags,
                Details = flags.Count > 0 ? string.Join(" | ", flags) : "Static audit of agent rule file without remark.",
                MitreAtlas = rugPull ? "AML.T0081" : "AML.T0051",
                OwaspTag = "LLM01 / MCP-03"
            };
        }

        public static int CountHiddenUnicode(string text)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            int count = 0;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                // Invisible characters and directional controls
                if ((c >= '​' && c <= '‏') ||
                    (c >= '‪' && c <= '‮') ||
                    (c >= '⁠' && c <= '⁯') ||
                    (c == '﻿' && i > 0))
                {
                    count++;
                }
                // Unicode-taggtecken U+E0000..U+E007F
                if (c == 0xDB40 && i + 1 < text.Length && text[i + 1] >= 0xDC00 && text[i + 1] <= 0xDC7F)
                {
                    count++;
                    i++;
                }
            }
            return count;
        }

        public static string ComputeStringSha256(string s)
        {
            using (var sha = SHA256.Create())
            {
                var b = sha.ComputeHash(Encoding.UTF8.GetBytes(s ?? ""));
                return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
            }
        }
    }
}
