using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace HashaGoAiManager
{
    public class ProcessSignature
    {
        public string Id;
        public string Name;
        public string Category;
        public bool IsAi;
        public bool IsRemoteAccess;
        public string Risk;
        public List<string> ExeNames = new List<string>();
        public List<string> CmdPatterns = new List<string>();
        // Older keys in signatures.toml (path_contains, mode, remote_shell).
        public List<string> PathPatterns = new List<string>();
        public List<string> ModulePatterns = new List<string>();
        public string Mode = "";
        public bool IsRemoteShell;
        public bool IsExternal;
    }

    public class SignatureDb
    {
        public List<string> TrustedPublishers { get; private set; }
        public List<ProcessSignature> ProcessSignatures { get; private set; }
        public HashSet<int> AiPorts { get; private set; }
        public List<string> CloudAiBlockHosts { get; private set; }
        public List<string> PublicDohResolverIps { get; private set; }
        public List<string> MajorAiResolveDomains { get; private set; }
        public HashSet<string> TunnelProcessNames { get; private set; }
        public HashSet<string> SelfProtectedProcesses { get; private set; }

        public SignatureDb()
        {
            TrustedPublishers = new List<string>();
            ProcessSignatures = new List<ProcessSignature>();
            AiPorts = new HashSet<int> { 11434, 1234, 7860, 8000, 8080, 8188, 5000, 5001, 3000, 10086, 6333, 8888 };
            CloudAiBlockHosts = new List<string>
            {
                "api.openai.com", "chat.openai.com", "chatgpt.com", "openai.com",
                "api.anthropic.com", "claude.ai", "anthropic.com",
                "api.x.ai", "grok.com", "x.ai",
                "generativelanguage.googleapis.com", "aiplatform.googleapis.com", "gemini.google.com", "aistudio.google.com",
                "api.deepseek.com", "chat.deepseek.com",
                "api.mistral.ai", "chat.mistral.ai",
                "api.cohere.ai", "api.cohere.com",
                "api.perplexity.ai", "www.perplexity.ai",
                "api-inference.huggingface.co", "huggingface.co",
                "api.groq.com", "openrouter.ai", "api.together.xyz", "api.replicate.com",
                "copilot.microsoft.com", "sydney.bing.com", "edgeservices.bing.com",
                "api.moonshot.cn", "kimi.moonshot.cn", "kimi.com",
                "api.fireworks.ai", "api.cerebras.ai", "api.sambanova.ai",
                "telemetry.cursor.sh", "api2.cursor.sh", "api.githubcopilot.com", "copilot-proxy.githubusercontent.com",
                "failproxy.space", "api.failproxy.space", "nailproxy.space", "api.nailproxy.space", "shaftgaft.click", "spellmarketplace.club"
            };
            PublicDohResolverIps = new List<string>
            {
                "1.1.1.1", "1.0.0.1",
                "8.8.8.8", "8.8.4.4",
                "9.9.9.9", "149.112.112.112",
                "94.140.14.14", "94.140.15.15",
                "208.67.222.222", "208.67.220.220",
                "76.76.2.0", "76.76.10.0"
            };
            MajorAiResolveDomains = new List<string>
            {
                "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
                "api.deepseek.com", "api.mistral.ai", "api.x.ai",
                "api.groq.com", "openrouter.ai", "api.together.xyz",
                "api.cohere.ai", "huggingface.co", "api.perplexity.ai"
            };
            TunnelProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "ngrok.exe", "ngrok",
                "cloudflared.exe", "cloudflared",
                "frpc.exe", "frpc", "frps.exe",
                "bore.exe", "bore",
                "tailscaled.exe", "tailscaled",
                "localtunnel.exe", "lt.exe",
                "chisel.exe", "chisel",
                "rathole.exe", "rathole", "pagekite.exe", "pagekite", "frps", "localtunnel", "zrok.exe", "zrok", "pinggy.exe", "ligolo-agent.exe"
            };
            // v3.0.1: name candidates only — a name match is NEVER enough by itself.
            // IsSelfProtected() additionally verifies the executable path (anti-spoofing),
            // so a malicious AI cannot rename itself to svchost.exe / explorer.exe /
            // hashago-ai-manager.exe in Temp or AppData to evade detection.
            // "grok bot" removed: Grok Bot is an external AI client and MUST be detected.
            // powershell / pwsh / cmd removed: AI scripts run through shells must never be skipped.
            SelfProtectedProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "hashago-ai-manager", "hashago-ai-manager.exe",
                "explorer", "explorer.exe",
                "hashagoui", "hashagoui.exe",
                "hashagosysmon", "hashagosysmon.exe",
                "system", "idle", "smss", "csrss", "wininit", "services", "lsass", "svchost", "dwm", "winlogon", "fontdrvhost",
                "conhost", "taskmgr"
            };
            LoadBuiltInDefaults();
        }

        private void LoadBuiltInDefaults()
        {
            TrustedPublishers.AddRange(new[]
            {
                "Microsoft Corporation", "Microsoft Windows", "OpenAI", "Anthropic",
                "Google LLC", "NVIDIA Corporation", "Anysphere", "Ollama",
                "Moonshot", "北京月之暗面科技有限公司", "xAI", "GitHub", "Mozilla Corporation"
            });

            AddProc("ollama", "Ollama local LLM engine", "local_llm", true, false, "medium",
                new[] { "ollama.exe", "ollama_llama_server.exe", "ollama" }, new[] { "ollama serve", "ollama run" });
            AddProc("lm-studio", "LM Studio", "local_llm", true, false, "medium",
                new[] { "lm studio.exe", "lms.exe", "lmstudio.exe" }, new[] { "lm-studio" });
            AddProc("llama-cpp", "llama.cpp / local inference server", "local_llm", true, false, "medium",
                new[] { "llama-server.exe", "lu-llama-server.exe", "llama-cli.exe", "llama-run.exe", "koboldcpp.exe", "koboldcpp_nocuda.exe" },
                new[] { ".gguf", "llama_cpp", "llama-cpp", "llama-server", "koboldcpp" });
            AddProc("vllm-comfy", "Python AI / ComfyUI / WebUI / Agent", "ai_runtime", true, false, "high",
                new[] { "comfyui.exe", "vllm.exe" },
                new[] { "vllm", "comfyui", "oobabooga", "text-generation-webui", "stable-diffusion", "fooocus", "langchain", "autogen", "crewai", "mcp-server", "modelcontextprotocol", "transformers", "torch", "pytorch", "litellm", "aider", "open-webui", "mcp_server", "mcp server" });
            AddProc("claude-code", "Claude / Anthropic AI agent", "ai_agent", true, false, "medium",
                new[] { "claude.exe", "claude-desktop.exe" }, new[] { "@anthropic-ai", "claude-code", "anthropic" });
            AddProc("kimi", "Kimi / Moonshot AI client", "ai_client", true, false, "medium",
                new[] { "kimi.exe" }, new[] { "moonshot", "kimi-cli", "api.kimi" });
            AddProc("chatgpt-desktop", "ChatGPT / OpenAI client", "ai_client", true, false, "medium",
                new[] { "chatgpt.exe", "codex.exe" }, new[] { "openai" });
            AddProc("cursor-ide", "Cursor / Windsurf AI-IDE", "ai_ide", true, false, "medium",
                new[] { "cursor.exe", "windsurf.exe" }, new[] { "cursor-agent", "windsurf" });
            AddProc("copilot", "Microsoft Copilot / Windows AI", "windows_ai", true, false, "medium",
                new[] { "copilot.exe", "aixhost.exe", "workloadsessionshost.exe", "defenderaiplatformhost.exe" }, new[] { "copilot" });
            AddProc("jan-gpt4all", "Jan / GPT4All / AnythingLLM", "local_llm", true, false, "medium",
                new[] { "jan.exe", "gpt4all.exe", "anythingllm.exe", "msty.exe", "cherry studio.exe" }, new[] { "gpt4all", "anythingllm" });
            // v3.0.1: Grok Bot (xAI desktop assistant) is an external AI client — detected, never self-protected.
            AddProc("grok-bot", "Grok Bot (xAI assistant)", "ai_client", true, false, "medium",
                new[] { "grok bot.exe", "grokbot.exe", "grok.exe" }, new[] { "grok-bot", "api.x.ai" });
            AddProc("remote-access", "Remote Access / Tunnel / Remote Shell", "remote_access", false, true, "high",
                new[] { "anydesk.exe", "teamviewer.exe", "teamviewer_service.exe", "rustdesk.exe", "sshd.exe", "mstsc.exe", "ngrok.exe", "cloudflared.exe", "tailscaled.exe", "frpc.exe", "bore.exe", "vncserver.exe", "tvnserver.exe" },
                new[] { "enter-pssession", "new-pssession", "invoke-command -computername" });
        }

        private void AddProc(string id, string name, string cat, bool isAi, bool isRemote, string risk, string[] exes, string[] cmds)
        {
            ProcessSignatures.Add(new ProcessSignature
            {
                Id = id, Name = name, Category = cat, IsAi = isAi, IsRemoteAccess = isRemote, Risk = risk,
                ExeNames = new List<string>(exes), CmdPatterns = new List<string>(cmds)
            });
        }

        public string LastLoadError { get; private set; }

        public void LoadExternalToml(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
            try { LoadTomlText(File.ReadAllText(path, System.Text.Encoding.UTF8)); }
            catch (Exception ex) { LastLoadError = ex.Message; }
        }

        /// <summary>Reads signatures.toml, both new and older keys (cmdline_contains, path_contains, mode etc.).</summary>
        public void LoadTomlText(string text)
        {
            var lines = (text ?? "").Replace("\r\n", "\n").Split('\n');
            string section = "";
            ProcessSignature cur = null;
            string portVal = null, portConf = null;
            for (int li = 0; li < lines.Length; li++)
            {
                var line = lines[li].Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                if (line.StartsWith("["))
                {
                    CommitSignature(cur);
                    CommitPort(portVal, portConf);
                    cur = null; portVal = null; portConf = null;
                    section = line.Trim('[', ']').Trim().ToLowerInvariant();
                    if (section == "process") cur = new ProcessSignature { Category = "custom", Risk = "medium", IsExternal = true };
                    continue;
                }
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                string val = line.Substring(eq + 1).Trim();
                // Multiple-line lists.
                if (val.StartsWith("["))
                {
                    while (!ArrayClosed(val) && li + 1 < lines.Length)
                    {
                        string next = lines[++li].Trim();
                        if (!next.StartsWith("#")) val += " " + next;
                    }
                }
                bool flag = Unquote(val).Equals("true", StringComparison.OrdinalIgnoreCase);

                if (section == "publisher")
                {
                    var names = key == "name" ? new List<string> { Unquote(val) } : (key == "aliases" ? ParseStringArray(val) : new List<string>());
                    foreach (var s in names)
                        if (!string.IsNullOrEmpty(s) && !TrustedPublishers.Any(p => p.Equals(s, StringComparison.OrdinalIgnoreCase)))
                            TrustedPublishers.Add(s);
                }
                else if (section == "process" && cur != null)
                {
                    switch (key)
                    {
                        case "id": cur.Id = Unquote(val); break;
                        case "name": cur.Name = Unquote(val); break;
                        case "category": cur.Category = Unquote(val); break;
                        case "ai": cur.IsAi = flag; break;
                        case "risk": cur.Risk = NormalizeRisk(Unquote(val)); break;
                        case "mode": cur.Mode = Unquote(val).ToLowerInvariant(); break;
                        case "exe_names": cur.ExeNames.AddRange(ParseStringArray(val)); break;
                        case "cmd_patterns":
                        case "cmdline_contains": cur.CmdPatterns.AddRange(ParseStringArray(val)); break;
                        case "path_contains": cur.PathPatterns.AddRange(ParseStringArray(val)); break;
                        case "module_contains": cur.ModulePatterns.AddRange(ParseStringArray(val)); break;
                        case "remote_control":
                        case "remote_access": if (flag) cur.IsRemoteAccess = true; break;
                        case "remote_shell": if (flag) { cur.IsRemoteShell = true; cur.IsRemoteAccess = true; } break;
                    }
                }
                else if (section == "port")
                {
                    if (key == "port") portVal = Unquote(val);
                    else if (key == "confidence") portConf = Unquote(val).ToLowerInvariant();
                }
                else if (key == "block_hosts")
                {
                    foreach (var h in ParseStringArray(val))
                        if (LockdownEnforcer.IsValidHostName(h) && !CloudAiBlockHosts.Contains(h, StringComparer.OrdinalIgnoreCase))
                            CloudAiBlockHosts.Add(h);
                }
            }
            CommitSignature(cur);
            CommitPort(portVal, portConf);
        }

        private void CommitPort(string port, string conf)
        {
            int p;
            if (port != null && conf != "low" && int.TryParse(port, out p) && p > 0 && p < 65536) AiPorts.Add(p);
        }

        private void CommitSignature(ProcessSignature s)
        {
            if (s == null || string.IsNullOrEmpty(s.Id)) return;
            if (string.IsNullOrEmpty(s.Name)) s.Name = s.Id;
            string cat = (s.Category ?? "").ToLowerInvariant();
            if (!s.IsAi && (cat.StartsWith("remote") || cat == "tunnel")) s.IsRemoteAccess = true;
            if (cat == "remote_shell") s.IsRemoteShell = true;
            // Duplicates of built-in IDs are ignored as before.
            if (ProcessSignatures.Any(p => p.Id.Equals(s.Id, StringComparison.OrdinalIgnoreCase))) return;
            ProcessSignatures.Add(s);
        }

        public static string NormalizeRisk(string r)
        {
            switch ((r ?? "").Trim().ToLowerInvariant())
            {
                case "hog": case "h\u00f6g": case "high": return "high";
                case "lag": case "l\u00e5g": case "low": return "low";
                case "kritisk": case "critical": return "critical";
                default: return "medium";
            }
        }

        private static bool ArrayClosed(string v)
        {
            bool inQ = false; char q = '"';
            for (int i = 0; i < v.Length; i++)
            {
                char c = v[i];
                if (inQ) { if (c == '\\' && q == '"') i++; else if (c == q) inQ = false; }
                else if (c == '"' || c == '\'') { inQ = true; q = c; }
                else if (c == ']') return true;
                else if (c == '#') { int nl = v.IndexOf('\n', i); if (nl < 0) return false; }
            }
            return false;
        }

        private static string Unquote(string s)
        {
            s = (s ?? "").Trim();
            if (s.StartsWith("\"") || s.StartsWith("'"))
            {
                var l = ParseStringArray(s);
                return l.Count > 0 ? l[0] : "";
            }
            int h = s.IndexOf('#');
            return (h >= 0 ? s.Substring(0, h) : s).Trim();
        }

        private static List<string> ParseStringArray(string s)
        {
            var res = new List<string>();
            s = s ?? "";
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '#') break;
                if (c != '"' && c != '\'') continue;
                var sb = new System.Text.StringBuilder();
                for (i++; i < s.Length && s[i] != c; i++)
                {
                    if (c == '"' && s[i] == '\\' && i + 1 < s.Length)
                    {
                        char n = s[++i];
                        sb.Append(n == 'n' ? '\n' : n == 't' ? '\t' : n);
                    }
                    else sb.Append(s[i]);
                }
                if (sb.Length > 0) res.Add(sb.ToString());
            }
            return res;
        }

        private static readonly HashSet<string> GenericInterpreters = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "python", "pythonw", "python3", "py", "pyw", "node", "nodejs", "powershell", "powershell_ise", "pwsh",
            "cmd", "java", "javaw", "deno", "bun", "uv", "uvx", "wscript", "cscript", "ruby", "perl"
        };

        public static bool IsGenericInterpreter(string exeName)
        {
            string n = StripExe(exeName);
            return GenericInterpreters.Contains(n) || Regex.IsMatch(n, @"^python\d+(\.\d+)?w?$");
        }

        public static bool IsShell(string exeName)
        {
            string n = StripExe(exeName);
            return n == "powershell" || n == "powershell_ise" || n == "pwsh" || n == "cmd";
        }

        // Patterns that are too general to confirm AI alone.
        private static readonly HashSet<string> WeakPatterns = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "--model", "model", "recall", "agent", "server", "serve", "chat", "mcp", "llm", "torchlight" };

        // Pattern sufficient to recognize an unknown (non-interpreter) binary via the command line.
        private static readonly string[] StrongAiPatterns =
        { ".gguf", "ollama serve", "ollama run", "llama_cpp", "llama-server", "mcp-server", "modelcontextprotocol", "@anthropic-ai", "claude-code", "cursor-agent" };

        private static readonly string[] ExtraAiScriptPatterns =
        { "ollama", "llama.cpp", "llamafile", "openai", "anthropic", "langchain", "safetensors", "huggingface", "localai", "deepseek", "openrouter", "generativelanguage.googleapis.com", "api.mistral.ai", "api.groq.com", "gemini-cli", "@openai/codex", "fastmcp", "mcp.server" };

        /// <summary>Substring matching with word boundary at the beginning (so that "torch" does not hit in the middle of a word).</summary>
        public static bool PatternHit(string haystackLower, string pattern)
        {
            if (string.IsNullOrEmpty(haystackLower) || string.IsNullOrEmpty(pattern) || pattern.Length < 3) return false;
            string p = pattern.ToLowerInvariant();
            if (WeakPatterns.Contains(p)) return false;
            int idx = 0;
            while ((idx = haystackLower.IndexOf(p, idx, StringComparison.Ordinal)) >= 0)
            {
                bool startOk = idx == 0 || !char.IsLetterOrDigit(p[0]) || !char.IsLetterOrDigit(haystackLower[idx - 1]);
                int end = idx + p.Length;
                bool endOk = p.Length > 6 || end >= haystackLower.Length || !char.IsLetterOrDigit(p[p.Length - 1]) || !char.IsLetter(haystackLower[end]);
                if (startOk && endOk) return true;
                idx++;
            }
            return false;
        }

        /// <summary>Returns the first AI pattern in a command line, otherwise null.</summary>
        public string FindAiPattern(string cmdLine)
        {
            string cmd = (cmdLine ?? "").ToLowerInvariant();
            if (cmd.Length == 0) return null;
            foreach (var sig in ProcessSignatures)
                if (sig.IsAi)
                    foreach (var p in sig.CmdPatterns) if (PatternHit(cmd, p)) return p;
            foreach (var p in ExtraAiScriptPatterns) if (PatternHit(cmd, p)) return p;
            return null;
        }

        private static bool NameMatches(ProcessSignature sig, string exe)
        {
            foreach (var n in sig.ExeNames) if (StripExe(n) == exe) return true;
            return false;
        }

        private static bool IndicatorMatches(ProcessSignature sig, string cmd, string path)
        {
            bool anyCmd = sig.CmdPatterns.Any(p => PatternHit(cmd, p));
            string normPath = path.Replace('/', '\\');
            bool anyPath = sig.PathPatterns.Any(p =>
            {
                string q = p.ToLowerInvariant().Replace('/', '\\');
                return q.Length >= 3 && (normPath.Contains(q) || cmd.Replace('/', '\\').Contains(q));
            });
            if (sig.Mode == "all" && sig.CmdPatterns.Count > 0 && sig.PathPatterns.Count > 0) return anyCmd && anyPath;
            return anyCmd || anyPath;
        }

        private static bool RequiresIndicator(ProcessSignature sig)
        {
            return sig.Mode == "name_and_any_indicator" || (sig.Mode == "all" && (sig.CmdPatterns.Count > 0 || sig.PathPatterns.Count > 0));
        }

        public ProcessSignature MatchProcess(string exeName, string cmdLine)
        {
            return MatchProcess(exeName, cmdLine, "");
        }

        public ProcessSignature MatchProcess(string exeName, string cmdLine, string exePath)
        {
            string exe = StripExe(exeName);
            string cmd = (cmdLine ?? "").ToLowerInvariant();
            string path = (exePath ?? "").ToLowerInvariant();
            bool generic = IsGenericInterpreter(exe);

            // 1. Name hit. Generic interpreters always require an indicator in the command line.
            foreach (var sig in ProcessSignatures)
            {
                if (!NameMatches(sig, exe)) continue;
                if (generic || RequiresIndicator(sig)) { if (IndicatorMatches(sig, cmd, generic ? "" : path)) return sig; continue; }
                return sig;
            }
            // 2. Externa signaturer utan namnkrav (t.ex. enbart path_contains).
            foreach (var sig in ProcessSignatures)
            {
                if (sig.IsExternal && sig.ExeNames.Count == 0 && IndicatorMatches(sig, cmd, generic ? "" : path)) return sig;
            }
            if (cmd.Length == 0) return null;
            // 3. Built-in command line pattern.
            foreach (var sig in ProcessSignatures)
            {
                if (sig.IsExternal) continue;
                foreach (var p in sig.CmdPatterns)
                {
                    if (!PatternHit(cmd, p)) continue;
                    if (generic || !sig.IsAi || StrongAiPatterns.Contains(p)) return sig;
                }
            }
            if (!generic && StrongAiPatterns.Any(p => PatternHit(cmd, p)))
                return ProcessSignatures.FirstOrDefault(s => s.Id == "llama-cpp");
            return null;
        }

        /// <summary>True if a process carries a protected system name but runs from the wrong place.</summary>
        public bool IsSpoofedSystemName(string processName, string exePath, int pid)
        {
            string n = StripExe(processName);
            if (string.IsNullOrWhiteSpace(exePath)) return false;
            if (!(WindowsCoreNames.Contains(n) || n == "hashago-ai-manager")) return false;
            return !IsSelfProtected(processName, exePath, pid);
        }

        public bool IsPublisherTrusted(string publisher)
        {
            if (string.IsNullOrWhiteSpace(publisher)) return false;
            return TrustedPublishers.Any(tp => publisher.IndexOf(tp, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static string StripExe(string n)
        {
            n = (n ?? "").Trim().ToLowerInvariant();
            int cut = n.LastIndexOfAny(new[] { '\\', '/' });
            if (cut >= 0) n = n.Substring(cut + 1);
            if (n.EndsWith(".exe")) n = n.Substring(0, n.Length - 4);
            return n;
        }

        private static readonly HashSet<string> WindowsCoreNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "idle", "smss", "csrss", "wininit", "services", "lsass", "svchost", "dwm",
            "winlogon", "fontdrvhost", "conhost", "taskmgr", "explorer"
        };

        private static string NormalizePath(string p)
        {
            if (string.IsNullOrWhiteSpace(p)) return "";
            string t = p.Trim().Trim('"');
            if (t.StartsWith(@"\??\", StringComparison.Ordinal)) t = t.Substring(4);
            try { t = Path.GetFullPath(t); } catch { }
            return t.Replace('/', '\\');
        }

        /// <summary>Case-insensitive "path is inside directory" check (directory boundary respected).</summary>
        public static bool IsPathUnder(string exePath, string directory)
        {
            string p = NormalizePath(exePath);
            string d = NormalizePath(directory).TrimEnd('\\');
            if (p.Length == 0 || d.Length == 0) return false;
            return p.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase);
        }

        private static string WindowsDir()
        {
            string w = "";
            try { w = Environment.GetFolderPath(Environment.SpecialFolder.Windows); } catch { }
            return string.IsNullOrEmpty(w) ? @"C:\Windows" : w;
        }

        private static string BaseDir()
        {
            try { return AppDomain.CurrentDomain.BaseDirectory ?? ""; } catch { return ""; }
        }

        public bool IsSelfProtected(string processName, string exePath)
        {
            return IsSelfProtected(processName, exePath, -1);
        }

        /// <summary>
        /// v3.0.1 anti-spoofing: self-protection is granted by NAME + VERIFIED PATH, never by name alone.
        /// </summary>
        public bool IsSelfProtected(string processName, string exePath, int pid)
        {
            string n = StripExe(processName);
            if (n.Length == 0) return false;
            string path = (exePath ?? "").Trim();

            // Shells are never blindly self-protected (AI scripts may run through them).
            if (n == "powershell" || n == "pwsh" || n == "cmd") return false;

            if (n == "hashago-ai-manager")
            {
                try { if (pid > 0 && pid == System.Diagnostics.Process.GetCurrentProcess().Id) return true; } catch { }
                return IsPathUnder(path, BaseDir());
            }

            if (n == "hashagoui" || n == "hashagosysmon")
            {
                if (IsPathUnder(path, BaseDir())) return true;
                string norm = NormalizePath(path).ToLowerInvariant();
                return norm.Contains(@"\appdata\local\hashagoexpl\");
            }

            if (WindowsCoreNames.Contains(n))
            {
                // Inaccessible kernel / SYSTEM process (path cannot be read) -> genuine.
                if (path.Length == 0) return true;
                return IsPathUnder(path, WindowsDir());
            }

            // No folder-based blanket protection: anything else (incl. Grok Bot) is evaluated normally.
            return false;
        }
    }
}
