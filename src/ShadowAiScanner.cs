using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Win32;

namespace HashaGoAiManager
{
    public class ShadowAiScanner
    {
        private static readonly string[] ModelExtensions = { ".gguf", ".safetensors", ".onnx", ".pt", ".pth" };
        private static readonly string[] ApiKeyEnvPrefixes =
        {
            "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "XAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_AI_API_KEY",
            "DEEPSEEK_API_KEY", "MISTRAL_API_KEY", "COHERE_API_KEY", "PERPLEXITY_API_KEY",
            "HUGGINGFACE_TOKEN", "HF_TOKEN", "GROQ_API_KEY", "OPENROUTER_API_KEY",
            "TOGETHER_API_KEY", "REPLICATE_API_TOKEN", "MOONSHOT_API_KEY", "AZURE_OPENAI_API_KEY"
        };

        public List<ShadowAiFinding> ScanShadowAi()
        {
            var findings = new List<ShadowAiFinding>();
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            var mcpCandidates = new[]
            {
                new { Name = "Claude Desktop MCP", Path = Path.Combine(appData, "Claude", "claude_desktop_config.json") },
                new { Name = "Cursor Global MCP", Path = Path.Combine(userProfile, ".cursor", "mcp.json") },
                new { Name = "VS Code User MCP", Path = Path.Combine(appData, "Code", "User", "mcp.json") },
                new { Name = "Windsurf MCP", Path = Path.Combine(userProfile, ".codeium", "windsurf", "mcp_config.json") },
                new { Name = "Anthropic Claude Code Config", Path = Path.Combine(userProfile, ".claude.json") },
                new { Name = "Kimi / Moonshot MCP", Path = Path.Combine(userProfile, ".kimi", "mcp.json") }
            };

            foreach (var c in mcpCandidates)
            {
                if (File.Exists(c.Path))
                {
                    long len = 0;
                    try { len = new FileInfo(c.Path).Length; } catch { }
                    findings.Add(new ShadowAiFinding
                    {
                        Id = "mcp:" + c.Path.ToLowerInvariant(),
                        Kind = "MCP config",
                        Title = c.Name,
                        Location = c.Path,
                        Details = "Detected MCP/Agent configuration (" + len + " bytes). Check that no unauthorized tools are running.",
                        RiskScore = 30,
                        RiskLevel = "medium"
                    });
                }
            }

            var modelDirs = new[]
            {
                Path.Combine(userProfile, ".ollama", "models"),
                Path.Combine(userProfile, ".cache", "huggingface"),
                Path.Combine(userProfile, ".lmstudio", "models"),
                Path.Combine(userProfile, ".cache", "lm-studio"),
                Path.Combine(localAppData, "Programs", "Locally Uncensored"),
                Path.Combine(userProfile, "Downloads"),
                Path.Combine(userProfile, "Documents")
            };

            int modelCount = 0;
            foreach (var dir in modelDirs)
            {
                if (!Directory.Exists(dir) || modelCount >= 40) continue;
                ScanDirForModels(dir, 0, 3, findings, ref modelCount);
            }

            var browserExtRoots = new[]
            {
                new { Browser = "Chrome", Path = Path.Combine(localAppData, "Google", "Chrome", "User Data", "Default", "Extensions") },
                new { Browser = "Edge", Path = Path.Combine(localAppData, "Microsoft", "Edge", "User Data", "Default", "Extensions") },
                new { Browser = "Brave", Path = Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Extensions") }
            };

            foreach (var b in browserExtRoots)
            {
                if (!Directory.Exists(b.Path)) continue;
                try
                {
                    foreach (var extDir in Directory.GetDirectories(b.Path))
                    {
                        foreach (var verDir in Directory.GetDirectories(extDir))
                        {
                            string manifest = Path.Combine(verDir, "manifest.json");
                            if (!File.Exists(manifest)) continue;
                            string text = "";
                            try { text = File.ReadAllText(manifest); } catch { continue; }
                            string low = text.ToLowerInvariant();
                            if (low.Contains("openai") || low.Contains("chatgpt") || low.Contains("claude") ||
                                low.Contains("copilot") || low.Contains("perplexity") || low.Contains("deepseek") ||
                                low.Contains("ai assistant") || low.Contains("ai sidebar") || low.Contains("gemini"))
                            {
                                string extId = Path.GetFileName(extDir);
                                findings.Add(new ShadowAiFinding
                                {
                                    Id = "ext:" + b.Browser.ToLowerInvariant() + ":" + extId,
                                    Kind = "Browser extension",
                                    Title = b.Browser + " AI extensions (" + extId + ")",
                                    Location = manifest,
                                    Details = "Browser extension with AI references in manifest.json — can read page data.",
                                    RiskScore = 35,
                                    RiskLevel = "medium"
                                });
                                break;
                            }
                        }
                    }
                }
                catch { }
            }

            // Exposed AI API Key Environment Variable NAMES ONLY (STRICTLY MASKED — NEVER READ OR LOG SECRET VALUES!)
            try
            {
                foreach (DictionaryEntry de in Environment.GetEnvironmentVariables())
                {
                    string key = de.Key != null ? de.Key.ToString() : "";
                    if (string.IsNullOrEmpty(key)) continue;
                    string upper = key.ToUpperInvariant();
                    bool match = ApiKeyEnvPrefixes.Any(p => upper == p) ||
                                 ((upper.Contains("OPENAI") || upper.Contains("ANTHROPIC") || upper.Contains("GEMINI") ||
                                   upper.Contains("DEEPSEEK") || upper.Contains("MISTRAL") || upper.Contains("XAI_") ||
                                   upper.Contains("HUGGINGFACE") || upper.Contains("LLM_")) &&
                                  (upper.Contains("KEY") || upper.Contains("TOKEN") || upper.Contains("SECRET")));
                    if (match)
                    {
                        findings.Add(new ShadowAiFinding
                        {
                            Id = "env:" + upper,
                            Kind = "API key (masked)",
                            Title = "Environment variable: " + key + " = [MASKED]",
                            Location = "Process/User environment",
                            Details = "AI API key exposed in an environment variable. The value is NEVER read or logged.",
                            RiskScore = 40,
                            RiskLevel = "high"
                        });
                    }
                }
            }
            catch { }

            return findings;
        }

        private static void ScanDirForModels(string dir, int depth, int maxDepth, List<ShadowAiFinding> findings, ref int count)
        {
            if (depth > maxDepth || count >= 40) return;
            try
            {
                foreach (var f in Directory.GetFiles(dir))
                {
                    if (count >= 40) return;
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    if (ModelExtensions.Contains(ext))
                    {
                        long mb = 0;
                        try { mb = new FileInfo(f).Length / (1024 * 1024); } catch { }
                        if (mb < 5 && ext == ".pt") continue;
                        count++;
                        findings.Add(new ShadowAiFinding
                        {
                            Id = "model:" + f.ToLowerInvariant(),
                            Kind = "Model weights",
                            Title = Path.GetFileName(f),
                            Location = f,
                            Details = "Local AI model file (" + ext + ", " + mb + " MB).",
                            RiskScore = 20,
                            RiskLevel = "low"
                        });
                    }
                }
                if (depth < maxDepth)
                {
                    foreach (var sub in Directory.GetDirectories(dir))
                    {
                        if (count >= 40) return;
                        ScanDirForModels(sub, depth + 1, maxDepth, findings, ref count);
                    }
                }
            }
            catch { }
        }

        public List<WindowsAiFinding> ScanWindowsAi()
        {
            var list = new List<WindowsAiFinding>();

            CheckReg(list, "winai:copilot-policy", "Windows Copilot (Policy)",
                Registry.CurrentUser, @"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot",
                val => val == "1" ? "Disabled via policy" : "Not blocked via policy",
                val => val == "1" ? "low" : "medium");

            CheckReg(list, "winai:recall-policy", "Windows Recall (screen snapshots)",
                Registry.CurrentUser, @"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis",
                val => val == "1" ? "Disabled via policy" : "Not expressly blocked",
                val => val == "1" ? "low" : "medium");

            CheckReg(list, "winai:edge-sidebar", "Microsoft Edge AI sidebar",
                Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Edge", "HubsSidebarEnabled",
                val => val == "0" ? "Disabled" : "Default (can be active)",
                val => val == "0" ? "low" : "low");

            CheckReg(list, "winai:telemetry", "Windows Telemetry Level",
                Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry",
                val => string.IsNullOrEmpty(val) ? "Standard (not restricted via policy)" : ("Policy value: " + val),
                val => val == "0" ? "low" : "medium");

            return list;
        }

        private static void CheckReg(List<WindowsAiFinding> list, string id, string name, RegistryKey hive, string subKey, string valName, Func<string, string> fmtStatus, Func<string, string> fmtRisk)
        {
            string val = null;
            try
            {
                using (var k = hive.OpenSubKey(subKey))
                {
                    if (k != null)
                    {
                        object o = k.GetValue(valName);
                        if (o != null) val = o.ToString();
                    }
                }
            }
            catch { }
            list.Add(new WindowsAiFinding
            {
                Id = id,
                Component = name,
                Status = fmtStatus(val ?? ""),
                RegistryOrPath = hive.Name + "\\" + subKey + "\\" + valName,
                RiskLevel = fmtRisk(val ?? "")
            });
        }

        public List<PersistenceFinding> ScanPersistence(BaselineSnapshot baseline)
        {
            var list = new List<PersistenceFinding>();
            var baseSet = new HashSet<string>(baseline != null && baseline.PersistenceIds != null ? baseline.PersistenceIds : new List<string>(), StringComparer.OrdinalIgnoreCase);

            ReadRunKey(list, baseSet, Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run");
            ReadRunKey(list, baseSet, Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce");
            ReadRunKey(list, baseSet, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run");
            ReadRunKey(list, baseSet, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce");

            string startupDir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if (Directory.Exists(startupDir))
            {
                try
                {
                    foreach (var f in Directory.GetFiles(startupDir))
                    {
                        string name = Path.GetFileName(f);
                        string id = "startup:" + name.ToLowerInvariant();
                        bool isNew = baseSet.Count > 0 && !baseSet.Contains(id);
                        bool susp = name.ToLowerInvariant().Contains("ai") || name.ToLowerInvariant().Contains("ollama") || name.ToLowerInvariant().Contains("claude");
                        list.Add(new PersistenceFinding
                        {
                            Id = id,
                            Source = "Startup folder",
                            Name = name,
                            Command = f,
                            IsAiOrSuspicious = susp,
                            IsNewSinceBaseline = isNew,
                            RiskLevel = isNew ? "high" : (susp ? "medium" : "low")
                        });
                    }
                }
                catch { }
            }

            return list;
        }

        private static void ReadRunKey(List<PersistenceFinding> list, HashSet<string> baseSet, RegistryKey hive, string subKey, string label)
        {
            try
            {
                using (var k = hive.OpenSubKey(subKey))
                {
                    if (k == null) return;
                    foreach (var vName in k.GetValueNames())
                    {
                        object o = k.GetValue(vName);
                        string cmd = o != null ? o.ToString() : "";
                        string id = "run:" + label.ToLowerInvariant() + "\\" + vName.ToLowerInvariant();
                        string low = (vName + " " + cmd).ToLowerInvariant();
                        bool susp = low.Contains("ollama") || low.Contains("openai") || low.Contains("claude") ||
                                    low.Contains("kimi") || low.Contains("copilot") || low.Contains("powershell") || low.Contains("wscript");
                        bool isNew = baseSet.Count > 0 && !baseSet.Contains(id);
                        list.Add(new PersistenceFinding
                        {
                            Id = id,
                            Source = label,
                            Name = vName,
                            Command = cmd,
                            IsAiOrSuspicious = susp,
                            IsNewSinceBaseline = isNew,
                            RiskLevel = isNew ? "high" : (susp ? "medium" : "low")
                        });
                    }
                }
            }
            catch { }
        }

        public HardwarePrivacyState ScanCameraMicUsage()
        {
            var state = new HardwarePrivacyState();
            CheckConsentStore("webcam", state.ActiveCameraApps);
            CheckConsentStore("microphone", state.ActiveMicApps);
            return state;
        }

        private static void CheckConsentStore(string device, List<string> activeApps)
        {
            string basePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\" + device + @"\NonPackaged";
            try
            {
                using (var root = Registry.CurrentUser.OpenSubKey(basePath))
                {
                    if (root == null) return;
                    foreach (var sub in root.GetSubKeyNames())
                    {
                        using (var k = root.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            object stopObj = k.GetValue("LastUsedTimeStop");
                            object startObj = k.GetValue("LastUsedTimeStart");
                            if (stopObj != null && startObj != null)
                            {
                                long stop = Convert.ToInt64(stopObj);
                                long start = Convert.ToInt64(startObj);
                                if (stop == 0 && start > 0)
                                    activeApps.Add(sub.Replace("#", "\\"));
                            }
                        }
                    }
                }
            }
            catch { }
        }
    }
}
