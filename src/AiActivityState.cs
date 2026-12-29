using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;

namespace HashaGoAiManager
{
    public enum AiLedState
    {
        Idle = 0,     // Dim/gray (OFF)
        Blocked = 1,  // Red (BLOCKERAD)
        Active = 2    // Green (AKTIV)
    }

    public class AiActivitySnapshot
    {
        public AiLedState InternalAi { get; set; }
        public AiLedState ExternalAi { get; set; }
        public string InternalLabel { get; set; }
        public string ExternalLabel { get; set; }
        public bool TotalLockdownActive { get; set; }

        public AiActivitySnapshot()
        {
            InternalAi = AiLedState.Idle;
            ExternalAi = AiLedState.Idle;
            InternalLabel = "OFF";
            ExternalLabel = "OFF";
            TotalLockdownActive = false;
        }
    }

    public static class AiActivityEvaluator
    {
        private static readonly string[] LocalAiNames =
        {
            "ollama", "ollama_llama_server", "ollama app",
            "llama-server", "lu-llama-server", "llama-cli", "llama",
            "lm studio", "lmstudio", "koboldcpp", "vllm",
            "comfyui", "fooocus", "jan", "gpt4all",
            "locally uncensored", "locallyuncensored", "text-generation-webui"
        };

        private static readonly string[] ExternalAiNames =
        {
            "kimi", "kimi-webbridge", "claude", "chatgpt",
            "copilot", "copilotapp", "copilotapphost",
            "grok", "grok bot", "grokbot",
            "cursor", "windsurf", "perplexity", "openai", "anthropic",
            "codeium", "tabnine"
        };

        private static readonly int[] LocalAiPorts = { 11434, 1234, 8081, 5001, 8000, 7860 };

        public static string LabelFor(AiLedState state)
        {
            if (state == AiLedState.Blocked) return "BLOCKED";
            if (state == AiLedState.Active) return "ACTIVE";
            return "OFF";
        }

        private static string NormalizeName(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return "";
            string n = name.Trim();
            try { n = Path.GetFileNameWithoutExtension(n); } catch { }
            return n.ToLowerInvariant();
        }

        private static bool MatchesNameList(string name, string[] list)
        {
            string n = NormalizeName(name);
            if (n.Length == 0) return false;
            if (n == "hashago-ai-manager" || n.StartsWith("hashago-ai-manager", StringComparison.Ordinal))
                return false;
            for (int i = 0; i < list.Length; i++)
            {
                string target = list[i];
                if (n == target || n.StartsWith(target + " ", StringComparison.Ordinal) || n.StartsWith(target + "-", StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        public static bool IsLocalAiProcess(ProcessFinding p)
        {
            if (p == null || p.IsSelfProtected) return false;
            string norm = NormalizeName(p.Name);
            if (norm == "hashago-ai-manager") return false;
            if (MatchesNameList(p.Name, LocalAiNames)) return true;

            string cmd = (p.CommandLine ?? "").ToLowerInvariant();
            if (p.IsAi && (norm == "python" || norm == "python3" || norm == "pythonw" || (p.Category ?? "") == "ai_script") && cmd.Length > 0)
            {
                if (cmd.Contains("ollama") || cmd.Contains("vllm") || cmd.Contains("llama_cpp") ||
                    cmd.Contains("comfyui") || cmd.Contains("kobold") || cmd.Contains("webui") ||
                    cmd.Contains("fooocus") || cmd.Contains("transformers") || cmd.Contains(".gguf"))
                    return true;
            }

            if (p.IsAi)
            {
                string cat = (p.Category ?? "").ToLowerInvariant();
                if (cat.Contains("lokal") || cat.Contains("local") || cat.Contains("llm") || cat.Contains("runtime") || cat.Contains("model"))
                    return true;
            }
            return false;
        }

        public static bool IsExternalAiProcess(ProcessFinding p)
        {
            if (p == null || p.IsSelfProtected) return false;
            string norm = NormalizeName(p.Name);
            if (norm == "hashago-ai-manager") return false;
            if (MatchesNameList(p.Name, ExternalAiNames)) return true;

            if (p.IsAi && !IsLocalAiProcess(p))
            {
                string cat = (p.Category ?? "").ToLowerInvariant();
                if (cat.Contains("moln") || cat.Contains("cloud") || cat.Contains("extern") ||
                    cat.Contains("klient") || cat.Contains("assistent") || cat.Contains("client") || cat.Contains("assistant") || cat.Contains("copilot") ||
                    cat.Contains("agent") || cat.Contains("ai"))
                    return true;
            }
            return false;
        }

        private static bool IsLoopbackOrWildcard(string addr)
        {
            if (string.IsNullOrWhiteSpace(addr)) return true;
            string a = addr.Trim();
            return a == "127.0.0.1" || a == "::1" || a == "0.0.0.0" || a == "::" || a == "*";
        }

        private static bool IsProcessBlocked(ProcessFinding p, PolicyEngine policy)
        {
            if (p == null) return false;
            if (p.IsSuspended) return true;
            if (p.Decision != null && p.Decision.IsBlocked) return true;
            if (policy != null && !string.IsNullOrEmpty(p.Id))
            {
                OverrideEntry ov;
                if (policy.Overrides.TryGetValue(p.Id, out ov) && ov != null && ov.Blocked)
                    return true;
            }
            return false;
        }

        public static bool IsLocalLlmPortOpen()
        {
            try
            {
                IPEndPoint[] eps = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
                for (int i = 0; i < eps.Length; i++)
                {
                    int port = eps[i].Port;
                    for (int j = 0; j < LocalAiPorts.Length; j++)
                    {
                        if (port == LocalAiPorts[j]) return true;
                    }
                }
            }
            catch { }
            return false;
        }

        public static AiActivitySnapshot Compute(
            bool totalLockdownActive,
            IList<ProcessFinding> procs,
            IList<NetworkFinding> net,
            PolicyEngine policy,
            bool localLlmPortOpen = false)
        {
            // Rule 1: Total AI Lockdown ("Blockera all AI") ALWAYS forces BOTH LEDs to RED (BLOCKERAD),
            // even if GUI AI apps like Copilot or Grok Bot remain running while network-isolated.
            if (totalLockdownActive)
            {
                return new AiActivitySnapshot
                {
                    InternalAi = AiLedState.Blocked,
                    ExternalAi = AiLedState.Blocked,
                    InternalLabel = LabelFor(AiLedState.Blocked),
                    ExternalLabel = LabelFor(AiLedState.Blocked),
                    TotalLockdownActive = true
                };
            }

            bool internalActive = false;
            bool internalBlocked = false;
            bool externalActive = false;
            bool externalBlocked = false;

            if (procs != null)
            {
                for (int i = 0; i < procs.Count; i++)
                {
                    var p = procs[i];
                    if (p == null || p.IsSelfProtected) continue;
                    bool blocked = IsProcessBlocked(p, policy);

                    if (IsLocalAiProcess(p))
                    {
                        if (blocked) internalBlocked = true;
                        else internalActive = true;
                    }
                    else if (IsExternalAiProcess(p))
                    {
                        if (blocked) externalBlocked = true;
                        else externalActive = true;
                    }
                }
            }

            if (net != null)
            {
                for (int i = 0; i < net.Count; i++)
                {
                    var n = net[i];
                    if (n == null || !n.IsAiRelated) continue;
                    string state = (n.State ?? "").ToUpperInvariant();
                    bool isListening = state == "LISTEN" || state == "LISTENING";
                    if (isListening && IsLoopbackOrWildcard(n.RemoteAddress))
                    {
                        for (int j = 0; j < LocalAiPorts.Length; j++)
                        {
                            if (n.LocalPort == LocalAiPorts[j])
                            {
                                internalActive = true;
                                break;
                            }
                        }
                    }
                    else if (!IsLoopbackOrWildcard(n.RemoteAddress))
                    {
                        externalActive = true;
                    }
                }
            }

            if (!internalActive && !internalBlocked && localLlmPortOpen)
                internalActive = true;

            AiLedState intState = internalActive ? AiLedState.Active : (internalBlocked ? AiLedState.Blocked : AiLedState.Idle);
            AiLedState extState = externalActive ? AiLedState.Active : (externalBlocked ? AiLedState.Blocked : AiLedState.Idle);

            return new AiActivitySnapshot
            {
                InternalAi = intState,
                ExternalAi = extState,
                InternalLabel = LabelFor(intState),
                ExternalLabel = LabelFor(extState),
                TotalLockdownActive = false
            };
        }
    }
}
