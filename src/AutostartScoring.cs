using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace HashaGoAiManager
{
    /// <summary>v3.1.1: behavioral scoring of autostart entries.</summary>
    public static class AutostartScoring
    {
        private const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        private static readonly HashSet<string> Hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "powershell", "pwsh", "powershell_ise", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msbuild", "installutil",
          "wmic", "certutil", "bitsadmin", "forfiles", "conhost", "python", "pythonw", "py", "pyw", "node", "deno", "bun", "java", "javaw", "wsl", "bash", "sh", "perl", "ruby", "php" };
        private static readonly HashSet<string> ScriptExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".py", ".pyw", ".jar", ".sh", ".sct" };
        private static readonly HashSet<string> BinExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".scr", ".com", ".cpl", ".sys", ".ocx" };
        private static readonly Regex TempRx = new Regex(@"\\(?:temp|tmp|downloads|users\\public|\$recycle\.bin|perflogs|windows\\tasks|windows\\debug)\\|%(?:temp|tmp|public)%", O);
        private static readonly Regex UserRx = new Regex(@"\\(?:users|appdata|programdata|documents and settings)\\|%(?:appdata|localappdata|userprofile|programdata|allusersprofile)%", O);
        private static readonly Regex ModelRx = new Regex(@"\.(?:gguf|ggml|safetensors|onnx|ckpt|pth|pt|pkl)\b|\b(?:llama[-_.]?(?:cpp|server|cli)|koboldcpp|vllm|text-generation|stable-diffusion|autogpt|openclaw|open-webui|openwebui|localai|gpt4all|anythingllm|mcp[-_]?server|llm)\b", O);
        private static readonly Regex TunnelRx = new Regex(@"(?:^|[\\/\s""'])(?:ngrok|cloudflared|frpc|frps|chisel|rathole|ligolo(?:-ng)?(?:-agent)?|zrok2?|pagekite|localtunnel|gost|iodine|dnscat2?|plink)(?:[-_][\w.-]*)?\.exe\b", O);
        private static readonly Regex StrongRx = new Regex(@"(?:^|\s)[-/]e(?:c|nc\w*)?\s+[a-z0-9+/=]{12,}|invoke-expression|\biex\b|frombase64string|downloadstring|downloadfile|mshta|javascript:|vbscript:|https?://", O);

        public static string FileNameOf(string p)
        {
            p = (p ?? "").Trim().Trim('"');
            int i = p.LastIndexOfAny(new[] { '\\', '/' });
            return i >= 0 ? p.Substring(i + 1) : p;
        }

        public static string ExtOf(string p)
        {
            string n = FileNameOf(p);
            int i = n.LastIndexOf('.');
            return i >= 0 ? n.Substring(i).ToLowerInvariant() : "";
        }

        /// <summary>Extracts the target file from a command line. Returns the rest in args.</summary>
        public static string ExtractTarget(string cmd, out string args)
        {
            args = "";
            string c = Environment.ExpandEnvironmentVariables((cmd ?? "").Trim());
            if (c.Length == 0) return "";
            string t;
            if (c[0] == '"')
            {
                int e = c.IndexOf('"', 1);
                if (e < 0) t = c.Substring(1); else { t = c.Substring(1, e - 1); args = c.Substring(e + 1).Trim(); }
            }
            else
            {
                var m = Regex.Match(c, @"^(.+?\.(?:exe|com|bat|cmd|scr|dll|sys|ps1|vbs|js|lnk|hta|py|pyw|cpl|msi))(?=$|[\s,])", O);
                if (m.Success && (m.Groups[1].Value.IndexOf('\\') >= 0 || m.Groups[1].Value.IndexOf(' ') < 0)) { t = m.Groups[1].Value; args = c.Substring(m.Length).Trim(); }
                else
                {
                    int s = c.IndexOf(' ');
                    if (s < 0 || (Regex.IsMatch(c, @"^[a-z]:\\", O) && SafeExists(c))) t = c;
                    else { t = c.Substring(0, s); args = c.Substring(s + 1).Trim(); }
                }
            }
            return NormalizeTarget(t);
        }

        private static bool SafeExists(string p) { try { return File.Exists(p); } catch { return false; } }

        public static string NormalizeTarget(string t)
        {
            t = Environment.ExpandEnvironmentVariables((t ?? "").Trim().Trim('"'));
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrEmpty(win)) win = @"C:\Windows";
            if (t.StartsWith(@"\??\")) t = t.Substring(4);
            if (t.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) t = win + t.Substring(11);
            else if (t.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase) || t.StartsWith(@"syswow64\", StringComparison.OrdinalIgnoreCase)) t = win + "\\" + t;
            else if (t.Length > 0 && t.IndexOfAny(new[] { '\\', '/', ':' }) < 0)
            {
                string f = ExtOf(t).Length == 0 ? t + ".exe" : t;
                string cand = win + @"\System32\" + f;
                if (f.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase)) cand = win + @"\System32\WindowsPowerShell\v1.0\powershell.exe";
                else if (f.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase)) cand = win + "\\explorer.exe";
                if (SafeExists(cand)) t = cand;
            }
            return t;
        }

        public static bool IsScriptHost(string target) { return Hosts.Contains(SuspendSafety.NormalizeName(FileNameOf(target))); }
        public static bool IsScriptFile(string target) { return ScriptExt.Contains(ExtOf(target)); }
        public static bool IsBinary(string target) { return BinExt.Contains(ExtOf(target)); }
        public static bool InTemp(string s) { return TempRx.IsMatch(s ?? ""); }
        public static bool InUserWritable(string s) { return UserRx.IsMatch(s ?? "") || InTemp(s); }
        public static bool HasModelIndicator(string s) { return ModelRx.IsMatch(s ?? ""); }

        public static string TunnelIndicator(string target, string cmd)
        {
            string t = TunnelDetector.Detect(FileNameOf(target), cmd) ?? TunnelDetector.DetectBinary(FileNameOf(target));
            if (t != null) return t;
            var m = TunnelRx.Match(cmd ?? "");
            return m.Success ? m.Value.Trim(' ', '\\', '/', '"', '\'') : null;
        }

        /// <summary>Reading target in a .lnk file without running it. Returns null if not possible.</summary>
        public static string ResolveShortcut(string lnk)
        {
            try
            {
                if (!SiemUtil.IsWindows || !File.Exists(lnk)) return null;
                var type = Type.GetTypeFromProgID("WScript.Shell");
                if (type == null) return null;
                object sh = Activator.CreateInstance(type);
                object sc = type.InvokeMember("CreateShortcut", System.Reflection.BindingFlags.InvokeMethod, null, sh, new object[] { lnk });
                var st = sc.GetType();
                string target = Convert.ToString(st.InvokeMember("TargetPath", System.Reflection.BindingFlags.GetProperty, null, sc, null));
                string a = Convert.ToString(st.InvokeMember("Arguments", System.Reflection.BindingFlags.GetProperty, null, sc, null));
                try { System.Runtime.InteropServices.Marshal.ReleaseComObject(sc); System.Runtime.InteropServices.Marshal.ReleaseComObject(sh); } catch { }
                if (string.IsNullOrEmpty(target)) return null;
                return "\"" + target + "\"" + (string.IsNullOrEmpty(a) ? "" : " " + a);
            }
            catch { return null; }
        }

        /// <summary>The command that actually runs (shortcuts in the Startup folder are resolved).</summary>
        public static string EffectiveCommand(string source, string cmd)
        {
            if ((source ?? "").StartsWith("Startup") && ExtOf(cmd) == ".lnk") return ResolveShortcut(cmd) ?? cmd;
            if ((source ?? "").StartsWith("Startup")) return "\"" + cmd + "\"";
            return cmd ?? "";
        }

        public static bool IsOwnProgram(string source, string cmd, string ownExe)
        {
            if (string.IsNullOrEmpty(ownExe)) return false;
            string args;
            string t = ExtractTarget(EffectiveCommand(source, cmd), out args);
            return args.Length == 0 && string.Equals(t, ownExe, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Scores an entry. New entries receive at least 45 and are weighed on behavior.
        /// For already known records, only the strongest signals are counted, so that regular programs do not give rise to noise.
        /// </summary>
        public static int Score(string source, string name, string cmd, bool isNew, ref bool isAi, bool legacySuspicious, Func<string, string> signer, out string reason)
        {
            var why = new List<string>();
            string eff = EffectiveCommand(source, cmd);
            string args;
            string target = ExtractTarget(eff, out args);
            string all = (name ?? "") + " " + eff;
            bool startup = (source ?? "").StartsWith("Startup");
            // The autostart folder itself is in the user profile; assess the shortcut's target.
            string loc = startup && target == cmd ? "" : target;
            string tunnel = TunnelIndicator(target, eff);
            if (!isAi && HasModelIndicator(all)) isAi = true;
            bool host = IsScriptHost(target);
            bool script = IsScriptFile(target);
            bool strong = legacySuspicious || (host && StrongRx.IsMatch(args));
            bool temp = InTemp(loc) || ((host || script) && InTemp(args));
            bool user = InUserWritable(loc) || ((host || script) && InUserWritable(args));
            bool exists = SafeExists(target);
            bool bin = IsBinary(target);
            string sig = null;
            bool checkSig = bin && (isNew || temp);
            if (checkSig && signer != null) sig = signer(target);
            bool unsigned = checkSig && sig == null && exists;

            int risk;
            if (isNew)
            {
                risk = 45; why.Add("New since the baseline");
                if (temp) { risk += 20; why.Add("Runs from temporary or shared folder"); }
                else if (user) { risk += 10; why.Add("Runs from user writable folder"); }
                if (host) { risk += 15; why.Add("Launched via script host (" + FileNameOf(target) + ")"); }
                else if (script) { risk += 15; why.Add("Script file (" + ExtOf(target) + ")"); }
                if (unsigned) { risk += 15; why.Add("Unsigned binary"); }
                else if (bin && !exists && sig == null && target.IndexOf('\\') >= 0) { risk += 5; why.Add("The target file is missing"); }
                if (isAi) { risk += 20; why.Add("AI or model indicator"); }
                if (tunnel != null) { risk += 35; why.Add("Tunnel indicator: " + tunnel); }
                if (strong) { risk += 30; why.Add("Suspicious command"); }
            }
            else
            {
                risk = 15;
                if (isAi) { risk += 30; why.Add("AI or model indicator"); }
                if (legacySuspicious) { risk += 50; why.Add("Suspicious command"); }
                else if (strong) { risk += 30; why.Add("Suspicious command"); }
                if (tunnel != null) { risk += 40; why.Add("Tunnel indicator: " + tunnel); }
                if (temp && (host || script || unsigned)) { risk += 30; why.Add("Script or unsigned file in temporary folder"); }
            }
            reason = string.Join(" · ", why.ToArray());
            return Math.Min(100, risk);
        }

        // ---------- Legitimate Windows services with "mcp" in the name ----------

        /// <summary>
        /// Windows' own McpManagementService (Universal Print) has nothing to do with Model Context Protocol.
        /// The exemption requires the right name, the exact system path for both host and service DLL, and a verified Microsoft signature.
        /// </summary>
        public static bool IsLegitWindowsMcpService(string name, string imagePath, string serviceDll, string systemDir, Func<string, string> signer)
        {
            if (!string.Equals(name, "McpManagementService", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(systemDir) || signer == null) return false;
            string args;
            string host = ExtractTarget(imagePath, out args);
            string sys = systemDir.TrimEnd('\\');
            string expHost = sys + @"\svchost.exe", expDll = sys + @"\McpManagementService.dll";
            if (!string.Equals(host, expHost, StringComparison.OrdinalIgnoreCase)) return false;
            if (!Regex.IsMatch(args, @"^-k\s+McpManagementServiceGroup(?:\s+-p)?$", O)) return false;
            string dll = NormalizeTarget(serviceDll);
            if (!string.Equals(dll, expDll, StringComparison.OrdinalIgnoreCase)) return false;
            return CatalogVerifier.IsMicrosoftSigner(signer(expHost)) && CatalogVerifier.IsMicrosoftSigner(signer(expDll));
        }
    }
}
