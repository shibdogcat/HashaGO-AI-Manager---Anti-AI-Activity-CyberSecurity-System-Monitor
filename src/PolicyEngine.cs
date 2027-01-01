using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class PolicyEngine
    {
        private readonly string _baseDir;
        private readonly string _overridesPath;
        private readonly string _settingsJsonPath;
        private readonly string _settingsTomlPath;
        private readonly string _integrityPath;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        public AppSettings Settings { get; private set; }
        public Dictionary<string, OverrideEntry> Overrides { get; private set; }
        public string PolicyIntegrityStatus { get; private set; }
        public string PolicySha256 { get; private set; }
        /// <summary>True if overrides.json could not be read: the file will never be overwritten.</summary>
        public bool RulesReadOnly { get; private set; }
        public bool SettingsReadOnly { get; private set; }
        public string LoadWarning { get; private set; }
        public bool TamperDetected { get; private set; }
        private string _loadedOverrides;
        private readonly string _settingsBakPath;
        private readonly string _pinPath;
        /// <summary>True if Admin-PIN was restored from pin.json or backup after corrupted configuration file.</summary>
        public bool PinRecovered { get; private set; }

        public bool TotalLockdownActive
        {
            get { return Settings.TotalLockdownActive; }
            set
            {
                if (Settings.TotalLockdownActive == value) return;
                Settings.TotalLockdownActive = value;
                Save();
            }
        }

        public PolicyEngine(string baseDir)
        {
            _baseDir = baseDir;
            _overridesPath = Path.Combine(baseDir, "overrides.json");
            _settingsJsonPath = Path.Combine(baseDir, "settings.v2.json");
            _settingsTomlPath = Path.Combine(baseDir, "settings.toml");
            _integrityPath = Path.Combine(baseDir, "policy.sha256");
            _settingsBakPath = _settingsJsonPath + ".bak";
            _pinPath = Path.Combine(baseDir, "pin.json");
            Settings = new AppSettings();
            Overrides = new Dictionary<string, OverrideEntry>(StringComparer.OrdinalIgnoreCase);
            PolicyIntegrityStatus = "Verified";
            PolicySha256 = "";
            Load();
        }

        public void Load()
        {
            Directory.CreateDirectory(_baseDir);
            RulesReadOnly = false; SettingsReadOnly = false; LoadWarning = null; TamperDetected = false; _loadedOverrides = null; PinRecovered = false;

            if (File.Exists(_settingsJsonPath))
            {
                try
                {
                    Settings = _json.Deserialize<AppSettings>(File.ReadAllText(_settingsJsonPath, Encoding.UTF8));
                    if (Settings == null) throw new InvalidDataException("empty file");
                    UnprotectSecret();
                    // slow_every from older settings.toml also applies when settings.v2.json exists.
                    int legacySlow = ReadLegacySlowEvery(_settingsTomlPath);
                    if (legacySlow > 0) Settings.SlowEvery = legacySlow;
                    if (Settings.SlowEvery <= 0) Settings.SlowEvery = 12;
                    if (Settings.Schema < 4) { Settings.ShowSysMonHud = true; Settings.Schema = 4; }
                    if (Settings.Schema < 5)
                    {
                        if (string.IsNullOrWhiteSpace(Settings.ClusterMode)) Settings.ClusterMode = "Standalone";
                        if (Settings.ClusterPort <= 0) Settings.ClusterPort = 19443;
                        if (string.IsNullOrWhiteSpace(Settings.ClusterControllerHost)) Settings.ClusterControllerHost = "127.0.0.1";
                        if (Settings.SyslogPort <= 0) Settings.SyslogPort = 514;
                        if (string.IsNullOrWhiteSpace(Settings.SyslogProtocol)) Settings.SyslogProtocol = "UDP";
                        Settings.Schema = 5;
                    }
                }
                catch (Exception ex)
                {
                    SettingsReadOnly = true;
                    AddWarning(_settingsJsonPath, ex.Message);
                    RecoverSettingsAfterCorruption();
                }
            }
            else if (File.Exists(_settingsTomlPath))
            {
                Settings = ParseLegacyToml(_settingsTomlPath);
                ApplyStoredPin(false);
            }
            else
            {
                // The configuration file is missing. If a separate PIN file exists, the protection must not disappear just because the file has been deleted.
                Settings = new AppSettings();
                if (File.Exists(_pinPath) || File.Exists(_settingsBakPath))
                {
                    var bak = TryReadSettings(_settingsBakPath);
                    if (bak != null) Settings = bak;
                    ApplyStoredPin(true);
                    if (Settings.AdminPinEnabled)
                    {
                        SettingsReadOnly = true;
                        string w = "settings.v2.json is missing but the Admin PIN is saved separately (pin.json/backup copy). The PIN protection applies and the program runs in read-only mode.";
                        LoadWarning = LoadWarning == null ? w : LoadWarning + "\n" + w;
                    }
                }
            }

            Overrides = new Dictionary<string, OverrideEntry>(StringComparer.OrdinalIgnoreCase);
            if (File.Exists(_overridesPath))
            {
                try
                {
                    var raw = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(_overridesPath, Encoding.UTF8));
                    if (raw == null || (raw.Count > 0 && (!raw.ContainsKey("items") || !(raw["items"] is Dictionary<string, object>))))
                        throw new InvalidDataException("unexpected format");
                    if (raw.ContainsKey("items"))
                    {
                        var itemsDict = raw["items"] as Dictionary<string, object>;
                        if (itemsDict != null)
                        {
                            foreach (var kv in itemsDict)
                            {
                                var d = kv.Value as Dictionary<string, object>;
                                if (d == null) throw new InvalidDataException("invalid rule: " + kv.Key);
                                {
                                    Overrides[kv.Key] = new OverrideEntry
                                    {
                                        Verdict = d.ContainsKey("verdict") && d["verdict"] != null ? d["verdict"].ToString() : null,
                                        Allowlisted = d.ContainsKey("allowlisted") && Convert.ToBoolean(d["allowlisted"]),
                                        Blocked = d.ContainsKey("blocked") && Convert.ToBoolean(d["blocked"]),
                                        AllowedSha256 = d.ContainsKey("allowed_sha256") && d["allowed_sha256"] != null ? d["allowed_sha256"].ToString() : null
                                    };
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Overrides.Clear();
                    RulesReadOnly = true;
                    AddWarning(_overridesPath, ex.Message);
                }
            }
            _loadedOverrides = SerializeOverrides();

            VerifyIntegrity();
            TamperDetected = PolicyIntegrityStatus.StartsWith("WARNING");
            // Upgrade from older version: create pin.json from valid, unchanged settings.
            if (!SettingsReadOnly && !TamperDetected && File.Exists(_settingsJsonPath) && !File.Exists(_pinPath))
            {
                try { WritePinFile(); } catch { }
            }
        }

        private AppSettings TryReadSettings(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                var s = _json.Deserialize<AppSettings>(File.ReadAllText(path, Encoding.UTF8));
                if (s == null) return null;
                string sec = s.ClusterSharedSecret ?? "";
                if (sec.StartsWith(SecretPrefix))
                {
                    try { s.ClusterSharedSecret = Encoding.UTF8.GetString(Dpapi("Unprotect", Convert.FromBase64String(sec.Substring(SecretPrefix.Length)))); }
                    catch { s.ClusterSharedSecret = ""; }
                }
                return s;
            }
            catch { return null; }
        }

        /// <summary>Damaged settings.v2.json: use the backup if readable, otherwise default.
        /// Admin-PIN is always taken from the separate pin.json if it exists, so a damaged file cannot remove the PIN protection.</summary>
        private void RecoverSettingsAfterCorruption()
        {
            var bak = TryReadSettings(_settingsBakPath);
            Settings = bak ?? new AppSettings();
            ApplyStoredPin(true);
            string src = bak != null ? "The settings were read from the settings.v2.json.bak backup." : "Default settings are used (no readable backup).";
            string pin = Settings.AdminPinEnabled ? " Admin PIN/four-eyes lock still applies." : "";
            LoadWarning = LoadWarning + "\n" + src + pin;
        }

        private void ApplyStoredPin(bool markRecovered)
        {
            try
            {
                if (!File.Exists(_pinPath)) return;
                var d = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(_pinPath, Encoding.UTF8));
                if (d == null) return;
                Func<string, string> g = k => d.ContainsKey(k) && d[k] != null ? d[k].ToString() : "";
                bool enabled = d.ContainsKey("AdminPinEnabled") && Convert.ToBoolean(d["AdminPinEnabled"]);
                Settings.AdminPinEnabled = enabled;
                Settings.AdminPinSalt = g("AdminPinSalt");
                Settings.AdminPinHash = g("AdminPinHash");
                Settings.FourEyesEnabled = d.ContainsKey("FourEyesEnabled") && Convert.ToBoolean(d["FourEyesEnabled"]);
                Settings.SecondAdminPinSalt = g("SecondAdminPinSalt");
                Settings.SecondAdminPinHash = g("SecondAdminPinHash");
                // Activated PIN without hash must never be interpreted as "no PIN".
                if (enabled && (string.IsNullOrEmpty(Settings.AdminPinHash) || string.IsNullOrEmpty(Settings.AdminPinSalt)))
                {
                    Settings.AdminPinHash = "!"; Settings.AdminPinSalt = "!";
                }
                if (markRecovered && enabled) PinRecovered = true;
            }
            catch (Exception ex)
            {
                // pin.json exists but cannot be read: demand PIN that no one can enter rather than release the protection.
                Settings.AdminPinEnabled = true;
                Settings.AdminPinSalt = "!"; Settings.AdminPinHash = "!";
                string w = "pin.json could not be read (" + ex.Message + "). The Admin PIN is treated as active until the file is restored.";
                LoadWarning = LoadWarning == null ? w : LoadWarning + "\n" + w;
            }
        }

        private void WritePinFile()
        {
            var d = new Dictionary<string, object>();
            d["AdminPinEnabled"] = Settings.AdminPinEnabled;
            d["AdminPinSalt"] = Settings.AdminPinSalt ?? "";
            d["AdminPinHash"] = Settings.AdminPinHash ?? "";
            d["FourEyesEnabled"] = Settings.FourEyesEnabled;
            d["SecondAdminPinSalt"] = Settings.SecondAdminPinSalt ?? "";
            d["SecondAdminPinHash"] = Settings.SecondAdminPinHash ?? "";
            SafeFile.WriteAtomic(_pinPath, new UTF8Encoding(false).GetBytes(_json.Serialize(d)), null);
        }

        private void AddWarning(string path, string err)
        {
            string bak = path + ".korrupt-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".bak";
            try { File.Copy(path, bak, true); } catch { bak = "(backup could not be created)"; }
            string w = Path.GetFileName(path) + " could not be read (" + err + "). The file is not overwritten and the program runs in read-only mode. Backup: " + bak;
            LoadWarning = LoadWarning == null ? w : LoadWarning + "\n" + w;
        }

        public static int ReadLegacySlowEvery(string path)
        {
            try
            {
                if (!File.Exists(path)) return 0;
                foreach (var line in File.ReadAllLines(path))
                {
                    var m = System.Text.RegularExpressions.Regex.Match(line, @"^\s*slow_every\s*=\s*(\d+)");
                    int v;
                    if (m.Success && int.TryParse(m.Groups[1].Value, out v) && v > 0) return Math.Min(v, 1000);
                }
            }
            catch { }
            return 0;
        }

        // Cluster secret is protected with DPAPI (ProtectedData is accessed via reflection to avoid new build dependency).
        private const string SecretPrefix = "dpapi:";
        private static byte[] Dpapi(string method, byte[] data)
        {
            var t = Type.GetType("System.Security.Cryptography.ProtectedData, System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a");
            var scope = Type.GetType("System.Security.Cryptography.DataProtectionScope, System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a");
            if (t == null || scope == null) return null;
            return (byte[])t.GetMethod(method).Invoke(null, new object[] { data, null, Enum.ToObject(scope, 0) });
        }
        private void UnprotectSecret()
        {
            string s = Settings.ClusterSharedSecret ?? "";
            if (!s.StartsWith(SecretPrefix)) return;
            try { Settings.ClusterSharedSecret = Encoding.UTF8.GetString(Dpapi("Unprotect", Convert.FromBase64String(s.Substring(SecretPrefix.Length)))); }
            catch { Settings.ClusterSharedSecret = ""; }
        }
        private string SerializeSettings()
        {
            string plain = Settings.ClusterSharedSecret;
            try
            {
                if (!string.IsNullOrEmpty(plain))
                {
                    try { var enc = Dpapi("Protect", Encoding.UTF8.GetBytes(plain)); if (enc != null) Settings.ClusterSharedSecret = SecretPrefix + Convert.ToBase64String(enc); } catch { }
                }
                return _json.Serialize(Settings);
            }
            finally { Settings.ClusterSharedSecret = plain; }
        }

        private static AppSettings ParseLegacyToml(string path)
        {
            var s = new AppSettings();
            try
            {
                foreach (var line in File.ReadAllLines(path))
                {
                    var t = line.Trim();
                    if (t.StartsWith("#") || !t.Contains("=")) continue;
                    var parts = t.Split(new[] { '=' }, 2);
                    var k = parts[0].Trim().ToLowerInvariant();
                    var v = parts[1].Trim().Trim('"');
                    int p;
                    if (k == "policy") s.Policy = v;
                    else if (k == "auto_block_osaker") s.AutoBlockOsaker = v == "true";
                    else if (k == "poll_secs" && int.TryParse(v, out p)) s.PollSecs = Math.Max(2, Math.Min(60, p));
                    else if (k == "start_with_windows") s.StartWithWindows = v == "true";
                    else if (k == "toast_osaker") s.ToastOsaker = v == "true";
                    else if (k == "toast_high_risk") s.ToastHighRisk = v == "true";
                    else if (k == "show_sysmon_hud") s.ShowSysMonHud = v == "true";
                    else if (k == "slow_every" && int.TryParse(v, out p) && p > 0) s.SlowEvery = Math.Min(p, 1000);
                }
            }
            catch { }
            return s;
        }

        public PolicyDecision Evaluate(string itemId, bool isAiTarget, bool isSelfProtected, string verdict)
        {
            if (isSelfProtected)
            {
                return new PolicyDecision
                {
                    Status = EffectiveStatus.SelfProtected,
                    IsBlocked = false,
                    OverriddenAllowlist = false,
                    SwedishLabel = "SYSTEM PROTECTED",
                    Reason = "Protected system or security process."
                };
            }

            OverrideEntry ov;
            Overrides.TryGetValue(itemId ?? "", out ov);
            bool isAllowlisted = ov != null && ov.Allowlisted;
            bool isExplicitBlocked = ov != null && ov.Blocked;

            // LEVEL 1: TOTAL LOCKDOWN overrides EVERYTHING for AI targets — including allowlisted AI!
            if (Settings.TotalLockdownActive && isAiTarget)
            {
                return new PolicyDecision
                {
                    Status = EffectiveStatus.BlockedByTotalLockdown,
                    IsBlocked = true,
                    OverriddenAllowlist = isAllowlisted,
                    SwedishLabel = isAllowlisted ? "BLOCKED (LOCKDOWN · was allowed)" : "BLOCKED (TOTAL LOCKDOWN)",
                    Reason = isAllowlisted
                        ? "Temporarily blocked by Total AI lockdown despite being allowlisted. Restored automatically when the lockdown ends."
                        : "Temporarily blocked by Total AI lockdown (Block All AI)."
                };
            }

            if (isExplicitBlocked)
            {
                return new PolicyDecision
                {
                    Status = EffectiveStatus.BlockedExplicit,
                    IsBlocked = true,
                    OverriddenAllowlist = false,
                    SwedishLabel = "BLOCKED (Rule)",
                    Reason = "Blocked by explicit blocking rule."
                };
            }

            if (isAllowlisted)
            {
                return new PolicyDecision
                {
                    Status = EffectiveStatus.Allowlisted,
                    IsBlocked = false,
                    OverriddenAllowlist = false,
                    SwedishLabel = "ALLOWED (Allowlisted)",
                    Reason = "Allowed by saved allowlist rule."
                };
            }

            if (Settings.AutoBlockOsaker && string.Equals(verdict, "unsafe", StringComparison.OrdinalIgnoreCase))
            {
                return new PolicyDecision
                {
                    Status = EffectiveStatus.BlockedAuto,
                    IsBlocked = true,
                    OverriddenAllowlist = false,
                    SwedishLabel = "AUTO-BLOCKED (Unsafe)",
                    Reason = "Automatically blocked (auto-block of unsafe processes is on)."
                };
            }

            return new PolicyDecision
            {
                Status = EffectiveStatus.Monitored,
                IsBlocked = false,
                OverriddenAllowlist = false,
                SwedishLabel = "MONITORED",
                Reason = "Default policy: Allow and monitor."
            };
        }

        public void SetAllow(string itemId, string verdict = "trovardig", string sha256 = null)
        {
            if (RulesReadOnly) return;
            Overrides[itemId] = new OverrideEntry { Verdict = verdict, Allowlisted = true, Blocked = false, AllowedSha256 = string.IsNullOrEmpty(sha256) ? null : sha256 };
            Save();
        }

        public string GetAllowedSha256(string itemId)
        {
            OverrideEntry ov;
            if (Overrides != null && Overrides.TryGetValue(itemId ?? "", out ov) && ov != null && ov.Allowlisted)
                return ov.AllowedSha256;
            return null;
        }

        public void SetBlock(string itemId)
        {
            if (RulesReadOnly) return;
            Overrides[itemId] = new OverrideEntry { Verdict = "osaker", Allowlisted = false, Blocked = true };
            Save();
        }

        public void RemoveRule(string itemId)
        {
            if (!RulesReadOnly && Overrides.Remove(itemId)) Save();
        }

        private string SerializeOverrides()
        {
            var outItems = new Dictionary<string, object>();
            foreach (var kv in Overrides)
            {
                var d = new Dictionary<string, object>();
                d["verdict"] = kv.Value.Verdict;
                d["allowlisted"] = kv.Value.Allowlisted;
                d["blocked"] = kv.Value.Blocked;
                if (!string.IsNullOrEmpty(kv.Value.AllowedSha256)) d["allowed_sha256"] = kv.Value.AllowedSha256;
                outItems[kv.Key] = d;
            }
            var wrapper = new Dictionary<string, object>();
            wrapper["items"] = outItems;
            return _json.Serialize(wrapper);
        }

        /// <summary>Acknowledges a detected change made outside the app (after user approval).</summary>
        public void AcceptCurrentState() { TamperDetected = false; Save(); }

        public void Save()
        {
            Directory.CreateDirectory(_baseDir);
            var utf8 = new UTF8Encoding(false);
            if (!SettingsReadOnly)
            {
                SafeFile.WriteAtomic(_settingsJsonPath, utf8.GetBytes(SerializeSettings()), _settingsBakPath);
                // Separate copy of the PIN hash so that a corrupted configuration file cannot remove the PIN protection.
                try { WritePinFile(); } catch { }
            }

            string ov = SerializeOverrides();
            if (!RulesReadOnly && (ov != _loadedOverrides || !File.Exists(_overridesPath)))
            {
                SafeFile.WriteAtomic(_overridesPath, utf8.GetBytes(ov), _overridesPath + ".bak");
                _loadedOverrides = ov;
            }

            // Detected tampering must not be hidden by an automatic save.
            if (TamperDetected) { VerifyIntegrity(); return; }
            PolicySha256 = ComputePolicySha256();
            OwnWrites.Record(_integrityPath, utf8.GetBytes(PolicySha256));
            File.WriteAllText(_integrityPath, PolicySha256, utf8);
            PolicyIntegrityStatus = "Verified (SHA-256)";
        }

        public string ComputePolicySha256()
        {
            string s1 = File.Exists(_settingsJsonPath) ? File.ReadAllText(_settingsJsonPath, Encoding.UTF8) : "";
            string s2 = File.Exists(_overridesPath) ? File.ReadAllText(_overridesPath, Encoding.UTF8) : "";
            using (var sha = SHA256.Create())
            {
                byte[] b = sha.ComputeHash(Encoding.UTF8.GetBytes(s1 + "\n---\n" + s2));
                var sb = new StringBuilder(64);
                foreach (byte x in b) sb.Append(x.ToString("x2"));
                return sb.ToString();
            }
        }

        public void VerifyIntegrity()
        {
            PolicySha256 = ComputePolicySha256();
            if (!File.Exists(_integrityPath))
            {
                OwnWrites.Record(_integrityPath, new UTF8Encoding(false).GetBytes(PolicySha256));
                File.WriteAllText(_integrityPath, PolicySha256, new UTF8Encoding(false));
                PolicyIntegrityStatus = "Initiated & Verified";
                return;
            }
            string expected = File.ReadAllText(_integrityPath, Encoding.UTF8).Trim();
            if (string.Equals(expected, PolicySha256, StringComparison.OrdinalIgnoreCase))
                PolicyIntegrityStatus = "Verified (SHA-256)";
            else
                PolicyIntegrityStatus = "WARNING: Changed outside the app";
        }
    }
}
