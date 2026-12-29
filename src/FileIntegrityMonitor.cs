using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace HashaGoAiManager
{
    public enum FimChangeType { Added, Modified, Deleted }

    /// <summary>A supervised file or folder.</summary>
    public class FimPath
    {
        public string Path = "";
        public string Category = "Custom folder";
        public bool Recursive = true;
        public int Level = 7;
        public string Mitre = "T1565.001";
        /// <summary>Optional file name pattern (regex) that limits which files are included.</summary>
        public string IncludePattern = "";
    }

    public class FimConfig
    {
        public List<FimPath> Paths = new List<FimPath>();
        public List<string> IgnorePatterns = new List<string>();
        public List<string> IgnoreExtensions = new List<string>();
        /// <summary>Larger files are not hashed; they are tracked by size and modification time.</summary>
        public long MaxFileSizeBytes = 50L * 1024 * 1024;
        public int MaxFiles = 20000;
        public int ScanIntervalSeconds = 3600;
        public bool Realtime = true;
        public int DebounceMs = 2000;
        public bool RecordOwner = true;
        public bool ReportMtimeOnlyChanges = false;
        /// <summary>Ignore HashaGO's own lockdown block in the hosts file (pure sinkhole lines only).</summary>
        public bool IgnoreOwnHostsBlock = true;
    }

    public class FimEntry
    {
        public string Path = "";
        public string Root = "";
        public string Sha256 = "";
        public long Size;
        public string MtimeUtc = "";
        public string Attributes = "";
        public string Owner = "";
        public bool HashSkipped;
    }

    public class FimBaseline
    {
        public string CreatedUtc = "";
        public string UpdatedUtc = "";
        public List<string> Roots = new List<string>();
        public List<FimEntry> Entries = new List<FimEntry>();
        /// <summary>Programversionen som senast skrev baslinjen.</summary>
        public string AppVersion = "";
    }

    public class FimEvent
    {
        public string Id = "";
        public string TimeUtc = "";
        public FimChangeType Change;
        public string ChangeText = "";
        public string Path = "";
        public string Category = "";
        public string BeforeSha256 = "";
        public string AfterSha256 = "";
        public long BeforeSize;
        public long AfterSize;
        public string BeforeMtimeUtc = "";
        public string AfterMtimeUtc = "";
        public string BeforeAttributes = "";
        public string AfterAttributes = "";
        public string BeforeOwner = "";
        public string AfterOwner = "";
        public List<string> ChangedFields = new List<string>();
        public int Level;
        public string Mitre = "";
        public string Source = "";
    }

    /// <summary>File integrity monitoring with SHA-256 base line, scheduled scanning and real-time monitoring.</summary>
    public class FileIntegrityMonitor : IDisposable
    {
        private readonly object _lock = new object();
        private readonly AuditLog _audit;
        private readonly string _baselinePath;
        private FimBaseline _baseline;
        private readonly List<FimEvent> _events = new List<FimEvent>();
        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private Timer _debounce, _schedule;
        private List<Regex> _ignore = new List<Regex>();
        private DateTime _firstDirty = DateTime.MinValue;
        private bool _disposed;

        public FimConfig Config { get; private set; }
        public List<string> LastErrors { get; private set; }
        public string LastScanUtc { get; private set; }
        /// <summary>Called from background thread when real time or schedule find changes.</summary>
        public Action<List<FimEvent>> OnEvents;
        /// <summary>Set by the suite to accept a verified upgrade at the first scan.</summary>
        public string UpgradeMarkerPath, UpgradeInstallDir, UpgradeRunningExe;

        public FileIntegrityMonitor(string baselinePath, FimConfig config, AuditLog audit)
        {
            _baselinePath = baselinePath;
            _audit = audit;
            LastErrors = new List<string>();
            LastScanUtc = "";
            Configure(config ?? new FimConfig());
            string err;
            _baseline = SiemUtil.Load<FimBaseline>(baselinePath, out err);
            if (err != null)
            {
                LastErrors.Add("The baseline could not be read: " + err);
                SiemUtil.Log(_audit, "fim", "FIM_BASELINE_ERROR", baselinePath, err);
            }
            if (_baseline != null)
            {
                if (_baseline.Roots == null) _baseline.Roots = new List<string>();
                if (_baseline.Entries == null) _baseline.Entries = new List<FimEntry>();
            }
        }

        public void Configure(FimConfig config)
        {
            lock (_lock)
            {
                if (config.Paths == null) config.Paths = new List<FimPath>();
                if (config.IgnorePatterns == null) config.IgnorePatterns = new List<string>();
                if (config.IgnoreExtensions == null) config.IgnoreExtensions = new List<string>();
                var rx = new List<Regex>();
                foreach (var p in config.IgnorePatterns)
                {
                    try { if (!string.IsNullOrEmpty(p)) rx.Add(SiemUtil.SafeRegex(p)); }
                    catch (ArgumentException ex) { LastErrors.Add("Invalid ignore pattern '" + p + "': " + ex.Message); }
                }
                _ignore = rx;
                Config = config;
            }
        }

        private Func<string, bool> _adopt;

        /// <summary>Scans and silently inserts files that the previous configuration ignored.</summary>
        public List<FimEvent> AdoptUnignored(FimConfig previous)
        {
            lock (_lock)
            {
                using (var prev = new FileIntegrityMonitor(_baselinePath, previous, null))
                {
                    _adopt = prev.IsIgnored;
                    try { return Scan("ignore"); }
                    finally { _adopt = null; }
                }
            }
        }

        public int BaselineCount { get { lock (_lock) return _baseline == null ? 0 : _baseline.Entries.Count; } }
        public bool HasBaseline { get { lock (_lock) return _baseline != null; } }
        public List<FimEvent> GetEvents() { lock (_events) return _events.ToList(); }
        public void ClearEvents() { lock (_events) _events.Clear(); }

        private static FimPath P(string path, string cat, int level, string mitre, bool rec)
        {
            return new FimPath { Path = path, Category = cat, Level = level, Mitre = mitre, Recursive = rec };
        }

        /// <summary>Standard configuration for Windows.</summary>
        public static FimConfig CreateDefaultConfig(string installDir, string dataDir, IEnumerable<string> userFolders)
        {
            var c = new FimConfig();
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string etc = Path.Combine(sys, "drivers", "etc");
            c.Paths.Add(P(Path.Combine(etc, "hosts"), "hosts file", 10, "T1565.001", false));
            c.Paths.Add(P(etc, "System32\\drivers\\etc", 8, "T1565.001", false));
            foreach (var f in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
            {
                string d = Environment.GetFolderPath(f);
                if (!string.IsNullOrEmpty(d)) c.Paths.Add(P(d, "Startup folder", 10, "T1547.001", true));
            }
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var psDirs = new List<string> { Path.Combine(sys, "WindowsPowerShell", "v1.0"), Path.Combine(pf, "PowerShell", "7") };
            if (!string.IsNullOrEmpty(docs)) { psDirs.Add(Path.Combine(docs, "WindowsPowerShell")); psDirs.Add(Path.Combine(docs, "PowerShell")); }
            foreach (var d in psDirs)
            {
                var p = P(d, "PowerShell profile", 10, "T1546.013", false);
                p.IncludePattern = @"profile\.ps1$";
                c.Paths.Add(p);
            }
            if (!string.IsNullOrEmpty(dataDir))
            {
                foreach (var n in new[] { "overrides.json", "settings.v2.json", "settings.toml", "signatures.toml", "mcp-pins.json", "rules.local.json", "vuln-feed.json" })
                    c.Paths.Add(P(Path.Combine(dataDir, n), "HashaGO policy file", 7, "T1685", false));
            }
            if (!string.IsNullOrEmpty(installDir))
            {
                var p = P(installDir, "HashaGO installation", 12, "T1685", false);
                p.IncludePattern = @"\.(exe|dll|config|toml|ps1|sha256)$";
                c.Paths.Add(p);
            }
            if (userFolders != null)
                foreach (var u in userFolders) if (!string.IsNullOrWhiteSpace(u)) c.Paths.Add(P(u.Trim(), "Custom folder", 7, "T1565.001", true));
            c.IgnoreExtensions.AddRange(new[] { ".tmp", ".log", ".jsonl", ".bak" });
            c.IgnorePatterns.Add(@"[\\/]desktop\.ini$");
            c.IgnorePatterns.Add(@"[\\/]~\$[^\\/]*$");
            c.IgnorePatterns.Add(@"[\\/](siem|quarantine)[\\/].*");
            return c;
        }

        public bool IsIgnored(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            if (!string.IsNullOrEmpty(_baselinePath) && string.Equals(path, _baselinePath, StringComparison.OrdinalIgnoreCase)) return true;
            string ext = "";
            try { ext = Path.GetExtension(path); } catch { }
            foreach (var e in Config.IgnoreExtensions)
            {
                if (string.IsNullOrEmpty(e)) continue;
                string n = e.StartsWith(".") ? e : "." + e;
                if (string.Equals(ext, n, StringComparison.OrdinalIgnoreCase)) return true;
            }
            foreach (var r in _ignore) if (SiemUtil.IsMatch(r, path)) return true;
            return false;
        }

        private static string Norm(string p)
        {
            string f = Path.GetFullPath(Environment.ExpandEnvironmentVariables(p));
            return f.Length > 3 ? f.TrimEnd('\\', '/') : f;
        }

        private static string ReadOwner(string path)
        {
            if (!SiemUtil.IsWindows) return "";
            try
            {
                var sec = File.GetAccessControl(path, System.Security.AccessControl.AccessControlSections.Owner);
                var sid = sec.GetOwner(typeof(System.Security.Principal.SecurityIdentifier));
                if (sid == null) return "";
                try { return sid.Translate(typeof(System.Security.Principal.NTAccount)).Value; } catch { return sid.Value; }
            }
            catch { return ""; }
        }

        /// <summary>Normalizes hosts content. Our own block is removed only if every line in it points to 0.0.0.0 or ::.</summary>
        public static string NormalizeHosts(string content)
        {
            content = content ?? "";
            string stripped = LockdownEnforcer.StripHostsBlock(content);
            if (stripped.Length != content.Length)
            {
                var keep = new HashSet<string>(stripped.Split('\n'));
                foreach (var line in content.Split('\n'))
                {
                    if (keep.Contains(line)) continue;
                    string t = line.Trim();
                    if (t.Length == 0 || t.StartsWith("#")) continue;
                    if (!Regex.IsMatch(t, @"^(0\.0\.0\.0|::) \S+$")) return content.TrimEnd();
                }
            }
            return stripped.TrimEnd();
        }

        private FimEntry Capture(string path, string root)
        {
            var fi = new FileInfo(path);
            var e = new FimEntry { Path = path, Root = root, Size = fi.Length, MtimeUtc = SiemUtil.Iso(fi.LastWriteTimeUtc) };
            // Archive bits and indexing flags often change without significance.
            e.Attributes = (fi.Attributes & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Encrypted)).ToString();
            if (e.Size > Config.MaxFileSizeBytes) e.HashSkipped = true;
            else if (Config.IgnoreOwnHostsBlock && string.Equals(fi.Name, "hosts", StringComparison.OrdinalIgnoreCase))
            {
                var enc = Encoding.GetEncoding(28591);
                byte[] raw;
                using (var fs = SafeFile.OpenShared(path))
                using (var ms = new MemoryStream()) { fs.CopyTo(ms); raw = ms.ToArray(); }
                byte[] norm = enc.GetBytes(NormalizeHosts(enc.GetString(raw)));
                e.Sha256 = SiemUtil.Sha256(norm);
                e.Size = norm.Length;
            }
            else e.Sha256 = SiemUtil.Sha256File(path);
            if (Config.RecordOwner) e.Owner = ReadOwner(path);
            return e;
        }

        private void Walk(string dir, bool rec, List<string> files, List<string> failed, List<string> errors, int depth)
        {
            if (depth > 32) return;
            try
            {
                foreach (var f in Directory.GetFiles(dir))
                {
                    if (files.Count > Config.MaxFiles) return;
                    files.Add(f);
                }
                if (!rec) return;
                foreach (var d in Directory.GetDirectories(dir))
                {
                    // Do not follow links/junctions.
                    if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                    Walk(d, true, files, failed, errors, depth + 1);
                }
            }
            catch (DirectoryNotFoundException) { }
            catch (Exception ex) { failed.Add(dir); errors.Add(dir + ": " + ex.Message); }
        }

        /// <summary>Creates a new baseline without reporting changes.</summary>
        public int RebuildBaseline()
        {
            lock (_lock)
            {
                _baseline = null;
                Scan("baseline");
                SiemUtil.Log(_audit, "fim", "FIM_BASELINE_RESET", _baselinePath, "New baseline with " + BaselineCount + " files");
                return BaselineCount;
            }
        }

        /// <summary>Compare the current situation with baseline. First run only creates baseline.</summary>
        public List<FimEvent> Scan() { return Scan("scheduled"); }

        public List<FimEvent> Scan(string source)
        {
            var events = new List<FimEvent>();
            lock (_lock)
            {
                var errors = new List<string>();
                var cmp = StringComparer.OrdinalIgnoreCase;
                var old = new Dictionary<string, FimEntry>(cmp);
                var knownRoots = new HashSet<string>(cmp);
                bool first = _baseline == null;
                if (!first)
                {
                    foreach (var e in _baseline.Entries) if (e != null && e.Path != null) old[e.Path] = e;
                    foreach (var r in _baseline.Roots) knownRoots.Add(r);
                }
                var now = new Dictionary<string, FimEntry>(cmp);
                var roots = new Dictionary<string, FimPath>(cmp);
                var failed = new List<string>();
                bool truncated = false, adopted = false;

                foreach (var fp in Config.Paths)
                {
                    if (fp == null || string.IsNullOrWhiteSpace(fp.Path)) continue;
                    string root;
                    try { root = Norm(fp.Path); } catch (Exception ex) { errors.Add(fp.Path + ": " + ex.Message); continue; }
                    if (roots.ContainsKey(root)) continue;
                    roots[root] = fp;
                    Regex inc = null;
                    if (!string.IsNullOrEmpty(fp.IncludePattern))
                    {
                        try { inc = SiemUtil.SafeRegex(fp.IncludePattern); }
                        catch (ArgumentException ex) { errors.Add("Invalid filter pattern: " + ex.Message); failed.Add(root); continue; }
                    }
                    var files = new List<string>();
                    if (Directory.Exists(root)) Walk(root, fp.Recursive, files, failed, errors, 0);
                    else if (File.Exists(root)) files.Add(root);
                    else
                    {
                        // File.Exists returns false even when denied access.
                        try { File.GetAttributes(root); }
                        catch (UnauthorizedAccessException ex) { failed.Add(root); errors.Add(root + ": " + ex.Message); }
                        catch (IOException) { }
                    }
                    foreach (var f in files)
                    {
                        if (now.ContainsKey(f) || IsIgnored(f)) continue;
                        if (inc != null && !SiemUtil.IsMatch(inc, Path.GetFileName(f))) continue;
                        if (now.Count >= Config.MaxFiles) { truncated = true; break; }
                        try { now[f] = Capture(f, root); }
                        catch (FileNotFoundException) { }
                        catch (Exception ex)
                        {
                            errors.Add(f + ": " + ex.Message);
                            FimEntry prev;
                            if (old.TryGetValue(f, out prev)) now[f] = prev;
                        }
                    }
                }
                if (truncated) errors.Add("Max number of files (" + Config.MaxFiles + ") reached.");

                foreach (var kv in old)
                {
                    if (now.ContainsKey(kv.Key)) continue;
                    FimPath fp;
                    if (!roots.TryGetValue(kv.Value.Root ?? "", out fp)) continue; // borttagen ur konfigurationen
                    if (IsIgnored(kv.Key)) continue;
                    bool unknown = truncated || failed.Any(d => cmp.Equals(d, kv.Key) || kv.Key.StartsWith(d.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
                    if (unknown) { now[kv.Key] = kv.Value; continue; }
                    events.Add(Make(FimChangeType.Deleted, kv.Value, null, fp, source));
                }
                foreach (var kv in now)
                {
                    FimPath fp = roots[kv.Value.Root];
                    FimEntry prev;
                    if (old.TryGetValue(kv.Key, out prev))
                    {
                        var diff = Diff(prev, kv.Value);
                        if (diff.Count > 0) { var ev = Make(FimChangeType.Modified, prev, kv.Value, fp, source); ev.ChangedFields = diff; events.Add(ev); }
                    }
                    else if (!first && _adopt != null && _adopt(kv.Key)) adopted = true;
                    else if (!first && knownRoots.Contains(kv.Value.Root))
                        events.Add(Make(FimChangeType.Added, null, kv.Value, fp, source));
                }

                string ts = SiemUtil.Iso(DateTime.UtcNow);
                bool rootsChanged = !knownRoots.SetEquals(roots.Keys);
                string prevVersion = first ? "" : (_baseline.AppVersion ?? "");
                bool absorbed = AbsorbOwnChanges(events, prevVersion);
                if (UpgradeMarkerPath != null && prevVersion != AppMeta.Version) absorbed = true;
                _baseline = new FimBaseline { CreatedUtc = first ? ts : _baseline.CreatedUtc, UpdatedUtc = ts, Roots = roots.Keys.ToList(), Entries = now.Values.ToList(), AppVersion = UpgradeMarkerPath != null ? AppMeta.Version : prevVersion };
                if (first || rootsChanged || absorbed || adopted || events.Count > 0)
                {
                    try { SiemUtil.Save(_baselinePath, _baseline); }
                    catch (Exception ex) { errors.Add("Failed to save baseline: " + ex.Message); }
                }
                if (first) SiemUtil.Log(_audit, "fim", "FIM_BASELINE", _baselinePath, "Baseline created with " + now.Count + " files");
                LastErrors = errors;
                LastScanUtc = ts;

                int logged = 0;
                foreach (var ev in events)
                {
                    if (logged++ >= 100) { SiemUtil.Log(_audit, "fim", "FIM_FLOOD", "", (events.Count - 100) + " further changes omitted in the log"); break; }
                    SiemUtil.Log(_audit, "fim", "FIM_" + ev.Change.ToString().ToUpperInvariant(), ev.Path,
                        "[" + ev.Level + "] " + ev.ChangeText + " (" + ev.Category + ") " + string.Join(", ", ev.ChangedFields.ToArray()) +
                        " | before=" + ev.BeforeSha256 + " after=" + ev.AfterSha256 + " [" + ev.Mitre + "]");
                }
            }
            lock (_events)
            {
                _events.AddRange(events);
                if (_events.Count > 2000) _events.RemoveRange(0, _events.Count - 2000);
            }
            return events;
        }

        /// <summary>Removes changes made by the program or its installation itself. They are logged as information.</summary>
        private bool AbsorbOwnChanges(List<FimEvent> events, string prevVersion)
        {
            if (UpgradeMarkerPath == null) return false;
            bool any = false;
            try
            {
                if (File.Exists(UpgradeMarkerPath))
                {
                    var m = SiemUtil.Load<UpgradeMarker>(UpgradeMarkerPath);
                    var ok = FimBridge.MatchUpgrade(m, events, UpgradeInstallDir, UpgradeRunningExe, AppMeta.Version, prevVersion, DateTime.UtcNow);
                    if (ok.Count > 0)
                    {
                        foreach (var e in ok) events.Remove(e);
                        any = true;
                        SiemUtil.Log(_audit, "fim", "FIM_UPGRADE", UpgradeInstallDir, "Upgrade to v" + AppMeta.Version + " accepted (" + string.Join(", ", ok.Select(e => Path.GetFileName(e.Path)).ToArray()) +
                            ") | before=" + m.OldExeSha256 + " after=" + m.NewExeSha256);
                    }
                    else if (events.Count > 0) SiemUtil.Log(_audit, "fim", "FIM_UPGRADE_REJECTED", UpgradeMarkerPath, "The upgrade marker did not match the changes; they are reported as usual.");
                    try { File.Delete(UpgradeMarkerPath); } catch { }
                }
                foreach (var e in events.ToList())
                {
                    if (e.Change != FimChangeType.Deleted && (e.Category == "HashaGO installation" || e.Category == "HashaGO policy file") && OwnWrites.IsOwn(e.Path, e.AfterSha256))
                    {
                        events.Remove(e); any = true;
                        SiemUtil.Log(_audit, "fim", "FIM_OWN_WRITE", e.Path, "Modified by HashaGO itself | before=" + e.BeforeSha256 + " after=" + e.AfterSha256);
                    }
                    else if (e.Category == "hosts file" && e.Change == FimChangeType.Modified && e.BeforeSha256.Length > 0 && e.BeforeSha256 == e.AfterSha256 && !e.ChangedFields.Contains("attributes"))
                        e.Level = Math.Min(e.Level, 5); // only owner/time changed, for example after own locking
                }
            }
            catch (Exception ex) { SiemUtil.Log(_audit, "fim", "FIM_ERROR", "own changes", ex.Message); }
            return any;
        }

        private List<string> Diff(FimEntry a, FimEntry b)
        {
            var d = new List<string>();
            if (a.Sha256 != b.Sha256) d.Add("content");
            if (a.Size != b.Size) d.Add("size");
            if (a.Attributes != b.Attributes) d.Add("attributes");
            if (!string.IsNullOrEmpty(a.Owner) && !string.IsNullOrEmpty(b.Owner) && a.Owner != b.Owner) d.Add("owner");
            if (a.MtimeUtc != b.MtimeUtc && (d.Count > 0 || b.HashSkipped || Config.ReportMtimeOnlyChanges)) d.Add("modified time");
            return d;
        }

        private static FimEvent Make(FimChangeType t, FimEntry a, FimEntry b, FimPath fp, string source)
        {
            var ev = new FimEvent
            {
                Id = SiemUtil.NewId(), TimeUtc = SiemUtil.Iso(DateTime.UtcNow), Change = t,
                ChangeText = t == FimChangeType.Added ? "Added" : t == FimChangeType.Deleted ? "Deleted" : "Modified",
                Path = (b ?? a).Path, Category = fp.Category ?? "", Level = fp.Level, Mitre = fp.Mitre ?? "", Source = source ?? ""
            };
            if (a != null) { ev.BeforeSha256 = a.Sha256; ev.BeforeSize = a.Size; ev.BeforeMtimeUtc = a.MtimeUtc; ev.BeforeAttributes = a.Attributes; ev.BeforeOwner = a.Owner; }
            if (b != null) { ev.AfterSha256 = b.Sha256; ev.AfterSize = b.Size; ev.AfterMtimeUtc = b.MtimeUtc; ev.AfterAttributes = b.Attributes; ev.AfterOwner = b.Owner; }
            return ev;
        }

        // ---------- Real time and schedule ----------

        public bool IsRunning { get { return _schedule != null || _debounce != null; } }

        /// <summary>Launches scheduled scanning and (if switched on) real-time monitoring.</summary>
        public void Start()
        {
            Stop();
            _disposed = false;
            if (Config.ScanIntervalSeconds > 0)
            {
                int ms = (int)Math.Min(int.MaxValue, Math.Max(10, Config.ScanIntervalSeconds) * 1000L);
                _schedule = new Timer(_ => Background("scheduled"), null, ms, ms);
            }
            if (!Config.Realtime) return;
            _debounce = new Timer(_ => { _firstDirty = DateTime.MinValue; Background("realtime"); }, null, Timeout.Infinite, Timeout.Infinite);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var fp in Config.Paths)
            {
                try
                {
                    if (fp == null || string.IsNullOrWhiteSpace(fp.Path)) continue;
                    string root = Norm(fp.Path);
                    bool isDir = Directory.Exists(root);
                    string dir = isDir ? root : Path.GetDirectoryName(root);
                    string filter = isDir ? "*" : Path.GetFileName(root);
                    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir) || !seen.Add(dir + "|" + filter)) continue;
                    var w = new FileSystemWatcher(dir, filter)
                    {
                        IncludeSubdirectories = isDir && fp.Recursive,
                        InternalBufferSize = 32768,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.Attributes | NotifyFilters.Security
                    };
                    w.Changed += (s, e) => Touch(e.FullPath);
                    w.Created += (s, e) => Touch(e.FullPath);
                    w.Deleted += (s, e) => Touch(e.FullPath);
                    w.Renamed += (s, e) => { Touch(e.OldFullPath); Touch(e.FullPath); };
                    w.Error += (s, e) => Touch(null); // overflow: do a full comparison
                    w.EnableRaisingEvents = true;
                    _watchers.Add(w);
                }
                catch (Exception ex) { LastErrors.Add("Real-time monitoring: " + ex.Message); }
            }
        }

        private void Touch(string path)
        {
            try
            {
                if (_disposed || (path != null && IsIgnored(path))) return;
                var t = _debounce;
                if (t == null) return;
                int ms = Math.Max(100, Config.DebounceMs);
                var now = DateTime.UtcNow;
                if (_firstDirty == DateTime.MinValue) _firstDirty = now;
                // Postpone, but never more than ten times the delay.
                if ((now - _firstDirty).TotalMilliseconds > ms * 10.0) { t.Change(0, Timeout.Infinite); return; }
                t.Change(ms, Timeout.Infinite);
            }
            catch (ObjectDisposedException) { }
        }

        private void Background(string source)
        {
            if (_disposed) return;
            try
            {
                var ev = Scan(source);
                var h = OnEvents;
                if (ev.Count > 0 && h != null) h(ev);
            }
            catch (Exception ex) { SiemUtil.Log(_audit, "fim", "FIM_ERROR", source, ex.Message); }
        }

        public void Stop()
        {
            _disposed = true;
            foreach (var w in _watchers) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch { } }
            _watchers.Clear();
            if (_debounce != null) { _debounce.Dispose(); _debounce = null; }
            if (_schedule != null) { _schedule.Dispose(); _schedule = null; }
        }

        public void Dispose() { Stop(); }
    }
}
