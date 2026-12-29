using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    /// <summary>Fyndlista som även bär med sig fel från skanningen.</summary>
    public class ModelScanResult : List<ModelScanFinding>
    {
        public List<string> Errors = new List<string>();
        public List<string> TruncatedFolders = new List<string>();
        public List<ModelScanFinding> Findings { get { return this; } }

        /// <summary>Skriver skanningsfel till revisionsloggen (en gång per fel).</summary>
        public int LogErrors(ThreatLogger logger, AuditLog audit)
        {
            int n = 0;
            if (logger == null) return 0;
            foreach (var e in Errors) if (logger.LogErrorOnce(audit, "ModelScanner", e)) n++;
            return n;
        }
    }

    public class ModelScanner
    {
        private readonly string _baseDir;
        private readonly string _quarantineDir;
        private readonly string _manifestPath;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 10485760 };

        public const int PerFolderLimit = 80;
        private const int MaxDirsPerRoot = 3000;
        private const int MaxPickleBytes = 16 * 1024 * 1024;
        private const int MaxZipPickleBytes = 32 * 1024 * 1024;

        /// <summary>Fel från den senaste skanningen.</summary>
        public List<string> LastScanErrors { get; private set; }
        public ModelScanResult LastResult { get; private set; }

        private static readonly HashSet<string> DangerousModules = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "os", "posix", "nt", "_winapi", "_posixsubprocess", "subprocess", "socket", "_socket", "socketserver", "webbrowser",
            "ctypes", "_ctypes", "marshal", "shutil", "urllib", "urllib2", "urllib3", "httplib", "requests", "httpx", "aiohttp",
            "http", "ftplib", "smtplib", "telnetlib", "pty", "commands", "popen2", "importlib", "imp", "runpy", "pkgutil",
            "sys", "pickle", "_pickle", "cPickle", "dill", "cloudpickle", "joblib", "pip", "ensurepip", "code", "codeop",
            "tempfile", "glob", "pathlib", "winreg", "_winreg", "msvcrt", "multiprocessing", "asyncio", "bdb", "pdb", "cProfile",
            "pydoc", "timeit", "trace", "venv", "distutils", "setuptools", "zipimport", "ssl", "_ssl", "xmlrpc",
            "idlelib", "lib2to3", "IPython", "aiofiles", "paramiko", "pexpect", "signal",
            "logging.config", "doctest", "shelve", "fileinput", "linecache"
        };

        private static readonly HashSet<string> DangerousFullNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "operator.attrgetter", "operator.methodcaller", "_operator.attrgetter", "_operator.methodcaller",
            "torch.hub.load", "torch.hub.load_state_dict_from_url", "torch.serialization._legacy_load", "torch.load",
            "torch.serialization.load", "torch._utils._import_dotted_name", "torch.jit.load",
            "torch.jit._pickle", "torch.utils.bottleneck.__main__.run_cprofile", "torch.utils._config_module.ConfigModule.load_config",
            "torch.os", "torch.sys", "torch.serialization.os", "torch.serialization.pickle",
            "numpy.load", "numpy.testing._private.utils.runstring", "numpy.lib._npyio_impl.load", "numpy.lib.npyio.load",
            "numpy.f2py.crackfortran.getlincoef", "numpy.distutils",
            "functools.reduce", "logging.config.dictConfig", "uuid._get_command_stdout",
            "io.open", "_io.open", "io.FileIO", "_io.FileIO", "codecs.open", "fileinput.input",
            "typing.get_type_hints", "inspect.getattr_static"
        };

        private static readonly HashSet<string> DangerousBuiltins = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "eval", "exec", "execfile", "__import__", "compile", "open", "getattr", "setattr", "delattr", "globals", "locals",
            "vars", "apply", "breakpoint", "input", "exit", "quit", "help", "__build_class__", "__dict__", "file", "reload"
        };

        // Funktionsnamn som är farliga oavsett via vilken modul de nås (t.ex. torch.os.system).
        private static readonly HashSet<string> DangerousLeafNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "popen", "popen2", "popen3", "popen4", "check_output", "check_call", "getoutput", "getstatusoutput",
            "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe", "spawnl", "spawnv", "spawnlp",
            "spawnvp", "posix_spawn", "posix_spawnp", "startfile", "forkpty", "__import__", "eval", "exec", "execfile",
            "run_path", "run_module", "_run_code", "import_module", "__subclasses__", "__globals__", "__builtins__",
            "__getattribute__", "urlopen", "urlretrieve", "create_connection", "rmtree", "attrgetter", "methodcaller"
        };

        private static readonly string[] SafeModulePrefixes =
        {
            "torch.", "collections.", "numpy.", "codecs.", "_codecs.", "typing.", "re."
        };

        private static readonly HashSet<string> SafeFullNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "collections.OrderedDict", "collections.defaultdict",
            "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.bytearray",
            "builtins.complex", "builtins.range", "builtins.tuple", "builtins.dict", "builtins.list",
            "builtins.int", "builtins.float", "builtins.str", "builtins.bytes", "builtins.bool", "builtins.object",
            "__builtin__.set", "__builtin__.frozenset", "__builtin__.object", "__builtin__.long", "__builtin__.xrange",
            "__builtin__.unicode", "__builtin__.bytes", "__builtin__.bytearray", "copyreg._reconstructor", "copy_reg._reconstructor",
            "argparse.Namespace", "_codecs.encode", "codecs.encode",
            "numpy.core.multiarray._reconstruct", "numpy.core.multiarray.scalar", "numpy.dtype",
            "numpy._core.multiarray._reconstruct", "numpy._core.multiarray.scalar"
        };

        // "namespace(" är borttaget: det är vanlig, ofarlig Jinja2 i chat_template.
        private static readonly string[] GgufSstiPatterns =
        {
            "__class__", "__subclasses__", "__globals__", "__builtins__", "__import__",
            "__mro__", "__init__", "__base__", "__getattribute__", "cycler", "lipsum",
            "popen", "os.system", "subprocess", "eval(", "exec(", "import os"
        };

        private static readonly string[] ModelExtensions =
        {
            ".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".h5", ".keras", ".bin", ".joblib", ".dill", ".npy"
        };

        private static readonly HashSet<string> PickleExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".dill" };

        public ModelScanner(string baseDir)
        {
            _baseDir = baseDir;
            _quarantineDir = Path.Combine(baseDir, "quarantine");
            _manifestPath = Path.Combine(_quarantineDir, "manifest.json");
            LastScanErrors = new List<string>();
            LastResult = new ModelScanResult();
        }

        /// <summary>Standardmappar i prioritetsordning. Hämtade filer (Downloads) först.</summary>
        public static List<string> GetDefaultRoots(string home, string desktop, string documents)
        {
            var roots = new List<string>();
            Action<string> add = r => { if (!string.IsNullOrWhiteSpace(r) && !roots.Contains(r, StringComparer.OrdinalIgnoreCase)) roots.Add(r); };
            add(Path.Combine(home, "Downloads"));
            add(Path.Combine(home, "Hämtade filer"));
            add(desktop);
            add(Path.Combine(home, "Desktop"));
            add(documents);
            add(Path.Combine(home, "Documents"));
            foreach (var env in new[] { "HF_HOME", "HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "OLLAMA_MODELS", "TORCH_HOME" })
            {
                try { add(Environment.GetEnvironmentVariable(env)); } catch { }
            }
            add(Path.Combine(home, ".cache", "huggingface"));
            add(Path.Combine(home, ".cache", "torch"));
            add(Path.Combine(home, ".ollama", "models"));
            add(Path.Combine(home, ".cache", "lm-studio"));
            add(Path.Combine(home, ".lmstudio", "models"));
            add(Path.Combine(home, "Models"));
            return roots;
        }

        /// <summary>Returnerar en ModelScanResult (fel finns i .Errors och i LastScanErrors).</summary>
        public List<ModelScanFinding> ScanDefaultModelLocations()
        {
            return ScanDefaultModelLocationsDetailed();
        }

        public ModelScanResult ScanDefaultModelLocationsDetailed()
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return ScanRoots(GetDefaultRoots(home,
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)), PerFolderLimit);
        }

        /// <summary>Skannar varje rotmapp med en egen filgräns.</summary>
        public ModelScanResult ScanRoots(IEnumerable<string> roots, int perFolderLimit)
        {
            var result = new ModelScanResult();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in roots)
            {
                try
                {
                    if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                    ScanRoot(root, perFolderLimit, seen, result);
                }
                catch (Exception ex) { AddError(result, root, ex.Message); }
            }
            LastResult = result;
            LastScanErrors = new List<string>(result.Errors);
            return result;
        }

        private static void AddError(ModelScanResult r, string path, string msg)
        {
            if (r.Errors.Count < 200) r.Errors.Add(path + ": " + msg);
        }

        private static readonly HashSet<string> SkipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "node_modules", "site-packages", "__pycache__", "venv", "$RECYCLE.BIN", "blobs" };

        private void ScanRoot(string root, int limit, HashSet<string> seen, ModelScanResult result)
        {
            // Bredden först, så att filer överst i mappen hinns med före djupa undermappar.
            var candidates = new List<KeyValuePair<int, FileInfo>>();
            var queue = new Queue<KeyValuePair<string, int>>();
            queue.Enqueue(new KeyValuePair<string, int>(root, 0));
            int dirs = 0;
            while (queue.Count > 0 && dirs < MaxDirsPerRoot)
            {
                var cur = queue.Dequeue();
                dirs++;
                bool ollamaBlobs = cur.Key.Replace('/', '\\').EndsWith("models\\blobs", StringComparison.OrdinalIgnoreCase);
                try
                {
                    foreach (var fi in new DirectoryInfo(cur.Key).EnumerateFiles())
                    {
                        string ext = fi.Extension.ToLowerInvariant();
                        if (!ModelExtensions.Contains(ext) && !(ollamaBlobs && ext.Length == 0)) continue;
                        candidates.Add(new KeyValuePair<int, FileInfo>(cur.Value, fi));
                    }
                }
                catch (Exception ex) { AddError(result, cur.Key, ex.Message); }
                if (cur.Value >= 6) continue;
                try
                {
                    foreach (var sub in new DirectoryInfo(cur.Key).EnumerateDirectories())
                    {
                        string name = sub.Name;
                        if (name.StartsWith(".")) continue;
                        // Windows egna kompatibilitetslänkar (t.ex. "Min musik") är dolda systemlänkar som alltid nekar åtkomst.
                        const FileAttributes legacyLink = FileAttributes.ReparsePoint | FileAttributes.Hidden | FileAttributes.System;
                        if ((sub.Attributes & legacyLink) == legacyLink) continue;
                        if (SkipDirs.Contains(name) && !sub.FullName.Replace('/', '\\').EndsWith("models\\blobs", StringComparison.OrdinalIgnoreCase)) continue;
                        queue.Enqueue(new KeyValuePair<string, int>(sub.FullName, cur.Value + 1));
                    }
                }
                catch (Exception ex) { AddError(result, cur.Key, ex.Message); }
            }
            if (queue.Count > 0) result.TruncatedFolders.Add(root);

            // Pickle-filer prioriteras, därefter grunda och nyaste filer.
            var ordered = candidates
                .OrderBy(c => PickleExtensions.Contains(c.Value.Extension) && !c.Value.Extension.Equals(".bin", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
                .ThenBy(c => c.Key)
                .ThenByDescending(c => { try { return c.Value.LastWriteTimeUtc; } catch { return DateTime.MinValue; } });

            int count = 0;
            foreach (var c in ordered)
            {
                string f = c.Value.FullName;
                if (count >= limit) { if (!result.TruncatedFolders.Contains(root)) result.TruncatedFolders.Add(root); break; }
                if (!seen.Add(f)) continue;
                try
                {
                    string ext = c.Value.Extension.ToLowerInvariant();
                    if ((ext == ".bin" || ext == ".npy" || ext.Length == 0) && !LooksLikeModel(f, ext)) continue;
                    var finding = InspectFileCore(f);
                    result.Add(finding);
                    count++;
                }
                catch (Exception ex)
                {
                    AddError(result, f, ex.Message); // en låst fil stoppar aldrig resten av mappen
                }
            }
        }

        private static bool LooksLikeModel(string path, string ext)
        {
            byte[] h = ReadPrefix(path, 256);
            if (ext.Length == 0) return h.Length >= 4 && Encoding.ASCII.GetString(h, 0, 4) == "GGUF";
            if (ext == ".npy") return NpyHasObjects(h);
            return IsZip(h) || (h.Length >= 2 && h[0] == 0x80 && h[1] >= 2 && h[1] <= 5) || IsSevenZip(h) ||
                   (h.Length > 3 && h[0] == (byte)'c' && Regex.IsMatch(Encoding.ASCII.GetString(h), @"^c[\w.]+\n[\w.]+\n"));
        }

        private static bool NpyHasObjects(byte[] h)
        {
            if (h.Length < 10 || h[0] != 0x93 || Encoding.ASCII.GetString(h, 1, 5) != "NUMPY") return false;
            return Regex.IsMatch(Encoding.ASCII.GetString(h), @"'descr'\s*:\s*'[|<>]?O");
        }

        public ModelScanFinding InspectFile(string path)
        {
            try { return InspectFileCore(path); }
            catch (Exception ex)
            {
                string name = path ?? "";
                int cut = Math.Max(name.LastIndexOf('\\'), name.LastIndexOf('/'));
                var f = new ModelScanFinding
                {
                    Id = "model:" + name.ToLowerInvariant(), FilePath = path, FileName = name.Substring(cut + 1), Format = "OKÄNT",
                    Sha256 = "", RiskScore = 30, RiskLevel = "medel", Verdict = "okänd", MitreAtlas = "AML.T0010", OwaspTag = "LLM04",
                    Details = "Filen kunde inte läsas och är inte kontrollerad: " + ex.Message
                };
                LastScanErrors = new List<string>(LastScanErrors) { path + ": " + ex.Message };
                return f;
            }
        }

        private ModelScanFinding InspectFileCore(string path)
        {
            var fi = new FileInfo(path);
            string ext = fi.Extension.ToLowerInvariant();
            var finding = new ModelScanFinding
            {
                Id = "model:" + path.ToLowerInvariant(),
                FilePath = path,
                FileName = fi.Name,
                Format = ext.TrimStart('.').ToUpperInvariant(),
                SizeBytes = fi.Exists ? fi.Length : 0,
                RiskScore = 10,
                RiskLevel = "låg",
                Verdict = "ren",
                MitreAtlas = "AML.T0010",
                OwaspTag = "LLM04",
                Details = "Statisk modellkontroll genomförd utan exekvering."
            };

            if (!fi.Exists)
            {
                finding.Details = "Filen hittades ej.";
                return finding;
            }

            // SHA-256 bara för filer upp till 100 MB (stora GGUF-filer skulle ta för lång tid).
            if (fi.Length <= 100L * 1024 * 1024)
                finding.Sha256 = ComputeSha256(path);
            else
                finding.Sha256 = "(stor fil >100 MB — header-kontrollerad)";

            try
            {
                if (PickleExtensions.Contains(ext)) InspectPickleOrPyTorchFile(path, ext, finding);
                else if (ext == ".npy") InspectNpyFile(path, finding);
                else if (ext == ".gguf" || ext.Length == 0) InspectGgufFile(path, finding);
                else if (ext == ".safetensors") InspectSafetensorsFile(path, finding);
                else if (ext == ".onnx") InspectOnnxFile(path, finding);
                else if (ext == ".h5" || ext == ".keras") InspectKerasFile(path, finding);
            }
            catch (IOException) { throw; }
            catch (UnauthorizedAccessException) { throw; }
            catch (Exception ex)
            {
                MarkUninspectable(finding, 55, "Statisk analys kunde inte slutföras: " + ex.Message);
            }
            return finding;
        }

        private static void MarkUninspectable(ModelScanFinding f, int score, string why)
        {
            f.DangerousItems.Add(why);
            if (score <= f.RiskScore) return;
            f.RiskScore = score;
            f.RiskLevel = score >= 70 ? "hög" : "medel";
            f.Verdict = "okänd";
            f.MitreAtlas = "AML.T0076";
            f.Details = why;
        }

        private static byte[] ReadUpTo(Stream s, int max)
        {
            var ms = new MemoryStream();
            var buf = new byte[81920];
            while (ms.Length < max)
            {
                int r = s.Read(buf, 0, (int)Math.Min(buf.Length, max - ms.Length));
                if (r <= 0) break;
                ms.Write(buf, 0, r);
            }
            return ms.ToArray();
        }

        private static byte[] ReadPrefix(string path, int max)
        {
            using (var fs = SafeFile.OpenShared(path)) return ReadUpTo(fs, max);
        }

        private static bool IsZip(byte[] h) { return h.Length >= 4 && h[0] == 0x50 && h[1] == 0x4B && (h[2] == 3 || h[2] == 5) && (h[3] == 4 || h[3] == 6); }
        private static bool IsSevenZip(byte[] h) { return h.Length >= 6 && h[0] == 0x37 && h[1] == 0x7A && h[2] == 0xBC && h[3] == 0xAF && h[4] == 0x27 && h[5] == 0x1C; }

        private static void InspectNpyFile(string path, ModelScanFinding finding)
        {
            byte[] buf = ReadPrefix(path, MaxPickleBytes);
            finding.Format = "NPY";
            if (!NpyHasObjects(buf.Take(4096).ToArray())) return;
            int start = buf[6] == 1 ? 10 + BitConverter.ToUInt16(buf, 8) : 12 + (int)Math.Min(BitConverter.ToUInt32(buf, 8), (uint)buf.Length);
            if (start >= buf.Length) return;
            var body = new byte[buf.Length - start];
            Buffer.BlockCopy(buf, start, body, 0, body.Length);
            MergePickleResult(finding, InspectBytesPickle(body), Path.GetFileName(path));
        }

        private static void InspectPickleOrPyTorchFile(string path, string ext, ModelScanFinding finding)
        {
            byte[] header = ReadPrefix(path, 512);
            if (header.Length < 2) return;
            bool strictPickle = ext == ".pkl" || ext == ".pickle" || ext == ".joblib" || ext == ".dill";

            if (IsZip(header))
            {
                finding.Format = "PYTORCH-ZIP";
                using (var fs = SafeFile.OpenShared(path))
                {
                    ZipArchive zip;
                    try { zip = new ZipArchive(fs, ZipArchiveMode.Read, false); var probe = zip.Entries.Count; }
                    catch (InvalidDataException ex)
                    {
                        // Trasiga zip-arkiv används för att undgå skanning. Leta rått i filen.
                        MarkUninspectable(finding, 70, "Skadat eller manipulerat ZIP-arkiv: " + ex.Message);
                        fs.Position = 0;
                        MergePickleResult(finding, RawScanOnly(ReadUpTo(fs, MaxPickleBytes)), Path.GetFileName(path));
                        return;
                    }
                    using (zip)
                    {
                        int checkedCount = 0;
                        foreach (var entry in zip.Entries)
                        {
                            string ename = entry.FullName.ToLowerInvariant();
                            if (!(ename.EndsWith(".pkl") || ename.EndsWith(".pickle") || ename.EndsWith("/data.pkl"))) continue;
                            if (++checkedCount > 50) { MarkUninspectable(finding, 55, "För många pickle-strömmar i arkivet."); break; }
                            try
                            {
                                using (var es = entry.Open())
                                {
                                    byte[] data = ReadUpTo(es, MaxZipPickleBytes);
                                    MergePickleResult(finding, InspectBytesPickle(data), entry.FullName);
                                    if (es.ReadByte() >= 0) MarkUninspectable(finding, 55, entry.FullName + " är för stor för fullständig kontroll.");
                                }
                            }
                            catch (Exception ex)
                            {
                                MarkUninspectable(finding, 70, entry.FullName + " kunde inte packas upp: " + ex.Message);
                            }
                        }
                        if (checkedCount == 0 && finding.DangerousItems.Count == 0)
                            finding.Details = "ZIP-arkiv utan .pkl-strömmar (statiskt kontrollerat).";
                    }
                }
                return;
            }

            finding.Format = "PICKLE";
            string label = Path.GetFileName(path);
            bool gzip = header[0] == 0x1F && header[1] == 0x8B;
            bool zlib = header[0] == 0x78 && ((header[0] << 8) | header[1]) % 31 == 0;
            if (gzip || zlib)
            {
                finding.Format = gzip ? "PICKLE-GZIP" : "PICKLE-ZLIB";
                try
                {
                    using (var fs = SafeFile.OpenShared(path))
                    {
                        if (zlib) fs.Position = 2;
                        using (Stream ds = gzip ? (Stream)new GZipStream(fs, CompressionMode.Decompress) : new DeflateStream(fs, CompressionMode.Decompress))
                            MergePickleResult(finding, InspectBytesPickle(ReadUpTo(ds, MaxPickleBytes)), label);
                    }
                }
                catch (InvalidDataException ex) { MarkUninspectable(finding, 60, "Komprimerad modell kunde inte packas upp: " + ex.Message); }
                return;
            }
            string asc = Encoding.ASCII.GetString(header, 0, Math.Min(6, header.Length));
            bool otherPacked = IsSevenZip(header) || asc.StartsWith("BZh") || asc.StartsWith("Rar!") || asc.StartsWith("ZF") && ext == ".joblib" ||
                (header.Length >= 6 && header[0] == 0xFD && asc.Substring(1) == "7zXZ\0") ||
                (header.Length >= 4 && header[0] == 0x04 && header[1] == 0x22 && header[2] == 0x4D && header[3] == 0x18) ||
                (header.Length >= 4 && header[0] == 0x28 && header[1] == 0xB5 && header[2] == 0x2F && header[3] == 0xFD);
            if (otherPacked)
            {
                MarkUninspectable(finding, 60, "Modellen ligger i ett komprimerat format som inte kan granskas (7z/rar/xz/bz2/lz4/zstd).");
                return;
            }

            byte[] buf = ReadPrefix(path, MaxPickleBytes);
            // .pth används även som textfil för Pythons sökvägar.
            if (ext == ".pth" && !(header[0] == 0x80) && header.All(b => b == 9 || b == 10 || b == 13 || (b >= 32 && b < 127)) && !Regex.IsMatch(Encoding.ASCII.GetString(header), @"^[ci(]"))
            {
                finding.Format = "PTH-TEXT";
                finding.Details = "Textbaserad .pth-fil (ingen pickle).";
                return;
            }
            var res = InspectBytesPickle(buf, strictPickle || header[0] == 0x80, ext == ".joblib");
            MergePickleResult(finding, res, label);
        }

        private static void MergePickleResult(ModelScanFinding target, ModelScanFinding sub, string sourceLabel)
        {
            foreach (var item in sub.DangerousItems)
            {
                string tagged = sourceLabel + ": " + item;
                if (!target.DangerousItems.Contains(tagged)) target.DangerousItems.Add(tagged);
            }
            if (sub.RiskScore > target.RiskScore)
            {
                target.RiskScore = sub.RiskScore;
                target.RiskLevel = sub.RiskLevel;
                target.Verdict = sub.Verdict;
                target.Details = sub.Details;
                target.MitreAtlas = sub.MitreAtlas;
            }
        }

        public static bool IsDangerousImport(string mod, string name)
        {
            mod = (mod ?? "").Trim(); name = (name ?? "").Trim();
            string full = mod + "." + name;
            var parts = full.Split('.');
            if (DangerousModules.Contains(parts[0])) return true;
            if ((parts[0].Equals("builtins", StringComparison.OrdinalIgnoreCase) || parts[0].Equals("__builtin__", StringComparison.OrdinalIgnoreCase) || parts[0].Equals("__builtins__", StringComparison.OrdinalIgnoreCase))
                && parts.Length > 1 && DangerousBuiltins.Contains(parts[1])) return true;
            string prefix = parts[0];
            for (int i = 1; i < parts.Length; i++)
            {
                prefix += "." + parts[i];
                if (DangerousModules.Contains(prefix) || DangerousFullNames.Contains(prefix)) return true;
            }
            // Protokoll 4 tillåter punktade namn, t.ex. collections + "abc.sys.modules".
            var nameParts = name.Split('.');
            if (nameParts.Length > 1 && nameParts.Any(p => DangerousModules.Contains(p) || DangerousBuiltins.Contains(p))) return true;
            return DangerousLeafNames.Contains(parts[parts.Length - 1]);
        }

        private static ModelScanFinding NewPickleFinding()
        {
            return new ModelScanFinding
            {
                Format = "PICKLE", RiskScore = 15, RiskLevel = "låg", Verdict = "ren", MitreAtlas = "AML.T0010", OwaspTag = "LLM04",
                Details = "Inga farliga pickle-opkoder eller osäkra importer funna."
            };
        }

        private static readonly Regex RawGlobal = new Regex(@"[ci]([A-Za-z_][\w.]{0,100})\r?\n([A-Za-z_][\w.]{0,100})\r?\n", RegexOptions.CultureInvariant);

        private static void RawScan(byte[] data, int from, List<string[]> imports)
        {
            if (from >= data.Length) return;
            string s = Encoding.GetEncoding(28591).GetString(data, from, data.Length - from);
            foreach (Match m in RawGlobal.Matches(s))
                if (IsDangerousImport(m.Groups[1].Value, m.Groups[2].Value)) imports.Add(new[] { m.Groups[1].Value, m.Groups[2].Value });
        }

        private static ModelScanFinding RawScanOnly(byte[] data)
        {
            var f = NewPickleFinding();
            var imports = new List<string[]>();
            RawScan(data, 0, imports);
            if (imports.Count > 0) Score(f, imports, true, null);
            return f;
        }

        /// <summary>Statisk tolkning av pickle-opkoder (protokoll 0–5). Kör aldrig någon kod.</summary>
        public static ModelScanFinding InspectBytesPickle(byte[] data)
        {
            return InspectBytesPickle(data, true, false);
        }

        private class PState
        {
            public List<string> Stack = new List<string>();
            public List<int> Marks = new List<int>();
            public Dictionary<long, string> Memo = new Dictionary<long, string>();
            public string Top { get { return Stack.Count > 0 ? Stack[Stack.Count - 1] : null; } }
            public void Push(string v) { Stack.Add(v); }
            public string Pop() { if (Stack.Count == 0) return null; string v = Stack[Stack.Count - 1]; Stack.RemoveAt(Stack.Count - 1); return v; }
            public void PopN(int n) { int k = Math.Min(n, Stack.Count); Stack.RemoveRange(Stack.Count - k, k); }
            public void PopMark()
            {
                if (Marks.Count == 0) { Stack.Clear(); return; }
                int m = Math.Min(Marks[Marks.Count - 1], Stack.Count);
                Marks.RemoveAt(Marks.Count - 1);
                Stack.RemoveRange(m, Stack.Count - m);
            }
        }

        private static string Str(byte[] d, int i, int n) { return n <= 1024 ? Encoding.UTF8.GetString(d, i, n) : null; }

        private static string Unescape(string s)
        {
            if (s.IndexOf('\\') < 0) return s;
            return Regex.Replace(s, @"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([0-7]{1,3}))", m =>
            {
                long v = m.Groups[4].Success ? Convert.ToInt64(m.Groups[4].Value, 8) : Convert.ToInt64(m.Groups[1].Value + m.Groups[2].Value + m.Groups[3].Value, 16);
                return v < 0x10000 ? ((char)v).ToString() : "?";
            });
        }

        private static ModelScanFinding InspectBytesPickle(byte[] d, bool strict, bool joblib)
        {
            var finding = NewPickleFinding();
            if (d == null || d.Length == 0) return finding;

            var imports = new List<string[]>();
            bool call = false;
            string anomaly = null;
            var st = new PState();
            int i = 0, len = d.Length, streams = 0, steps = 0;
            bool stopped = false;

            while (i < len)
            {
                if (++steps > 4000000) { anomaly = "Pickle-strömmen är för lång för fullständig kontroll."; break; }
                int at = i;
                byte op = d[i++];
                long n = 0;
                bool trunc = false;
                string line;
                switch (op)
                {
                    case 0x2E: // STOP
                        stopped = true; streams++;
                        st = new PState();
                        if (i >= len) break;
                        // Flera pickle-strömmar i följd (äldre PyTorch-format). Rådata efteråt genomsöks.
                        if (streams < 16 && (d[i] == 0x80 || d[i] == (byte)'c' || d[i] == (byte)'(' || d[i] == (byte)']' || d[i] == (byte)'}')) { stopped = false; break; }
                        RawScan(d, i, imports); i = len; break;
                    case 0x28: st.Marks.Add(st.Stack.Count); break; // MARK
                    case 0x80: if (i + 1 > len) trunc = true; else i += 1; break; // PROTO
                    case 0x95: if (i + 8 > len) trunc = true; else i += 8; break; // FRAME
                    case (byte)'I': case (byte)'L': case (byte)'F': case (byte)'P': ReadLineAscii(d, ref i); st.Push(null); break;
                    case (byte)'K': case 0x88: case 0x89: case (byte)'N': case (byte)')': case (byte)']': case (byte)'}': case 0x8F:
                        if (op == (byte)'K') { if (i + 1 > len) { trunc = true; break; } i += 1; }
                        st.Push(null); break;
                    case (byte)'M': if (i + 2 > len) trunc = true; else { i += 2; st.Push(null); } break;
                    case (byte)'J': if (i + 4 > len) trunc = true; else { i += 4; st.Push(null); } break;
                    case (byte)'G': if (i + 8 > len) trunc = true; else { i += 8; st.Push(null); } break;
                    case 0x8A: if (i + 1 > len) { trunc = true; break; } n = d[i++]; if (n > len - i) { trunc = true; break; } i += (int)n; st.Push(null); break; // LONG1
                    case 0x8B: if (i + 4 > len) { trunc = true; break; } n = BitConverter.ToUInt32(d, i); i += 4; if (n > len - i) { trunc = true; break; } i += (int)n; st.Push(null); break; // LONG4
                    case 0x8C: case (byte)'U': case (byte)'C':
                        if (i + 1 > len) { trunc = true; break; } n = d[i++];
                        if (n > len - i) { trunc = true; break; }
                        st.Push(op == (byte)'C' ? null : Str(d, i, (int)n)); i += (int)n; break;
                    case (byte)'X': case (byte)'T': case (byte)'B':
                        if (i + 4 > len) { trunc = true; break; } n = BitConverter.ToUInt32(d, i); i += 4;
                        if (n > len - i) { trunc = true; break; }
                        st.Push(op == (byte)'B' ? null : Str(d, i, (int)n)); i += (int)n; break;
                    case 0x8D: case 0x8E: case 0x96:
                        if (i + 8 > len) { trunc = true; break; } n = BitConverter.ToInt64(d, i); i += 8;
                        if (n < 0 || n > len - i) { trunc = true; break; }
                        st.Push(op == 0x8D ? Str(d, i, (int)n) : null); i += (int)n; break;
                    case (byte)'S':
                        line = ReadLineAscii(d, ref i).Trim();
                        if (line.Length >= 2 && (line[0] == '\'' || line[0] == '"')) line = line.Substring(1, line.Length - 2);
                        st.Push(Unescape(line)); break;
                    case (byte)'V': st.Push(Unescape(ReadLineAscii(d, ref i))); break;
                    case (byte)'c': case (byte)'i':
                    {
                        string mod = ReadLineAscii(d, ref i), name = ReadLineAscii(d, ref i);
                        if (mod.Length > 0) imports.Add(new[] { mod, name });
                        if (op == (byte)'i') { call = true; st.PopMark(); }
                        st.Push(null); break;
                    }
                    case 0x93: // STACK_GLOBAL
                    {
                        string name = st.Pop(), mod = st.Pop();
                        if (mod != null && name != null) imports.Add(new[] { mod, name });
                        else anomaly = "STACK_GLOBAL med argument som inte kunde fastställas.";
                        st.Push(null); break;
                    }
                    case 0x82: case 0x83: case 0x84: // EXT1/2/4
                        n = op == 0x82 ? 1 : op == 0x83 ? 2 : 4;
                        if (n > len - i) { trunc = true; break; }
                        i += (int)n; anomaly = "Dold import via EXT-opkod."; st.Push(null); break;
                    case (byte)'p': case (byte)'q': case (byte)'r': case 0x94: // PUT, BINPUT, LONG_BINPUT, MEMOIZE
                        if (op == (byte)'p') { long.TryParse(ReadLineAscii(d, ref i), out n); }
                        else if (op == (byte)'q') { if (i + 1 > len) { trunc = true; break; } n = d[i++]; }
                        else if (op == (byte)'r') { if (i + 4 > len) { trunc = true; break; } n = BitConverter.ToUInt32(d, i); i += 4; }
                        else n = st.Memo.Count;
                        st.Memo[n] = st.Top; break;
                    case (byte)'g': case (byte)'h': case (byte)'j': // GET, BINGET, LONG_BINGET
                    {
                        if (op == (byte)'g') { long.TryParse(ReadLineAscii(d, ref i), out n); }
                        else if (op == (byte)'h') { if (i + 1 > len) { trunc = true; break; } n = d[i++]; }
                        else { if (i + 4 > len) { trunc = true; break; } n = BitConverter.ToUInt32(d, i); i += 4; }
                        string v; st.Memo.TryGetValue(n, out v); st.Push(v); break;
                    }
                    case (byte)'0': st.Pop(); break;
                    case (byte)'1': st.PopMark(); break;
                    case (byte)'2': st.Push(st.Top); break;
                    case (byte)'t': case (byte)'l': case (byte)'d': case 0x91: st.PopMark(); st.Push(null); break;
                    case (byte)'o': call = true; st.PopMark(); st.Push(null); break;
                    case 0x85: st.PopN(1); st.Push(null); break;
                    case 0x86: st.PopN(2); st.Push(null); break;
                    case 0x87: st.PopN(3); st.Push(null); break;
                    case (byte)'R': case 0x81: call = true; st.PopN(2); st.Push(null); break;
                    case 0x92: call = true; st.PopN(3); st.Push(null); break;
                    case (byte)'a': case (byte)'b': st.Pop(); break;
                    case (byte)'s': st.PopN(2); break;
                    case (byte)'e': case (byte)'u': case 0x90: st.PopMark(); break;
                    case (byte)'Q': st.Pop(); st.Push(null); break;
                    case 0x97: st.Push(null); break;
                    case 0x98: break;
                    default:
                        // joblib bäddar in råa arrayer; äldre PyTorch avslutas med rådata.
                        if (streams == 0 && !joblib) anomaly = "Okänd pickle-opkod 0x" + op.ToString("x2") + " vid position " + at + ".";
                        RawScan(d, at, imports); i = len; stopped = true; break;
                }
                if (trunc)
                {
                    if (streams == 0 && !joblib && len < MaxPickleBytes) anomaly = "Trunkerad eller trasig pickle-ström.";
                    RawScan(d, at, imports); i = len; stopped = true;
                }
            }
            if (!stopped && streams == 0 && anomaly == null && len < MaxPickleBytes && !joblib) anomaly = "Pickle-strömmen saknar STOP.";
            Score(finding, imports, call, strict ? anomaly : null);
            return finding;
        }

        private static void Score(ModelScanFinding finding, List<string[]> imports, bool call, string anomaly)
        {
            bool crit = false, unknown = false;
            var seen = new HashSet<string>();
            foreach (var imp in imports)
            {
                string full = imp[0] + "." + imp[1];
                if (!seen.Add(full)) continue;
                if (IsDangerousImport(imp[0], imp[1]))
                {
                    crit = true;
                    finding.DangerousItems.Insert(0, "FARLIG IMPORT: " + full + (call ? " (+REDUCE/CALL)" : ""));
                }
                else if (!SafeFullNames.Contains(full) && !SafeModulePrefixes.Any(p => full.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                {
                    unknown = true;
                    if (finding.DangerousItems.Count < 50) finding.DangerousItems.Add("OKÄND IMPORT: " + full);
                }
            }
            if (anomaly != null) finding.DangerousItems.Add(anomaly);
            if (crit)
            {
                finding.RiskScore = 98; finding.RiskLevel = "kritisk"; finding.Verdict = "osäker";
                finding.Details = "SKADLIG PICKLE-KOD UPPTÄCKT! Farlig import (" + string.Join(", ", finding.DangerousItems.Take(3)) + ") kan köra godtycklig kod vid inläsning.";
            }
            else if (anomaly != null)
            {
                finding.RiskScore = 60; finding.RiskLevel = "medel"; finding.Verdict = "okänd"; finding.MitreAtlas = "AML.T0076";
                finding.Details = "Misstänkt pickle-struktur: " + anomaly;
            }
            else if (unknown)
            {
                finding.RiskScore = 55; finding.RiskLevel = "medel"; finding.Verdict = "okänd";
                finding.Details = "Pickle-modell innehåller importer utanför strikt vitlista: " + string.Join(", ", finding.DangerousItems.Take(3));
            }
            else finding.Details = "Pickle kontrollerad statiskt (" + imports.Count + " godkända importer, 0 farliga opkoder).";
        }

        private static string ReadLineAscii(byte[] data, ref int idx)
        {
            int start = idx;
            while (idx < data.Length && data[idx] != 0x0A) idx++;
            int count = idx - start;
            if (idx < data.Length) idx++;
            if (count > 0 && data[start + count - 1] == 0x0D) count--;
            if (count <= 0) return "";
            return Encoding.UTF8.GetString(data, start, Math.Min(count, 1024));
        }

        private static void InspectGgufFile(string path, ModelScanFinding finding)
        {
            // Read up to first 4 MB of GGUF header + KV metadata
            byte[] buf = ReadPrefix(path, 16 * 1024 * 1024);
            var res = InspectBytesGguf(buf);
            finding.Format = "GGUF";
            finding.RiskScore = res.RiskScore;
            finding.RiskLevel = res.RiskLevel;
            finding.Verdict = res.Verdict;
            finding.Details = res.Details;
            finding.DangerousItems.AddRange(res.DangerousItems);
            finding.OwaspTag = res.OwaspTag;
        }

        /// <summary>
        /// Statisk granskning av GGUF-huvud och tokenizer.chat_template (CVE-2024-34359).
        /// </summary>
        public static ModelScanFinding InspectBytesGguf(byte[] data)
        {
            var finding = new ModelScanFinding
            {
                Format = "GGUF",
                RiskScore = 10,
                RiskLevel = "låg",
                Verdict = "ren",
                MitreAtlas = "AML.T0010",
                OwaspTag = "LLM04",
                Details = "GGUF-header & metadata kontrollerade statiskt (ingen SSTI i chat_template)."
            };
            if (data == null || data.Length < 24) return finding;
            if (data[0] != (byte)'G' || data[1] != (byte)'G' || data[2] != (byte)'U' || data[3] != (byte)'F')
            {
                finding.RiskScore = 40;
                finding.RiskLevel = "medel";
                finding.Verdict = "okänd";
                finding.Details = "Ogiltigt GGUF-filhuvud (saknar GGUF-magi).";
                return finding;
            }

            uint version = BitConverter.ToUInt32(data, 4);
            ulong kvCount = BitConverter.ToUInt64(data, 16);
            int pos = 24;
            int maxKv = (int)Math.Min(kvCount, 2048UL);
            int templatesFound = 0;

            for (int k = 0; k < maxKv && pos < data.Length; k++)
            {
                string key;
                if (!TryReadGgufString(data, ref pos, out key)) break;
                if (pos + 4 > data.Length) break;
                uint vtype = BitConverter.ToUInt32(data, pos);
                pos += 4;

                if (vtype == 8) // STRING
                {
                    string val;
                    if (!TryReadGgufString(data, ref pos, out val)) break;
                    if (key.IndexOf("chat_template", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        templatesFound++;
                        string low = val.ToLowerInvariant();
                        foreach (var pat in GgufSstiPatterns)
                        {
                            if (low.Contains(pat))
                                finding.DangerousItems.Add("GGUF chat_template SSTI (" + key + "): " + pat);
                        }
                    }
                }
                else
                {
                    if (!TrySkipGgufValue(data, ref pos, vtype, 0)) break;
                }
            }

            if (finding.DangerousItems.Count > 0)
            {
                finding.RiskScore = 96;
                finding.RiskLevel = "kritisk";
                finding.Verdict = "osäker";
                finding.OwaspTag = "LLM04 / CVE-2024-34359";
                finding.Details = "KRITISK GGUF-SSTI (CVE-2024-34359)! Skadlig Jinja2-kod i tokenizer.chat_template: " +
                                  string.Join(", ", finding.DangerousItems.Take(3));
            }
            else
            {
                finding.Details = "GGUF v" + version + " statiskt kontrollerad (" + templatesFound + " chat_template granskade, 0 SSTI-träffar).";
            }
            return finding;
        }

        private static bool TryReadGgufString(byte[] data, ref int pos, out string str)
        {
            str = "";
            if (pos + 8 > data.Length) return false;
            ulong slen = BitConverter.ToUInt64(data, pos);
            pos += 8;
            if (slen > (ulong)(data.Length - pos) || slen > 2 * 1024 * 1024) return false;
            str = Encoding.UTF8.GetString(data, pos, (int)slen);
            pos += (int)slen;
            return true;
        }

        private static bool TrySkipGgufValue(byte[] data, ref int pos, uint vtype, int depth)
        {
            if (depth > 4) return false;
            switch (vtype)
            {
                case 0: case 1: case 7: if (pos + 1 > data.Length) return false; pos += 1; return true;
                case 2: case 3: if (pos + 2 > data.Length) return false; pos += 2; return true;
                case 4: case 5: case 6: if (pos + 4 > data.Length) return false; pos += 4; return true;
                case 10: case 11: case 12: if (pos + 8 > data.Length) return false; pos += 8; return true;
                case 8:
                    string dummy;
                    return TryReadGgufString(data, ref pos, out dummy);
                case 9: // ARRAY
                    if (pos + 12 > data.Length) return false;
                    uint elemType = BitConverter.ToUInt32(data, pos);
                    ulong count = BitConverter.ToUInt64(data, pos + 4);
                    pos += 12;
                    if (count > 2000000) return false;
                    for (ulong j = 0; j < count; j++)
                        if (!TrySkipGgufValue(data, ref pos, elemType, depth + 1)) return false;
                    return true;
                default:
                    return false;
            }
        }

        private static void InspectSafetensorsFile(string path, ModelScanFinding finding)
        {
            finding.Format = "SAFETENSORS";
            using (var fs = SafeFile.OpenShared(path))
            {
                byte[] lenBuf = new byte[8];
                if (fs.Read(lenBuf, 0, 8) < 8) return;
                ulong headerLen = BitConverter.ToUInt64(lenBuf, 0);
                if (headerLen == 0 || headerLen > 100UL * 1024 * 1024)
                {
                    finding.RiskScore = 80;
                    finding.RiskLevel = "hög";
                    finding.Verdict = "osäker";
                    finding.DangerousItems.Add("Ogiltig/onormalt stor Safetensors-header: " + headerLen + " byte");
                    finding.Details = "Safetensors-fil har onormalt filhuvud (>100 MB eller 0 byte) — risk för DoS/minnesfel.";
                    return;
                }
                int readLen = (int)Math.Min(headerLen, 2 * 1024 * 1024);
                byte[] hBytes = new byte[readLen];
                fs.Read(hBytes, 0, readLen);
                string headerStr = Encoding.UTF8.GetString(hBytes);
                if (!headerStr.TrimStart().StartsWith("{"))
                {
                    finding.RiskScore = 70;
                    finding.RiskLevel = "hög";
                    finding.Verdict = "osäker";
                    finding.DangerousItems.Add("Ogiltig JSON i Safetensors-header");
                    finding.Details = "Safetensors-header är ej giltig JSON.";
                    return;
                }
                string low = headerStr.ToLowerInvariant();
                foreach (var pat in new[] { "<script", "powershell", "subprocess", "os.system", "eval(", "exec(", "curl ", "wget " })
                {
                    if (low.Contains(pat))
                        finding.DangerousItems.Add("Misstänkt metadata-nyttolast: " + pat);
                }
                if (finding.DangerousItems.Count > 0)
                {
                    finding.RiskScore = 72;
                    finding.RiskLevel = "hög";
                    finding.Verdict = "osäker";
                    finding.Details = "Safetensors metadata innehåller misstänkt kod/kommando: " + string.Join(", ", finding.DangerousItems);
                }
                else
                {
                    finding.RiskScore = 5;
                    finding.RiskLevel = "låg";
                    finding.Verdict = "ren";
                    finding.Details = "Safetensors JSON-header validerad (" + headerLen + " byte) — säkert tensorformat utan kodexekvering.";
                }
            }
        }

        private static void InspectOnnxFile(string path, ModelScanFinding finding)
        {
            finding.Format = "ONNX";
            byte[] buf = ReadPrefix(path, 2 * 1024 * 1024);
            string ascii = Encoding.ASCII.GetString(buf);
            foreach (var marker in new[] { "PyOp", "PythonOp", "CustomOp", "..\\..\\", "../../", "subprocess", "os.system" })
            {
                if (ascii.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                    finding.DangerousItems.Add("ONNX custom-op / sökväg: " + marker);
            }
            if (finding.DangerousItems.Count > 0)
            {
                finding.RiskScore = 78;
                finding.RiskLevel = "hög";
                finding.Verdict = "osäker";
                finding.Details = "ONNX-modell innehåller anpassade operatorer eller osäkra filreferenser: " + string.Join(", ", finding.DangerousItems);
            }
            else
            {
                finding.Details = "ONNX statiskt kontrollerad — inga anpassade Python/Custom-operatorer funna.";
            }
        }

        private static void InspectKerasFile(string path, ModelScanFinding finding)
        {
            finding.Format = "KERAS";
            string textToScan = "";
            if (path.EndsWith(".keras", StringComparison.OrdinalIgnoreCase))
            {
                using (var fs = SafeFile.OpenShared(path))
                    using (var zip = new ZipArchive(fs, ZipArchiveMode.Read, false))
                    {
                        var cfg = zip.GetEntry("config.json");
                        if (cfg != null)
                        {
                            using (var sr = new StreamReader(cfg.Open()))
                                textToScan = sr.ReadToEnd();
                        }
                    }
            }
            else
            {
                byte[] buf = ReadPrefix(path, 2 * 1024 * 1024);
                textToScan = Encoding.ASCII.GetString(buf);
            }

            if (textToScan.IndexOf("\"Lambda\"", StringComparison.OrdinalIgnoreCase) >= 0 ||
                textToScan.IndexOf("function_type", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                finding.DangerousItems.Add("Keras Lambda-lager (kan köra godtycklig Python-kod vid laddning)");
                finding.RiskScore = 88;
                finding.RiskLevel = "kritisk";
                finding.Verdict = "osäker";
                finding.Details = "VARNING: Keras-modell innehåller Lambda-lager som kan exekvera kod vid inläsning!";
            }
            else
            {
                finding.Details = "Keras-modell statiskt kontrollerad — inga Lambda-lager funna.";
            }
        }

        public QuarantineRecord QuarantineFile(string filePath, string reason, AuditLog audit)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
                throw new FileNotFoundException("Filen hittades ej: " + filePath);

            Directory.CreateDirectory(_quarantineDir);
            string sha = ComputeSha256(filePath);
            string id = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N").Substring(0, 6);
            string destName = id + "_" + Path.GetFileName(filePath) + ".quarantined";
            string destPath = Path.Combine(_quarantineDir, destName);

            File.Move(filePath, destPath);

            var rec = new QuarantineRecord
            {
                Id = id,
                OriginalPath = filePath,
                QuarantinedPath = destPath,
                FileName = Path.GetFileName(filePath),
                Sha256 = sha,
                Reason = reason ?? "Flaggad av statisk modellskanner",
                QuarantinedAtUtc = DateTime.UtcNow.ToString("o")
            };

            var list = ListQuarantined();
            list.Add(rec);
            SafeFile.WriteAtomic(_manifestPath, new UTF8Encoding(false).GetBytes(_json.Serialize(list)), null);

            if (audit != null)
                audit.Append("quarantine", "QUARANTINE_MODEL", rec.FileName, "Flyttad till karantän (" + rec.Id + "), SHA-256=" + sha + ". Orsak: " + rec.Reason);

            return rec;
        }

        public bool RestoreQuarantinedFile(string quarantineId, AuditLog audit)
        {
            var list = ListQuarantined();
            var rec = list.FirstOrDefault(r => r.Id == quarantineId);
            if (rec == null || !File.Exists(rec.QuarantinedPath)) return false;

            string dir = Path.GetDirectoryName(rec.OriginalPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            if (File.Exists(rec.OriginalPath)) return false;

            File.Move(rec.QuarantinedPath, rec.OriginalPath);
            list.Remove(rec);
            SafeFile.WriteAtomic(_manifestPath, new UTF8Encoding(false).GetBytes(_json.Serialize(list)), null);

            if (audit != null)
                audit.Append("quarantine", "RESTORE_MODEL", rec.FileName, "Återställd från karantän till " + rec.OriginalPath);
            return true;
        }

        public List<QuarantineRecord> ListQuarantined()
        {
            try
            {
                if (!File.Exists(_manifestPath)) return new List<QuarantineRecord>();
                return _json.Deserialize<List<QuarantineRecord>>(File.ReadAllText(_manifestPath, Encoding.UTF8)) ?? new List<QuarantineRecord>();
            }
            catch { return new List<QuarantineRecord>(); }
        }

        public static string ComputeSha256(string filePath)
        {
            using (var sha = SHA256.Create())
            using (var fs = SafeFile.OpenShared(filePath))
            {
                var hash = sha.ComputeHash(fs);
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }
    }
}
