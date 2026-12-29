using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class AuditEntry
    {
        public long seq { get; set; }
        public string ts_utc { get; set; }
        public string ts_local { get; set; }
        public string kind { get; set; }
        public string action { get; set; }
        public string target { get; set; }
        public string details { get; set; }
        public string prev_hash { get; set; }
        public string entry_hash { get; set; }
    }

    public class AuditLog
    {
        private const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
        private readonly string _logPath;
        private readonly object _lock = new object();
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };

        public string LogPath { get { return _logPath; } }
        public Action<AuditEntry> OnEntryAppended;

        public AuditLog(string baseDir)
        {
            string dir = Path.Combine(baseDir, "logs");
            Directory.CreateDirectory(dir);
            _logPath = Path.Combine(dir, "audit-chain.jsonl");
        }

        public static string ComputeEntryHash(AuditEntry e)
        {
            string payload = string.Join("|", new[]
            {
                e.seq.ToString(),
                e.ts_utc ?? "",
                e.kind ?? "",
                e.action ?? "",
                e.target ?? "",
                e.details ?? "",
                e.prev_hash ?? ""
            });
            using (var sha = SHA256.Create())
            {
                byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(payload));
                var sb = new StringBuilder(64);
                foreach (byte b in bytes) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        public AuditEntry Append(string kind, string action, string target, string details)
        {
            lock (_lock)
            {
                long nextSeq = 1;
                string prevHash = GenesisHash;

                if (File.Exists(_logPath))
                {
                    var lines = File.ReadAllLines(_logPath, Encoding.UTF8);
                    for (int i = lines.Length - 1; i >= 0; i--)
                    {
                        if (string.IsNullOrWhiteSpace(lines[i])) continue;
                        try
                        {
                            var last = _json.Deserialize<AuditEntry>(lines[i]);
                            if (last != null)
                            {
                                nextSeq = last.seq + 1;
                                prevHash = last.entry_hash ?? GenesisHash;
                                break;
                            }
                        }
                        catch { }
                    }
                }

                var nowUtc = DateTime.UtcNow;
                var nowLocal = DateTime.Now;
                var entry = new AuditEntry
                {
                    seq = nextSeq,
                    ts_utc = nowUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"),
                    ts_local = nowLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                    kind = kind ?? "event",
                    action = action ?? "",
                    target = target ?? "",
                    details = details ?? "",
                    prev_hash = prevHash
                };
                entry.entry_hash = ComputeEntryHash(entry);

                string line = _json.Serialize(entry);
                File.AppendAllText(_logPath, line + Environment.NewLine, new UTF8Encoding(false));
                var cb = OnEntryAppended;
                if (cb != null) { try { cb(entry); } catch { } }
                return entry;
            }
        }

        public List<AuditEntry> ReadAll(int maxLast = 500)
        {
            var result = new List<AuditEntry>();
            lock (_lock)
            {
                if (!File.Exists(_logPath)) return result;
                var lines = File.ReadAllLines(_logPath, Encoding.UTF8);
                int start = Math.Max(0, lines.Length - maxLast);
                for (int i = start; i < lines.Length; i++)
                {
                    if (string.IsNullOrWhiteSpace(lines[i])) continue;
                    try
                    {
                        var e = _json.Deserialize<AuditEntry>(lines[i]);
                        if (e != null) result.Add(e);
                    }
                    catch { }
                }
            }
            return result;
        }

        public AuditVerifyResult VerifyChain()
        {
            lock (_lock)
            {
                if (!File.Exists(_logPath))
                {
                    return new AuditVerifyResult
                    {
                        Valid = true,
                        TotalEntries = 0,
                        Message = "The log chain is empty (0 records) — ready for cryptographic logging."
                    };
                }

                var lines = File.ReadAllLines(_logPath, Encoding.UTF8);
                string expectedPrev = GenesisHash;
                long expectedSeq = 1;
                int count = 0;

                for (int i = 0; i < lines.Length; i++)
                {
                    if (string.IsNullOrWhiteSpace(lines[i])) continue;
                    count++;
                    AuditEntry e;
                    try
                    {
                        e = _json.Deserialize<AuditEntry>(lines[i]);
                        if (e == null) throw new InvalidDataException("empty entry");
                    }
                    catch
                    {
                        return new AuditVerifyResult
                        {
                            Valid = false,
                            TotalEntries = count,
                            FirstInvalidIndex = count,
                            Message = "TAMPERED / CORRUPT JSON at entry #" + count + "."
                        };
                    }

                    if (e.seq != expectedSeq || !string.Equals(e.prev_hash, expectedPrev, StringComparison.OrdinalIgnoreCase))
                    {
                        return new AuditVerifyResult
                        {
                            Valid = false,
                            TotalEntries = count,
                            FirstInvalidIndex = count,
                            Message = "BROKEN HASH CHAIN at entry #" + count + " (sequence or prev_hash does not match)."
                        };
                    }

                    string recomputed = ComputeEntryHash(e);
                    if (!string.Equals(recomputed, e.entry_hash, StringComparison.OrdinalIgnoreCase))
                    {
                        return new AuditVerifyResult
                        {
                            Valid = false,
                            TotalEntries = count,
                            FirstInvalidIndex = count,
                            Message = "TAMPERED ENTRY #" + count + ": SHA-256 signature does not match."
                        };
                    }

                    expectedPrev = e.entry_hash;
                    expectedSeq++;
                }

                return new AuditVerifyResult
                {
                    Valid = true,
                    TotalEntries = count,
                    Message = "INTACT — All " + count + " records verified with unbroken SHA-256 hash chain."
                };
            }
        }

        public void ExportCsv(string destPath)
        {
            var entries = ReadAll(10000);
            var sb = new StringBuilder();
            sb.AppendLine("seq,ts_utc,ts_local,kind,action,target,details,prev_hash,entry_hash");
            foreach (var e in entries)
            {
                sb.AppendLine(string.Join(",", new[]
                {
                    e.seq.ToString(),
                    CsvEsc(e.ts_utc),
                    CsvEsc(e.ts_local),
                    CsvEsc(e.kind),
                    CsvEsc(e.action),
                    CsvEsc(e.target),
                    CsvEsc(e.details),
                    CsvEsc(e.prev_hash),
                    CsvEsc(e.entry_hash)
                }));
            }
            File.WriteAllText(destPath, sb.ToString(), new UTF8Encoding(true));
        }

        public void ExportJson(string destPath)
        {
            var entries = ReadAll(10000);
            File.WriteAllText(destPath, _json.Serialize(entries), new UTF8Encoding(false));
        }

        public static string CsvEsc(string s)
        {
            if (s == null) return "\"\"";
            // Skydd mot formelinjektion i kalkylprogram.
            string t = s.TrimStart(' ');
            if (t.Length > 0 && "=+-@\t\r\n".IndexOf(t[0]) >= 0) s = "'" + s;
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }
    }
}
