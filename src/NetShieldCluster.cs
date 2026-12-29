using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class ClusterNodeStatus
    {
        public string NodeId { get; set; }
        public string Hostname { get; set; }
        public string IpAddress { get; set; }
        public string Version { get; set; }
        public bool TotalLockdownActive { get; set; }
        public int AiProcessCount { get; set; }
        public int HighRiskCount { get; set; }
        public DateTime LastSeenUtc { get; set; }
        public bool? NodeOverrideLockdown { get; set; }

        public bool IsOnline
        {
            get { return (DateTime.UtcNow - LastSeenUtc).TotalSeconds <= 12.0; }
        }
    }

    public class ClusterEnvelope
    {
        public string Command { get; set; }
        public string NodeId { get; set; }
        public string Hostname { get; set; }
        public string Version { get; set; }
        public bool TotalLockdownActive { get; set; }
        public int AiProcessCount { get; set; }
        public int HighRiskCount { get; set; }
        public long TimestampUtc { get; set; }
        public string Nonce { get; set; }
        public string Signature { get; set; }
        public string DesiredAction { get; set; } // "LOCK", "UNLOCK", "NONE"
        public string StatusMessage { get; set; }
        public string ReplyTo { get; set; } // nonce of the request to which the reply relates
    }

    public static class ClusterCrypto
    {
        public const int MaxClockSkewSeconds = 60;

        public static string GenerateSharedSecret()
        {
            byte[] buf = new byte[32];
            using (var rng = new RNGCryptoServiceProvider())
                rng.GetBytes(buf);
            var sb = new StringBuilder(64);
            for (int i = 0; i < buf.Length; i++) sb.Append(buf[i].ToString("x2"));
            return sb.ToString();
        }

        public static string GenerateNonce()
        {
            byte[] buf = new byte[16];
            using (var rng = new RNGCryptoServiceProvider())
                rng.GetBytes(buf);
            var sb = new StringBuilder(32);
            for (int i = 0; i < buf.Length; i++) sb.Append(buf[i].ToString("x2"));
            return sb.ToString();
        }

        public static long UnixNow()
        {
            return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        public const int MinSecretLength = 32;
        public const int MaxLineChars = 16384;

        public static bool IsAcceptableSecret(string secret)
        {
            return !string.IsNullOrWhiteSpace(secret) && secret.Trim().Length >= MinSecretLength && secret.Distinct().Count() >= 8;
        }

        /// <summary>Reads a line with upper limit for length and time.</summary>
        public static string ReadBoundedLine(TextReader r, int maxChars, int timeoutMs)
        {
            var sb = new StringBuilder();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (true)
            {
                int c = r.Read();
                if (c < 0 || c == '\n') return sb.ToString().TrimEnd('\r');
                if (sb.Length >= maxChars) throw new InvalidDataException("The cluster message is too long");
                if (sw.ElapsedMilliseconds > timeoutMs) throw new TimeoutException("The cluster message took too long");
                sb.Append((char)c);
            }
        }

        public static bool IsBoundReply(ClusterEnvelope req, ClusterEnvelope resp)
        {
            return req != null && resp != null && resp.NodeId == req.NodeId && !string.IsNullOrEmpty(resp.ReplyTo) && resp.ReplyTo == req.Nonce &&
                (resp.Command == "ACK" || resp.Command == "LOCKDOWN_ALL" || resp.Command == "UNLOCK_ALL");
        }

        public static int CountHighRisk(ScanReport r)
        {
            return r == null ? 0 : DashboardFilters.Count(r, DashboardFilters.Hogrisk);
        }

        public static string SignEnvelope(string secret, ClusterEnvelope env)
        {
            if (!IsAcceptableSecret(secret) || env == null) return "";
            var inv = System.Globalization.CultureInfo.InvariantCulture;
            // All fields are included, length coded so that delimiters cannot be moved.
            var fields = new string[]
            {
                "hashago-cluster-v2", env.Command, env.NodeId, env.Hostname, env.Version,
                env.TotalLockdownActive ? "1" : "0", env.AiProcessCount.ToString(inv), env.HighRiskCount.ToString(inv),
                env.TimestampUtc.ToString(inv), env.Nonce, env.DesiredAction, env.StatusMessage, env.ReplyTo
            };
            var canon = new StringBuilder();
            foreach (var fld in fields) { string v = fld ?? ""; canon.Append(v.Length.ToString(inv)).Append(':').Append(v); }
            string canonical = canon.ToString();
using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
                var sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        public static bool ConstantTimeEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
        }
    }

    public class NonceReplayGuard
    {
        private readonly Dictionary<string, long> _seen = new Dictionary<string, long>(StringComparer.Ordinal);
        private readonly object _lock = new object();

        public bool VerifyEnvelope(string secret, ClusterEnvelope env, out string rejectReason)
        {
            rejectReason = "";
            if (env == null) { rejectReason = "Empty message"; return false; }
            if (!ClusterCrypto.IsAcceptableSecret(secret)) { rejectReason = "Cluster key is missing or too weak"; return false; }
            if (string.IsNullOrWhiteSpace(env.Command) || string.IsNullOrWhiteSpace(env.NodeId) || string.IsNullOrWhiteSpace(env.Nonce))
            {
                rejectReason = "Missing mandatory fields";
                return false;
            }
            long now = ClusterCrypto.UnixNow();
            if (env.TimestampUtc < now - ClusterCrypto.MaxClockSkewSeconds || env.TimestampUtc > now + ClusterCrypto.MaxClockSkewSeconds)
            {
                rejectReason = "Time stamp outside ±60s (replay protection)";
                return false;
            }
            string expected = ClusterCrypto.SignEnvelope(secret, env);
            if (!ClusterCrypto.ConstantTimeEquals(expected, env.Signature ?? ""))
            {
                rejectReason = "Invalid HMAC-SHA256 signature";
                return false;
            }

            lock (_lock)
            {
                // Prune old nonces (>180s)
                if (_seen.Count > 500)
                {
                    var expired = _seen.Where(kv => (now - kv.Value) > 180).Select(kv => kv.Key).ToList();
                    foreach (var k in expired) _seen.Remove(k);
                }
                if (_seen.ContainsKey(env.Nonce))
                {
                    rejectReason = "Reused nonce (replay attack blocked)";
                    return false;
                }
                _seen[env.Nonce] = now;
            }
            return true;
        }
    }

    public class NetShieldController : IDisposable
    {
        private readonly IPAddress _bindAddr;
        private readonly int _port;
        private readonly string _secret;
        private readonly AuditLog _audit;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();
        private readonly NonceReplayGuard _replayGuard = new NonceReplayGuard();
        private readonly Dictionary<string, ClusterNodeStatus> _nodes = new Dictionary<string, ClusterNodeStatus>(StringComparer.OrdinalIgnoreCase);
        private readonly object _lock = new object();

        private TcpListener _listener;
        private CancellationTokenSource _cts;
        private bool? _globalLockdownOrder;
        private DateTime _lastRejectLog = DateTime.MinValue;
        private int _activeClients;

        public bool IsRunning { get; private set; }
        public int ListeningPort { get; private set; }
        public int RejectedMessagesCount { get; private set; }
        public bool? GlobalLockdownOrder { get { lock (_lock) return _globalLockdownOrder; } }

        public event Action NodesUpdated;

        public NetShieldController(IPAddress bindAddr, int port, string sharedSecret, AuditLog audit)
        {
            _bindAddr = bindAddr ?? IPAddress.Any;
            _port = port;
            _secret = sharedSecret ?? "";
            _audit = audit;
        }

        public void Start()
        {
            if (IsRunning) return;
            if (!ClusterCrypto.IsAcceptableSecret(_secret))
                throw new InvalidOperationException("Shared cluster key required (min " + ClusterCrypto.MinSecretLength + " characters).");
            _cts = new CancellationTokenSource();
            _listener = new TcpListener(_bindAddr, _port);
            _listener.Start();
            ListeningPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
            IsRunning = true;
            if (_audit != null)
                _audit.Append("cluster", "CONTROLLER_START", "TCP:" + ListeningPort, "NetShield Controller started with HMAC-SHA256 + replay protection.");

            Task.Run(() => AcceptLoop(_cts.Token));
        }

        public void BroadcastLockdown(bool enable)
        {
            lock (_lock)
            {
                _globalLockdownOrder = enable;
                foreach (var n in _nodes.Values) n.NodeOverrideLockdown = null;
            }
            if (_audit != null)
                _audit.Append("cluster", enable ? "LOCKDOWN_ALL" : "UNLOCK_ALL", "ALL_NODES",
                    enable ? "Network Kill Switch ENABLED for all connected nodes." : "Network Kill Switch RELEASED for all connected nodes.");
        }

        public void SetNodeLockdown(string nodeId, bool enable)
        {
            if (string.IsNullOrWhiteSpace(nodeId)) return;
            lock (_lock)
            {
                ClusterNodeStatus node;
                if (_nodes.TryGetValue(nodeId, out node))
                    node.NodeOverrideLockdown = enable;
            }
            if (_audit != null)
                _audit.Append("cluster", enable ? "QUARANTINE_NODE" : "UNLOCK_NODE", nodeId,
                    enable ? "Node quarantine (AI lockdown) ordered." : "Node lockdown lifted.");
        }

        public List<ClusterNodeStatus> GetNodesSnapshot()
        {
            lock (_lock)
            {
                return _nodes.Values.Select(n => new ClusterNodeStatus
                {
                    NodeId = n.NodeId,
                    Hostname = n.Hostname,
                    IpAddress = n.IpAddress,
                    Version = n.Version,
                    TotalLockdownActive = n.TotalLockdownActive,
                    AiProcessCount = n.AiProcessCount,
                    HighRiskCount = n.HighRiskCount,
                    LastSeenUtc = n.LastSeenUtc,
                    NodeOverrideLockdown = n.NodeOverrideLockdown
                }).OrderBy(n => n.Hostname, StringComparer.OrdinalIgnoreCase).ToList();
            }
        }

        private void AcceptLoop(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var client = _listener.AcceptTcpClient();
                    if (Interlocked.Increment(ref _activeClients) > 64) { Interlocked.Decrement(ref _activeClients); client.Close(); continue; }
                    Task.Run(() => { try { HandleClient(client); } finally { Interlocked.Decrement(ref _activeClients); } });
                }
                catch
                {
                    if (ct.IsCancellationRequested) break;
                    Thread.Sleep(200);
                }
            }
        }

        private void HandleClient(TcpClient client)
        {
            using (client)
            {
                try
                {
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 3000;
                    string remoteIp = "";
                    var ep = client.Client.RemoteEndPoint as IPEndPoint;
                    if (ep != null) remoteIp = ep.Address.ToString();

                    using (var ns = client.GetStream())
                    using (var sr = new StreamReader(ns, Encoding.UTF8))
                    using (var sw = new StreamWriter(ns, new UTF8Encoding(false)) { AutoFlush = true })
                    {
                        string line = ClusterCrypto.ReadBoundedLine(sr, ClusterCrypto.MaxLineChars, 5000);
                        if (string.IsNullOrWhiteSpace(line)) return;

                        ClusterEnvelope req = _json.Deserialize<ClusterEnvelope>(line);
                        string rejectReason;
                        bool valid = _replayGuard.VerifyEnvelope(_secret, req, out rejectReason);
                        if (valid && req.Command != "HEARTBEAT") { valid = false; rejectReason = "Unexpected command"; }
                        if (!valid)
                        {
                            bool logNow;
                            lock (_lock)
                            {
                                RejectedMessagesCount++;
                                logNow = (DateTime.UtcNow - _lastRejectLog).TotalSeconds >= 60;
                                if (logNow) _lastRejectLog = DateTime.UtcNow;
                            }
                            if (_audit != null && logNow)
                                _audit.Append("cluster", "CLUSTER_REJECT", remoteIp, "Rejected cluster message: " + rejectReason);
                            var errResp = new ClusterEnvelope
                            {
                                Command = "REJECT",
                                NodeId = "CONTROLLER",
                                TimestampUtc = ClusterCrypto.UnixNow(),
                                Nonce = ClusterCrypto.GenerateNonce(),
                                DesiredAction = "NONE",
                                StatusMessage = rejectReason
                            };
                            sw.WriteLine(_json.Serialize(errResp));
                            return;
                        }

                        string desired = "NONE";
                        lock (_lock)
                        {
                            ClusterNodeStatus st;
                            if (!_nodes.TryGetValue(req.NodeId, out st))
                            {
                                st = new ClusterNodeStatus { NodeId = req.NodeId };
                                _nodes[req.NodeId] = st;
                            }
                            st.Hostname = req.Hostname ?? req.NodeId;
                            st.IpAddress = remoteIp;
                            st.Version = req.Version ?? "";
                            st.TotalLockdownActive = req.TotalLockdownActive;
                            st.AiProcessCount = req.AiProcessCount;
                            st.HighRiskCount = req.HighRiskCount;
                            st.LastSeenUtc = DateTime.UtcNow;

                            bool? effective = st.NodeOverrideLockdown.HasValue ? st.NodeOverrideLockdown : _globalLockdownOrder;
                            if (effective.HasValue)
                                desired = effective.Value ? "LOCK" : "UNLOCK";
                        }

                        var ack = new ClusterEnvelope
                        {
                            Command = desired == "LOCK" ? "LOCKDOWN_ALL" : (desired == "UNLOCK" ? "UNLOCK_ALL" : "ACK"),
                            NodeId = req.NodeId,
                            Hostname = Environment.MachineName,
                            Version = AppMeta.Version,
                            TimestampUtc = ClusterCrypto.UnixNow(),
                            Nonce = ClusterCrypto.GenerateNonce(),
                            DesiredAction = desired,
                            StatusMessage = "OK",
                            ReplyTo = req.Nonce
                        };
                        ack.Signature = ClusterCrypto.SignEnvelope(_secret, ack);
                        sw.WriteLine(_json.Serialize(ack));

                        var handler = NodesUpdated;
                        if (handler != null) handler();
                    }
                }
                catch { }
            }
        }

        public void Stop()
        {
            IsRunning = false;
            try { if (_cts != null) _cts.Cancel(); } catch { }
            try { if (_listener != null) _listener.Stop(); } catch { }
        }

        public void Dispose()
        {
            Stop();
        }
    }

    public class NetShieldAgent : IDisposable
    {
        private readonly string _controllerHost;
        private readonly int _controllerPort;
        private readonly string _secret;
        private readonly string _nodeId;
        private readonly int _pollMs;
        private readonly Func<Tuple<bool, int, int>> _statusProvider;
        private readonly Action<bool, string> _onOrderReceived;
        private readonly AuditLog _audit;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();
        private readonly NonceReplayGuard _replayGuard = new NonceReplayGuard();

        private CancellationTokenSource _cts;
        private bool? _lastAppliedOrder;
        private DateTime _lastRejectLog = DateTime.MinValue;

        public bool IsRunning { get; private set; }
        public bool ConnectedToController { get; private set; }
        public string LastStatus { get; private set; }
        public DateTime LastHeartbeatUtc { get; private set; }

        public NetShieldAgent(
            string controllerHost,
            int controllerPort,
            string sharedSecret,
            string nodeId,
            int pollMs,
            Func<Tuple<bool, int, int>> statusProvider,
            Action<bool, string> onOrderReceived,
            AuditLog audit)
        {
            _controllerHost = controllerHost;
            _controllerPort = controllerPort;
            _secret = sharedSecret ?? "";
            _nodeId = string.IsNullOrWhiteSpace(nodeId) ? (Environment.MachineName + "-" + Guid.NewGuid().ToString("N").Substring(0, 8)) : nodeId;
            _pollMs = Math.Max(150, pollMs);
            _statusProvider = statusProvider;
            _onOrderReceived = onOrderReceived;
            _audit = audit;
            LastStatus = "Not connected";
        }

        public void Start()
        {
            if (IsRunning) return;
            if (!ClusterCrypto.IsAcceptableSecret(_secret))
                throw new InvalidOperationException("Valid cluster key required for Agent mode (min " + ClusterCrypto.MinSecretLength + " characters).");
            _cts = new CancellationTokenSource();
            IsRunning = true;
            if (_audit != null)
                _audit.Append("cluster", "AGENT_START", _controllerHost + ":" + _controllerPort, "NetShield Agent started (NodeId=" + _nodeId + ").");
            Task.Run(() => PollLoop(_cts.Token));
        }

        private void PollLoop(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                SendHeartbeatOnce();
                try { Task.Delay(_pollMs, ct).Wait(ct); }
                catch { break; }
            }
        }

        public bool SendHeartbeatOnce()
        {
            try
            {
                bool locked = false;
                int aiCount = 0;
                int hiCount = 0;
                if (_statusProvider != null)
                {
                    var st = _statusProvider();
                    if (st != null) { locked = st.Item1; aiCount = st.Item2; hiCount = st.Item3; }
                }

                var hb = new ClusterEnvelope
                {
                    Command = "HEARTBEAT",
                    NodeId = _nodeId,
                    Hostname = Environment.MachineName,
                    Version = AppMeta.Version,
                    TotalLockdownActive = locked,
                    AiProcessCount = aiCount,
                    HighRiskCount = hiCount,
                    TimestampUtc = ClusterCrypto.UnixNow(),
                    Nonce = ClusterCrypto.GenerateNonce(),
                    DesiredAction = "NONE"
                };
                hb.Signature = ClusterCrypto.SignEnvelope(_secret, hb);

                using (var client = new TcpClient())
                {
                    client.ReceiveTimeout = 2000;
                    client.SendTimeout = 2000;
                    IAsyncResult ar = client.BeginConnect(_controllerHost, _controllerPort, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(1500, false))
                    {
                        ConnectedToController = false;
                        LastStatus = "Timeout against Controller " + _controllerHost + ":" + _controllerPort;
                        return false;
                    }
                    client.EndConnect(ar);

                    using (var ns = client.GetStream())
                    using (var sw = new StreamWriter(ns, new UTF8Encoding(false)) { AutoFlush = true })
                    using (var sr = new StreamReader(ns, Encoding.UTF8))
                    {
                        sw.WriteLine(_json.Serialize(hb));
                        string line = ClusterCrypto.ReadBoundedLine(sr, ClusterCrypto.MaxLineChars, 5000);
                        if (string.IsNullOrWhiteSpace(line))
                        {
                            ConnectedToController = false;
                            LastStatus = "No response from Controller";
                            return false;
                        }
                        var resp = _json.Deserialize<ClusterEnvelope>(line);
                        string reason;
                        bool valid = _replayGuard.VerifyEnvelope(_secret, resp, out reason);
                        if (valid && !ClusterCrypto.IsBoundReply(hb, resp)) { valid = false; reason = "The response does not belong to this node or request"; }
                        if (!valid)
                        {
                            ConnectedToController = false;
                            LastStatus = "Rejected response from Controller: " + reason;
                            if (_audit != null && (DateTime.UtcNow - _lastRejectLog).TotalSeconds >= 60)
                            {
                                _lastRejectLog = DateTime.UtcNow;
                                _audit.Append("cluster", "AGENT_REJECT_CTRL", _controllerHost, reason);
                            }
                            return false;
                        }

                        ConnectedToController = true;
                        LastHeartbeatUtc = DateTime.UtcNow;
                        LastStatus = "Connected to Controller (" + resp.Hostname + ")";

                        if (resp.DesiredAction == "LOCK" || resp.DesiredAction == "UNLOCK")
                        {
                            bool wantLock = resp.DesiredAction == "LOCK";
                            if (!_lastAppliedOrder.HasValue || _lastAppliedOrder.Value != wantLock)
                            {
                                _lastAppliedOrder = wantLock;
                                if (_audit != null)
                                    _audit.Append("cluster", wantLock ? "REMOTE_LOCKDOWN_RX" : "REMOTE_UNLOCK_RX", resp.Hostname ?? _controllerHost,
                                        "Verified signed order from Controller: " + resp.DesiredAction);
                                if (_onOrderReceived != null)
                                    _onOrderReceived(wantLock, resp.Hostname ?? _controllerHost);
                            }
                        }
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                ConnectedToController = false;
                LastStatus = "Connection error: " + ex.Message;
                return false;
            }
        }

        public void Stop()
        {
            IsRunning = false;
            ConnectedToController = false;
            try { if (_cts != null) _cts.Cancel(); } catch { }
        }

        public void Dispose()
        {
            Stop();
        }
    }

    public class NetShieldClusterManager : IDisposable
    {
        private readonly AuditLog _audit;
        public NetShieldController Controller { get; private set; }
        public NetShieldAgent Agent { get; private set; }
        public string ActiveMode { get; private set; }
        /// <summary>Folder where node ID is saved (cluster-node-id.txt) so that the same ID is used for each startup.</summary>
        public string NodeIdStoreDir { get; set; }
        public string NodeIdStoreError { get; private set; }

        private string EnsureNodeId(AppSettings settings)
        {
            NodeIdStoreError = null;
            string path = string.IsNullOrEmpty(NodeIdStoreDir) ? null : Path.Combine(NodeIdStoreDir, "cluster-node-id.txt");
            if (string.IsNullOrWhiteSpace(settings.ClusterNodeId) && path != null)
            {
                try
                {
                    if (File.Exists(path))
                    {
                        string saved = File.ReadAllText(path, Encoding.UTF8).Trim();
                        if (saved.Length > 0 && saved.Length <= 128) settings.ClusterNodeId = saved;
                    }
                }
                catch (Exception ex) { NodeIdStoreError = "cluster-node-id.txt could not be read: " + ex.Message; }
            }
            if (string.IsNullOrWhiteSpace(settings.ClusterNodeId))
                settings.ClusterNodeId = Environment.MachineName + "-" + Guid.NewGuid().ToString("N").Substring(0, 8);
            // Save directly at first creation (independent of whether the settings can be written).
            if (path != null)
            {
                try
                {
                    string cur = File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8).Trim() : null;
                    if (cur != settings.ClusterNodeId)
                        SafeFile.WriteAtomic(path, new UTF8Encoding(false).GetBytes(settings.ClusterNodeId), null);
                }
                catch (Exception ex) { NodeIdStoreError = "The node ID could not be saved: " + ex.Message; }
            }
            return settings.ClusterNodeId;
        }

        public NetShieldClusterManager(AuditLog audit)
        {
            _audit = audit;
            ActiveMode = "Standalone";
        }

        public void ApplySettings(
            AppSettings settings,
            Func<Tuple<bool, int, int>> statusProvider,
            Action<bool, string> onRemoteOrder,
            Action onNodesUpdated)
        {
            StopAll();
            string mode = (settings.ClusterMode ?? "Standalone").Trim();
            if (string.Equals(mode, "Controller", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(settings.ClusterSharedSecret))
                    settings.ClusterSharedSecret = ClusterCrypto.GenerateSharedSecret();
                int port = settings.ClusterPort > 0 ? settings.ClusterPort : 19443;
                Controller = new NetShieldController(IPAddress.Any, port, settings.ClusterSharedSecret, _audit);
                if (onNodesUpdated != null) Controller.NodesUpdated += onNodesUpdated;
                Controller.Start();
                ActiveMode = "Controller";
            }
            else if (string.Equals(mode, "Agent", StringComparison.OrdinalIgnoreCase))
            {
                EnsureNodeId(settings);
                int port = settings.ClusterPort > 0 ? settings.ClusterPort : 19443;
                string host = string.IsNullOrWhiteSpace(settings.ClusterControllerHost) ? "127.0.0.1" : settings.ClusterControllerHost.Trim();
                Agent = new NetShieldAgent(host, port, settings.ClusterSharedSecret, settings.ClusterNodeId, 2000, statusProvider, onRemoteOrder, _audit);
                Agent.Start();
                ActiveMode = "Agent";
            }
            else
            {
                ActiveMode = "Standalone";
            }
        }

        public void StopAll()
        {
            if (Controller != null) { try { Controller.Dispose(); } catch { } Controller = null; }
            if (Agent != null) { try { Agent.Dispose(); } catch { } Agent = null; }
            ActiveMode = "Standalone";
        }

        public void Dispose()
        {
            StopAll();
        }
    }
}
