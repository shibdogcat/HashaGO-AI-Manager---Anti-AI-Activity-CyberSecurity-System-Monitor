using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace HashaGoAiManager
{
    public class LanHostFinding
    {
        public string IpAddress { get; set; }
        public string Hostname { get; set; }
        public string MacAddress { get; set; }
        public bool IsLocalHost { get; set; }
        public List<int> OpenAiPorts { get; set; }
        public List<int> OpenRemotePorts { get; set; }
        public List<string> DetectedServices { get; set; }
        public string RiskLevel { get; set; }
        public int RiskScore { get; set; }
        public string Summary { get; set; }

        public LanHostFinding()
        {
            IpAddress = "";
            Hostname = "";
            MacAddress = "";
            OpenAiPorts = new List<int>();
            OpenRemotePorts = new List<int>();
            DetectedServices = new List<string>();
            RiskLevel = "Low";
            RiskScore = 0;
            Summary = "";
        }
    }

    public class LanScanResult
    {
        public string SubnetCidr { get; set; }
        public DateTime ScannedAt { get; set; }
        public int HostsProbed { get; set; }
        public int ActiveHosts { get; set; }
        public int AiHostsFound { get; set; }
        public List<LanHostFinding> Findings { get; set; }
        public string Error { get; set; }

        public LanScanResult()
        {
            SubnetCidr = "";
            ScannedAt = DateTime.Now;
            Findings = new List<LanHostFinding>();
            Error = "";
        }
    }

    public class LanScanner
    {
        public static readonly int[] DefaultAiPorts = new int[]
        {
            11434, // Ollama
            1234,  // LM Studio
            8000,  // vLLM / FastAPI AI
            8080,  // llama.cpp / Open-WebUI
            8188,  // ComfyUI
            7860,  // Gradio / SD WebUI
            5000,  // KoboldCpp / oobabooga
            5001,  // KoboldCpp / oobabooga API
            3000,  // Open-WebUI / MCP HTTP
            4891   // GPT4All
        };

        public static readonly int[] DefaultRemotePorts = new int[]
        {
            22,   // SSH
            3389, // RDP
            5900, // VNC
            7070  // AnyDesk / RustDesk
        };

        private static readonly Dictionary<int, string> PortLabels = new Dictionary<int, string>
        {
            { 11434, "Ollama (11434)" },
            { 1234, "LM Studio (1234)" },
            { 8000, "vLLM/FastAPI (8000)" },
            { 8080, "llama.cpp/WebUI (8080)" },
            { 8188, "ComfyUI (8188)" },
            { 7860, "Gradio/SD (7860)" },
            { 5000, "KoboldCpp/Ooba (5000)" },
            { 5001, "KoboldCpp API (5001)" },
            { 3000, "Open-WebUI/MCP (3000)" },
            { 4891, "GPT4All (4891)" },
            { 22, "SSH (22)" },
            { 3389, "RDP (3389)" },
            { 5900, "VNC (5900)" },
            { 7070, "AnyDesk/RustDesk (7070)" }
        };

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

        /// <summary>Strictly verifies that an IPv4 address belongs to RFC1918 private space (10/8, 172.16/12, 192.168/16).</summary>
        public static bool IsPrivateRfc1918(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return false;
            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            return false;
        }

        /// <summary>Validates a CIDR string and strictly rejects public/non-RFC1918 IP ranges.</summary>
        public static bool ValidatePrivateSubnetCidr(string cidr, out IPAddress networkBase, out int prefixLen, out string error)
        {
            networkBase = null;
            prefixLen = 24;
            error = "";
            if (string.IsNullOrWhiteSpace(cidr))
            {
                error = "No subnet specified.";
                return false;
            }
            string[] parts = cidr.Trim().Split('/');
            IPAddress parsed;
            if (!IPAddress.TryParse(parts[0].Trim(), out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            {
                error = "Invalid IPv4 address: " + cidr;
                return false;
            }
            if (!IsPrivateRfc1918(parsed))
            {
                error = "Security block: Scanning of public IP addresses (" + parsed + ") is prohibited. Only RFC1918 private networks (10.x, 172.16-31.x, 192.168.x) are allowed.";
                return false;
            }
            if (parts.Length == 2)
            {
                int p;
                if (!int.TryParse(parts[1].Trim(), out p) || p < 24 || p > 30)
                {
                    error = "Only subnets between /24 and /30 are supported for secure LAN scanning.";
                    return false;
                }
                prefixLen = p;
            }
            byte[] bytes = parsed.GetAddressBytes();
            networkBase = new IPAddress(new byte[] { bytes[0], bytes[1], bytes[2], 0 });
            return true;
        }

        public static string DetectLocalPrivateSubnetCidr()
        {
            try
            {
                var nics = NetworkInterface.GetAllNetworkInterfaces();
                IPAddress best = null;
                foreach (var nic in nics)
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    string desc = (nic.Description ?? "").ToLowerInvariant();
                    if (desc.Contains("virtual") || desc.Contains("hyper-v") || desc.Contains("vmware") ||
                        desc.Contains("vbox") || desc.Contains("wsl") || desc.Contains("bluetooth"))
                        continue;

                    var props = nic.GetIPProperties();
                    bool hasGateway = props.GatewayAddresses != null && props.GatewayAddresses.Count > 0;
                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork && IsPrivateRfc1918(ua.Address))
                        {
                            if (hasGateway)
                            {
                                byte[] b = ua.Address.GetAddressBytes();
                                return string.Format("{0}.{1}.{2}.0/24", b[0], b[1], b[2]);
                            }
                            if (best == null) best = ua.Address;
                        }
                    }
                }
                if (best != null)
                {
                    byte[] b = best.GetAddressBytes();
                    return string.Format("{0}.{1}.{2}.0/24", b[0], b[1], b[2]);
                }
            }
            catch { }
            return "192.168.1.0/24";
        }

        public static HashSet<string> GetLocalIpv4Set()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                            set.Add(ua.Address.ToString());
                    }
                }
            }
            catch { }
            return set;
        }

        public static Dictionary<string, string> ReadArpTable()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                int size = 0;
                GetIpNetTable(IntPtr.Zero, ref size, false);
                if (size > 0)
                {
                    IntPtr buf = Marshal.AllocHGlobal(size);
                    try
                    {
                        if (GetIpNetTable(buf, ref size, false) == 0)
                        {
                            int count = Marshal.ReadInt32(buf);
                            IntPtr rowPtr = new IntPtr(buf.ToInt64() + 4);
                            for (int i = 0; i < count; i++)
                            {
                                // MIB_IPNETROW: dwIndex(4), dwPhysAddrLen(4), bPhysAddr(8), dwAddr(4), dwType(4) = 24 bytes
                                int physLen = Marshal.ReadInt32(rowPtr, 4);
                                uint ipRaw = (uint)Marshal.ReadInt32(rowPtr, 16);
                                int type = Marshal.ReadInt32(rowPtr, 20);
                                if (type == 3 || type == 4) // dynamic or static
                                {
                                    var ip = new IPAddress(ipRaw);
                                    if (IsPrivateRfc1918(ip))
                                    {
                                        int macLen = Math.Min(6, Math.Max(0, physLen));
                                        var macParts = new List<string>();
                                        for (int m = 0; m < macLen; m++)
                                            macParts.Add(Marshal.ReadByte(rowPtr, 8 + m).ToString("X2"));
                                        string mac = string.Join(":", macParts.ToArray());
                                        if (!string.IsNullOrEmpty(mac) && mac != "FF:FF:FF:FF:FF:FF" && mac != "00:00:00:00:00:00")
                                            map[ip.ToString()] = mac;
                                    }
                                }
                                rowPtr = new IntPtr(rowPtr.ToInt64() + 24);
                            }
                        }
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
            }
            catch { }

            if (map.Count == 0)
            {
                // Fallback to arp -a
                try
                {
                    var psi = new ProcessStartInfo("arp", "-a")
                    {
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        CreateNoWindow = true
                    };
                    using (var p = Process.Start(psi))
                    {
                        string output = p.StandardOutput.ReadToEnd();
                        p.WaitForExit(2000);
                        var rx = new Regex(@"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})");
                        foreach (Match m in rx.Matches(output))
                        {
                            IPAddress ip;
                            if (IPAddress.TryParse(m.Groups[1].Value, out ip) && IsPrivateRfc1918(ip))
                                map[ip.ToString()] = m.Groups[2].Value.Replace('-', ':').ToUpperInvariant();
                        }
                    }
                }
                catch { }
            }
            return map;
        }

        public async Task<LanScanResult> ScanSubnetAsync(string subnetCidr, CancellationToken ct)
        {
            var result = new LanScanResult { ScannedAt = DateTime.Now };
            if (string.IsNullOrWhiteSpace(subnetCidr))
                subnetCidr = DetectLocalPrivateSubnetCidr();

            IPAddress baseIp;
            int prefixLen;
            string err;
            if (!ValidatePrivateSubnetCidr(subnetCidr, out baseIp, out prefixLen, out err))
            {
                result.Error = err;
                result.SubnetCidr = subnetCidr;
                return result;
            }

            result.SubnetCidr = baseIp + "/" + prefixLen;
            byte[] b = baseIp.GetAddressBytes();
            int hostCount = (prefixLen == 24) ? 254 : Math.Max(1, (1 << (32 - prefixLen)) - 2);
            var arp = ReadArpTable();
            var localIps = GetLocalIpv4Set();

            var targets = new List<string>();
            for (int host = 1; host <= hostCount; host++)
            {
                if (host > 254) break;
                targets.Add(string.Format("{0}.{1}.{2}.{3}", b[0], b[1], b[2], host));
            }
            // Also include any ARP neighbors in RFC1918 not yet in list
            foreach (var kv in arp)
            {
                if (!targets.Contains(kv.Key)) targets.Add(kv.Key);
            }

            result.HostsProbed = targets.Count;
            var findings = new List<LanHostFinding>();
            var gate = new object();
            var sem = new SemaphoreSlim(48);

            var tasks = targets.Select(ip => Task.Run(() =>
            {
                if (ct.IsCancellationRequested) return;
                sem.Wait(ct);
                try
                {
                    bool isArp = arp.ContainsKey(ip);
                    bool isLocal = localIps.Contains(ip);
                    string mac = isArp ? arp[ip] : "";

                    // Fast probe: for ARP/local hosts check all AI + remote ports; for unknown IPs probe key AI ports (11434, 1234, 8000, 8080, 7860, 8188, 3000) + 3389/22
                    var aiPorts = new List<int>();
                    var remotePorts = new List<int>();
                    int[] probeAi = (isArp || isLocal) ? DefaultAiPorts : new int[] { 11434, 1234, 8000, 8080, 8188, 7860, 3000 };
                    int[] probeRem = (isArp || isLocal) ? DefaultRemotePorts : new int[] { 22, 3389 };
                    int timeoutMs = (isArp || isLocal) ? 200 : 130;

                    foreach (int port in probeAi)
                    {
                        if (ct.IsCancellationRequested) return;
                        if (TcpProbe(ip, port, timeoutMs)) aiPorts.Add(port);
                    }
                    // If unknown IP had any open AI port, also check remaining AI ports
                    if (!isArp && !isLocal && aiPorts.Count > 0)
                    {
                        foreach (int port in DefaultAiPorts)
                        {
                            if (!aiPorts.Contains(port) && TcpProbe(ip, port, 180)) aiPorts.Add(port);
                        }
                    }
                    foreach (int port in probeRem)
                    {
                        if (ct.IsCancellationRequested) return;
                        if (TcpProbe(ip, port, timeoutMs)) remotePorts.Add(port);
                    }

                    if (!isArp && !isLocal && aiPorts.Count == 0 && remotePorts.Count == 0)
                        return;

                    var f = new LanHostFinding
                    {
                        IpAddress = ip,
                        MacAddress = mac,
                        IsLocalHost = isLocal,
                        OpenAiPorts = aiPorts,
                        OpenRemotePorts = remotePorts
                    };

                    // Fingerprint discovered AI ports via safe read-only HTTP GET
                    foreach (int port in aiPorts)
                    {
                        string fp = FingerprintHttpAiPort(ip, port, 500);
                        if (!string.IsNullOrEmpty(fp))
                            f.DetectedServices.Add(fp);
                        else
                        {
                            string lbl;
                            f.DetectedServices.Add(PortLabels.TryGetValue(port, out lbl) ? lbl : ("AI port " + port));
                        }
                    }
                    foreach (int port in remotePorts)
                    {
                        string lbl;
                        f.DetectedServices.Add(PortLabels.TryGetValue(port, out lbl) ? lbl : ("Remote port " + port));
                    }

                    f.Hostname = ResolveHostnameQuick(ip, isLocal);

                    // Risk scoring
                    if (aiPorts.Count > 0 && !isLocal)
                    {
                        f.RiskScore = Math.Min(98, 82 + aiPorts.Count * 5);
                        f.RiskLevel = "High";
                        f.Summary = "Hidden AI server on the network (" + string.Join(", ", f.DetectedServices.ToArray()) + ")";
                    }
                    else if (aiPorts.Count > 0 && isLocal)
                    {
                        f.RiskScore = 55;
                        f.RiskLevel = "Medium";
                        f.Summary = "Local AI service exposed (" + string.Join(", ", f.DetectedServices.ToArray()) + ")";
                    }
                    else if (remotePorts.Count > 0)
                    {
                        f.RiskScore = 45;
                        f.RiskLevel = "Medium";
                        f.Summary = "Remote access open (" + string.Join(", ", f.DetectedServices.ToArray()) + ")";
                    }
                    else
                    {
                        f.RiskScore = 10;
                        f.RiskLevel = "Low";
                        f.Summary = isLocal ? "This computer (no open AI ports)" : "Active LAN device (ARP)";
                    }

                    lock (gate) findings.Add(f);
                }
                catch { }
                finally { sem.Release(); }
            }, ct)).ToArray();

            try { await Task.WhenAll(tasks); }
            catch (OperationCanceledException) { }

            result.Findings = findings
                .OrderByDescending(x => x.RiskScore)
                .ThenBy(x => x.IpAddress, StringComparer.OrdinalIgnoreCase)
                .ToList();
            result.ActiveHosts = result.Findings.Count;
            result.AiHostsFound = result.Findings.Count(x => x.OpenAiPorts.Count > 0);
            return result;
        }

        private static bool TcpProbe(string ip, int port, int timeoutMs)
        {
            try
            {
                using (var client = new TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect(ip, port, null, null);
                    bool ok = ar.AsyncWaitHandle.WaitOne(timeoutMs, false);
                    if (!ok) return false;
                    client.EndConnect(ar);
                    return client.Connected;
                }
            }
            catch { return false; }
        }

        private static string FingerprintHttpAiPort(string ip, int port, int timeoutMs)
        {
            string resp = RawHttpGet(ip, port, "/api/version", timeoutMs);
            if (!string.IsNullOrEmpty(resp) && resp.IndexOf("version", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                var m = Regex.Match(resp, @"""version""\s*:\s*""([^""]+)""");
                if (m.Success) return "Ollama v" + m.Groups[1].Value + " (:" + port + ")";
                return "Ollama API (:" + port + ")";
            }

            resp = RawHttpGet(ip, port, "/v1/models", timeoutMs);
            if (!string.IsNullOrEmpty(resp) && (resp.IndexOf("object", StringComparison.OrdinalIgnoreCase) >= 0 || resp.IndexOf("data", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                var m = Regex.Match(resp, @"""id""\s*:\s*""([^""]+)""");
                if (m.Success) return "OpenAI API [" + m.Groups[1].Value + "] (:" + port + ")";
                return "OpenAI compatible AI server (:" + port + ")";
            }

            return null;
        }

        private static string RawHttpGet(string ip, int port, string path, int timeoutMs)
        {
            try
            {
                using (var client = new TcpClient())
                {
                    client.ReceiveTimeout = timeoutMs;
                    client.SendTimeout = timeoutMs;
                    IAsyncResult ar = client.BeginConnect(ip, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false)) return null;
                    client.EndConnect(ar);
                    using (var ns = client.GetStream())
                    {
                        string req = "GET " + path + " HTTP/1.1\r\nHost: " + ip + ":" + port + "\r\nConnection: close\r\nUser-Agent: HashaGO-NetShield/3.0\r\n\r\n";
                        byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                        ns.Write(reqBytes, 0, reqBytes.Length);
                        byte[] buf = new byte[2048];
                        int read = ns.Read(buf, 0, buf.Length);
                        if (read > 0) return Encoding.UTF8.GetString(buf, 0, read);
                    }
                }
            }
            catch { }
            return null;
        }

        private static string ResolveHostnameQuick(string ip, bool isLocal)
        {
            if (isLocal) return Environment.MachineName;
            try
            {
                var task = Task.Run(() =>
                {
                    try { return Dns.GetHostEntry(ip).HostName; }
                    catch { return ""; }
                });
                if (task.Wait(350)) return task.Result ?? "";
            }
            catch { }
            return "";
        }
    }
}
