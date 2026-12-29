using System.Linq;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace HashaGoAiManager
{
    public class NetworkGuard
    {
        private readonly SignatureDb _sigs;
        private readonly PolicyEngine _policy;

        public NetworkGuard(SignatureDb sigs, PolicyEngine policy)
        {
            _sigs = sigs;
            _policy = policy;
        }

        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const int UDP_TABLE_OWNER_PID = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;
            public uint remoteAddr;
            public uint remotePort;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] localAddr;
            public uint localScopeId;
            public uint localPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] remoteAddr;
            public uint remoteScopeId;
            public uint remotePort;
            public uint state;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_UDPROW_OWNER_PID
        {
            public uint localAddr;
            public uint localPort;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_UDP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] localAddr;
            public uint localScopeId;
            public uint localPort;
            public uint owningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

        private static string StateName(uint st)
        {
            switch (st)
            {
                case 1: return "CLOSED";
                case 2: return "LISTEN";
                case 3: return "SYN_SENT";
                case 4: return "SYN_RCVD";
                case 5: return "ESTABLISHED";
                case 6: return "FIN_WAIT1";
                case 7: return "FIN_WAIT2";
                case 8: return "CLOSE_WAIT";
                case 9: return "CLOSING";
                case 10: return "LAST_ACK";
                case 11: return "TIME_WAIT";
                default: return "STATE_" + st;
            }
        }

        private static int ConvertPort(uint p)
        {
            return ((int)(p & 0xFF) << 8) | ((int)((p >> 8) & 0xFF));
        }

        public List<NetworkFinding> ScanTcpConnections(List<ProcessFinding> knownProcs)
        {
            var list = new List<NetworkFinding>();
            var procNameByPid = new Dictionary<int, string>();
            var cmdByPid = new Dictionary<int, string>();
            var aiPids = new HashSet<int>();

            _tunnelCache = new Dictionary<int, string>();
            foreach (var p in Process.GetProcesses())
            {
                try { procNameByPid[p.Id] = p.ProcessName + ".exe"; } catch { }
                finally { p.Dispose(); }
            }
            if (knownProcs != null)
            {
                foreach (var kf in knownProcs)
                {
                    if (kf.IsAi) aiPids.Add(kf.Pid);
                    if (!string.IsNullOrEmpty(kf.CommandLine)) cmdByPid[kf.Pid] = kf.CommandLine;
                }
            }

            FillMissingSshCommandLines(procNameByPid, cmdByPid);
            ScanTcpV4(list, procNameByPid, cmdByPid, aiPids);
            ScanTcpV6(list, procNameByPid, cmdByPid, aiPids);
            ScanUdpV4(list, procNameByPid, cmdByPid, aiPids);
            ScanUdpV6(list, procNameByPid, cmdByPid, aiPids);

            return list;
        }

        private Dictionary<int, string> _tunnelCache = new Dictionary<int, string>();

        // ssh processes not flagged by the process scanner previously lacked a command line.
        private static void FillMissingSshCommandLines(Dictionary<int, string> names, Dictionary<int, string> cmds)
        {
            if (!names.Any(kv => IsSshName(kv.Value) && !cmds.ContainsKey(kv.Key))) return;
            try
            {
                using (var s = new System.Management.ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name='ssh.exe' OR Name='plink.exe' OR Name='autossh.exe'"))
                using (var res = s.Get())
                    foreach (System.Management.ManagementObject o in res)
                        if (o["CommandLine"] != null) cmds[Convert.ToInt32(o["ProcessId"])] = o["CommandLine"].ToString();
            }
            catch { }
        }

        private static bool IsSshName(string n) { string x = SuspendSafety.NormalizeName(n); return x == "ssh" || x == "plink" || x == "autossh"; }

        public string DetectTunnel(string processName, string cmd)
        {
            if (_sigs.TunnelProcessNames.Contains(processName ?? "")) return processName;
            return TunnelDetector.Detect(processName, cmd);
        }

        private void ScanTcpV4(List<NetworkFinding> list, Dictionary<int, string> procNames, Dictionary<int, string> cmds, HashSet<int> aiPids)
        {
            int bufSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (bufSize <= 0) return;

            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                if (GetExtendedTcpTable(buf, ref bufSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return;
                int count = Marshal.ReadInt32(buf);
                IntPtr rowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));

                for (int i = 0; i < count; i++)
                {
                    var row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    int pid = (int)row.owningPid;
                    string state = StateName(row.state);
                    string lAddr = new IPAddress(row.localAddr).ToString();
                    int lPort = ConvertPort(row.localPort);
                    string rAddr = new IPAddress(row.remoteAddr).ToString();
                    int rPort = row.state == 2 ? 0 : ConvertPort(row.remotePort);

                    EvaluateAndAdd(list, "TCP4", pid, state, lAddr, lPort, rAddr, rPort, procNames, cmds, aiPids);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private void ScanTcpV6(List<NetworkFinding> list, Dictionary<int, string> procNames, Dictionary<int, string> cmds, HashSet<int> aiPids)
        {
            int bufSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufSize, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
            if (bufSize <= 0) return;

            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                if (GetExtendedTcpTable(buf, ref bufSize, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return;
                int count = Marshal.ReadInt32(buf);
                IntPtr rowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCP6ROW_OWNER_PID));

                for (int i = 0; i < count; i++)
                {
                    var row = (MIB_TCP6ROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCP6ROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    int pid = (int)row.owningPid;
                    string state = StateName(row.state);
                    string lAddr = new IPAddress(row.localAddr).ToString();
                    int lPort = ConvertPort(row.localPort);
                    string rAddr = new IPAddress(row.remoteAddr).ToString();
                    int rPort = row.state == 2 ? 0 : ConvertPort(row.remotePort);

                    EvaluateAndAdd(list, "TCP6", pid, state, lAddr, lPort, rAddr, rPort, procNames, cmds, aiPids);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private void ScanUdpV4(List<NetworkFinding> list, Dictionary<int, string> procNames, Dictionary<int, string> cmds, HashSet<int> aiPids)
        {
            int bufSize = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref bufSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
            if (bufSize <= 0) return;

            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                if (GetExtendedUdpTable(buf, ref bufSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0) != 0) return;
                int count = Marshal.ReadInt32(buf);
                IntPtr rowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_UDPROW_OWNER_PID));

                for (int i = 0; i < count; i++)
                {
                    var row = (MIB_UDPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_UDPROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    int pid = (int)row.owningPid;
                    string lAddr = new IPAddress(row.localAddr).ToString();
                    int lPort = ConvertPort(row.localPort);

                    EvaluateAndAdd(list, "UDP4", pid, "UDP_BIND", lAddr, lPort, "*", 0, procNames, cmds, aiPids);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private void ScanUdpV6(List<NetworkFinding> list, Dictionary<int, string> procNames, Dictionary<int, string> cmds, HashSet<int> aiPids)
        {
            int bufSize = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref bufSize, true, AF_INET6, UDP_TABLE_OWNER_PID, 0);
            if (bufSize <= 0) return;

            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                if (GetExtendedUdpTable(buf, ref bufSize, true, AF_INET6, UDP_TABLE_OWNER_PID, 0) != 0) return;
                int count = Marshal.ReadInt32(buf);
                IntPtr rowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_UDP6ROW_OWNER_PID));

                for (int i = 0; i < count; i++)
                {
                    var row = (MIB_UDP6ROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_UDP6ROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    int pid = (int)row.owningPid;
                    string lAddr = new IPAddress(row.localAddr).ToString();
                    int lPort = ConvertPort(row.localPort);

                    EvaluateAndAdd(list, "UDP6", pid, "UDP_BIND", lAddr, lPort, "*", 0, procNames, cmds, aiPids);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private void EvaluateAndAdd(
            List<NetworkFinding> list, string proto, int pid, string state,
            string lAddr, int lPort, string rAddr, int rPort,
            Dictionary<int, string> procNames, Dictionary<int, string> cmds, HashSet<int> aiPids)
        {
            string pName;
            procNames.TryGetValue(pid, out pName);
            pName = pName ?? ("PID " + pid);

            string cmd;
            cmds.TryGetValue(pid, out cmd);
            cmd = cmd ?? "";

            bool isAiPort = _sigs.AiPorts.Contains(lPort) || _sigs.AiPorts.Contains(rPort);
            bool isAiProc = aiPids.Contains(pid);
            string tunnelName;
            if (!_tunnelCache.TryGetValue(pid, out tunnelName)) { tunnelName = DetectTunnel(pName, cmd); _tunnelCache[pid] = tunnelName; }
            bool isTunnel = tunnelName != null;

            bool isWildcardBind = (lAddr == "0.0.0.0" || lAddr == "::");
            bool isListening = (state == "LISTEN" || state == "UDP_BIND");
            bool isDiscoveryUdp = (proto == "UDP4" || proto == "UDP6") && (lPort == 5353 || lPort == 1900 || lPort == 5355);
            bool isLanExposed = isListening && isWildcardBind && !isDiscoveryUdp && (isAiPort || (isAiProc && lPort > 0));

            bool isRemoteExternal = state == "ESTABLISHED" && rAddr != "127.0.0.1" && rAddr != "::1" && rAddr != "0.0.0.0" && rAddr != "::" && rAddr != "*";

            // Include AI ports, AI processes, reverse tunnels, or AI LAN-exposed services
            if (!isAiPort && !isAiProc && !isTunnel) return;

            int risk = 20;
            string label = proto + " " + state;
            string mitre = "AML.T0040";
            string owasp = "ASI05";

            if (isTunnel)
            {
                risk = 85;
                label = "REVERSE TUNNEL (" + (tunnelName == pName ? pName : tunnelName + " via " + pName) + ") — can expose local AI to the internet!";
                mitre = "AML.T0072";
                owasp = "ASI07";
            }
            else if (isLanExposed)
            {
                risk = 78;
                label = "Open AI port on ALL network cards (" + lAddr + ":" + lPort + ", " + proto + ")!";
                mitre = "AML.T0132";
                owasp = "ASI05";
            }
            else if (isAiPort && isListening)
            {
                risk = 35;
                label = "Local AI server listener (" + lAddr + ":" + lPort + ", " + proto + ")";
            }
            else if (isAiProc && isRemoteExternal)
            {
                risk = 55;
                label = "AI process with external network connection (" + rAddr + ":" + rPort + ")";
                mitre = "AML.T0096";
                owasp = "LLM02";
            }

            string verdict = risk >= 75 ? "unsafe" : (risk >= 45 ? "unknown" : "trusted");
            string id = "net:" + proto.ToLowerInvariant() + ":" + pName.ToLowerInvariant() + ":" + lPort + ":" + rAddr + ":" + rPort;
            var dec = _policy.Evaluate(id, isAiPort || isAiProc || isTunnel, false, verdict);

            list.Add(new NetworkFinding
            {
                Id = id,
                Pid = pid,
                ProcessName = pName,
                Protocol = proto,
                LocalAddress = lAddr,
                LocalPort = lPort,
                RemoteAddress = rAddr,
                RemotePort = rPort,
                State = state,
                EndpointLabel = label,
                IsAiRelated = isAiPort || isAiProc || isTunnel,
                IsLanExposed = isLanExposed,
                IsTunnel = isTunnel,
                RiskScore = risk,
                RiskLevel = risk >= 75 ? "high" : (risk >= 45 ? "medium" : "low"),
                Verdict = verdict,
                MitreAtlas = mitre,
                OwaspTag = owasp,
                Decision = dec
            });
        }
    }
}
