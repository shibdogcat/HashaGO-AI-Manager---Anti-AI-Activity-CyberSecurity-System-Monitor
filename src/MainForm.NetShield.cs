using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public partial class MainForm
    {
        private LanScanner _lanScanner;
        private NetShieldClusterManager _clusterManager;
        private CancellationTokenSource _lanScanCts;

        // NetShield UI Controls
        private TextBox _txtLanSubnet;
        private RetroButton _btnLanScan;
        private Label _lblLanStatus;
        private DataGridView _gridLanHosts;

        private ComboBox _cmbClusterMode;
        private TextBox _txtClusterHost;
        private NumericUpDown _numClusterPort;
        private TextBox _txtClusterSecret;
        private string _clusterSecretValue = "";
        private bool _clusterSecretVisible;
        private bool _clusterSecretSync;
        private RetroButton _btnShowSecret, _btnCopySecret;

        /// <summary>Visar klusternyckeln maskerad (••••) eller i klartext.</summary>
        private void SetClusterSecretBox(string value)
        {
            _clusterSecretValue = value ?? "";
            RefreshClusterSecretBox();
        }

        private void RefreshClusterSecretBox()
        {
            if (_txtClusterSecret == null) return;
            _clusterSecretSync = true;
            try
            {
                _txtClusterSecret.ReadOnly = !_clusterSecretVisible;
                _txtClusterSecret.Text = _clusterSecretVisible ? _clusterSecretValue : (_clusterSecretValue.Length == 0 ? "" : "••••••••••••");
                if (_btnShowSecret != null) _btnShowSecret.Text = _clusterSecretVisible ? "Hide" : "Show";
            }
            finally { _clusterSecretSync = false; }
        }
        private Label _lblClusterStatus;
        private DataGridView _gridClusterNodes;

        private TextBox _txtNetExportStatus;

        private Label _lblPinStatus;
        private CheckBox _chkSyslogEnabled;
        private TextBox _txtSyslogHost;
        private NumericUpDown _numSyslogPort;
        private ComboBox _cmbSyslogProto;
        private Label _lblSyslogStatus;

        private void InitNetShield()
        {
            _lanScanner = new LanScanner();
            _clusterManager = new NetShieldClusterManager(_audit) { NodeIdStoreDir = _baseDir };

            // Real-time RFC 5424 Syslog/SIEM streaming hook
            _audit.OnEntryAppended = entry =>
            {
                if (_policy != null && _policy.Settings != null && _policy.Settings.SyslogEnabled)
                    SyslogForwarder.SendAsync(entry, _policy.Settings);
            };

            // Apply saved Cluster mode (Standalone opens zero sockets)
            ApplyClusterModeFromSettings(false);
        }

        private readonly object _remoteLock = new object();
        private bool? _pendingRemoteLock;
        private string _pendingRemoteFrom;
        private bool _remoteProcessing;
        private bool _authPromptOpen;

        private bool RequireAdminAuthIfEnabled(string operationTitle, string action = AdminGate.Other)
        {
            if (_policy == null || !AdminGate.RequiresAuth(_policy.Settings, action))
                return true;
            if (_authPromptOpen) return false;
            var st = _policy.Settings;

            int wait = _adminGate.SecondsLocked(DateTime.UtcNow);
            if (wait > 0)
            {
                MessageBox.Show("Too many failed attempts. Try again in " + wait + " seconds.",
                    "Access temporarily blocked — HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }

            bool answered = false;
            bool ok;
            _authPromptOpen = true;
            try
            {
                ok = _adminGate.Authorize(st, action, () =>
                {
                    using (var dlg = new PinPromptDialog(operationTitle, st.FourEyesEnabled))
                    {
                        DialogResult dr;
                        if (Visible) dr = dlg.ShowDialog(this);
                        else
                        {
                            dlg.StartPosition = FormStartPosition.CenterScreen;
                            dlg.TopMost = true;
                            dr = dlg.ShowDialog();
                        }
                        if (dr != DialogResult.OK) return null;
                        answered = true;
                        return new[] { dlg.PrimaryPin, dlg.SecondaryPin };
                    }
                }, DateTime.UtcNow);
            }
            finally { _authPromptOpen = false; }

            if (!answered) return false;
            if (!ok)
            {
                int locked = _adminGate.SecondsLocked(DateTime.UtcNow);
                _audit.Append("security", "ADMIN_PIN_FAILED", operationTitle, "Incorrect Admin PIN / Four-eyes lock denied (" + action + ")." + (locked > 0 ? " Locked for " + AdminGate.LockoutSeconds + " s." : ""));
                MessageBox.Show("Incorrect Admin PIN" + (st.FourEyesEnabled ? " (requires two valid different admin codes)." : ".") +
                    (locked > 0 ? "\n\nToo many failed attempts. Access is locked for " + AdminGate.LockoutSeconds + " seconds." : ""),
                    "Access denied — HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
            _audit.Append("security", "ADMIN_PIN_OK", operationTitle, (st.FourEyesEnabled ? "Approved via four-eyes lock" : "Approved via Admin PIN") + " (" + action + ").");
            return true;
        }

        /// <summary>Verkställer den senaste fjärrordern utan modala dialoger. Ordern sparas tills fönstret är redo.</summary>
        private async void ProcessPendingRemoteOrder()
        {
            if (_remoteProcessing) return;
            _remoteProcessing = true;
            try
            {
                while (!_exiting)
                {
                    while (_lockdownBusy && !_exiting) await Task.Delay(250);
                    if (_exiting) return;
                    bool? want; string from;
                    lock (_remoteLock) { want = _pendingRemoteLock; from = _pendingRemoteFrom; _pendingRemoteLock = null; }
                    if (!want.HasValue) return;
                    if (_clusterManager.ActiveMode != "Agent") continue;
                    if (_policy.TotalLockdownActive != want.Value)
                        await ToggleTotalLockdownAsync(want.Value, true, string.IsNullOrEmpty(from) ? "Controller" : from);
                    if (!_exiting) UpdateClusterUi();
                }
            }
            catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "Remote command", ex.Message); }
            finally { _remoteProcessing = false; }
        }

        private void ApplyClusterModeFromSettings(bool showFeedback)
        {
            try
            {
                _clusterManager.ApplySettings(
                    _policy.Settings,
                    () =>
                    {
                        bool locked = _policy.TotalLockdownActive;
                        int aiCount = _lastReport != null ? _lastReport.Processes.Count(p => p.IsAi) : 0;
                        int hiCount = ClusterCrypto.CountHighRisk(_lastReport);
                        return Tuple.Create(locked, aiCount, hiCount);
                    },
                    (wantLock, fromController) =>
                    {
                        lock (_remoteLock) { _pendingRemoteLock = wantLock; _pendingRemoteFrom = fromController; }
                        try
                        {
                            if (IsHandleCreated && !IsDisposed) BeginInvoke((Action)(() => ProcessPendingRemoteOrder()));
                        }
                        catch (InvalidOperationException) { } // verkställs när fönstret visas
                    },
                    () =>
                    {
                        if (IsHandleCreated && !IsDisposed)
                            BeginInvoke((Action)(() => UpdateClusterUi()));
                    });

                // Vid start sparas ingenting; bara när användaren själv verkställer.
                if (showFeedback) _policy.Save();
                UpdateClusterUi();
                if (showFeedback)
                {
                    MessageBox.Show("Cluster mode enabled: " + _clusterManager.ActiveMode +
                        (_clusterManager.ActiveMode == "Standalone" ? " (no open ports)" :
                         _clusterManager.ActiveMode == "Controller" ? (" (listening on TCP:" + _policy.Settings.ClusterPort + " with HMAC-SHA256)") :
                         (" (connects to " + _policy.Settings.ClusterControllerHost + ":" + _policy.Settings.ClusterPort + ")")),
                        "HashaGO NetShield Cluster", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                UpdateClusterUi();
                if (!showFeedback) { try { _audit.Append("cluster", "CLUSTER_START_FAILED", _policy.Settings.ClusterMode ?? "", ex.Message); } catch { } }
                if (showFeedback)
                    MessageBox.Show("Failed to start cluster mode: " + ex.Message, "HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void UpdateClusterUi()
        {
            if (_lblClusterStatus == null) return;
            if (_clusterManager.ActiveMode == "Controller" && _clusterManager.Controller != null)
            {
                var nodes = _clusterManager.Controller.GetNodesSnapshot();
                int online = nodes.Count(n => n.IsOnline);
                string order = _clusterManager.Controller.GlobalLockdownOrder.HasValue
                    ? (_clusterManager.Controller.GlobalLockdownOrder.Value ? "LOCKDOWN ACTIVE" : "UNLOCKED")
                    : "No active command";
                _lblClusterStatus.Text = "CONTROLLER ACTIVE · TCP:" + _clusterManager.Controller.ListeningPort +
                    " · Nodes online: " + online + "/" + nodes.Count + " · Fleet status: " + order;
                _lblClusterStatus.ForeColor = RetroColors.CrtGreen;

                if (_gridClusterNodes != null)
                {
                    _gridClusterNodes.Rows.Clear();
                    foreach (var n in nodes)
                    {
                        int idx = _gridClusterNodes.Rows.Add(
                            n.Hostname,
                            n.IpAddress,
                            n.IsOnline ? "ONLINE" : "OFFLINE",
                            n.TotalLockdownActive ? "LOCKED" : "Normal",
                            n.AiProcessCount.ToString(),
                            n.HighRiskCount.ToString(),
                            n.LastSeenUtc.ToLocalTime().ToString("HH:mm:ss"));
                        if (n.TotalLockdownActive)
                            _gridClusterNodes.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 225, 225);
                    }
                }
            }
            else if (_clusterManager.ActiveMode == "Agent" && _clusterManager.Agent != null)
            {
                _lblClusterStatus.Text = "AGENT ACTIVE · " + _clusterManager.Agent.LastStatus;
                _lblClusterStatus.ForeColor = _clusterManager.Agent.ConnectedToController ? RetroColors.CrtGreen : Color.Gold;
            }
            else
            {
                _lblClusterStatus.Text = "STANDALONE (Default) · 0 listening ports · Switch to Network Cluster Controller/Agent.";
                _lblClusterStatus.ForeColor = RetroColors.CrtText;
                if (_gridClusterNodes != null) _gridClusterNodes.Rows.Clear();
            }
        }

        private Control BuildNetShieldPage()
        {
            var root = new Panel { Dock = DockStyle.Fill, BackColor = RetroColors.Bg, AutoScroll = true, Padding = new Padding(4) };

            // Top CRT Banner for NetShield v3.0.0
            var topCrt = new BevelPanel { Dock = DockStyle.Top, Height = 58, BackColor = RetroColors.CrtBg, Inset = true, Padding = new Padding(10, 6, 10, 6) };
            var lblHero = new Label
            {
                Text = "NETSHIELD v" + AppMeta.Version + " — NETWORK PROTECTION (LAN SCANNER · CLUSTER KILL SWITCH · ROUTER/DNS/GPO · AIR GAP · SIEM)",
                Dock = DockStyle.Top,
                Height = 20,
                Font = new Font("Consolas", 9.5f, FontStyle.Bold),
                ForeColor = RetroColors.CrtGreen,
                BackColor = RetroColors.CrtBg
            };
            _lblClusterStatus = new Label
            {
                Text = "STANDALONE (Default) · 0 listening ports",
                Dock = DockStyle.Fill,
                Font = new Font("Consolas", 8.8f),
                ForeColor = RetroColors.CrtText,
                BackColor = RetroColors.CrtBg
            };
            topCrt.Controls.Add(_lblClusterStatus);
            topCrt.Controls.Add(lblHero);

            // Stack container for the 4 NetShield cards
            var stack = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                Padding = new Padding(0, 8, 0, 12),
                BackColor = RetroColors.Bg
            };

            // =========================================================================
            // CARD 1: LAN AI-SKANNER (/24)
            // =========================================================================
            var cardLan = new BevelPanel { Width = 960, Height = 230, Padding = new Padding(10), Margin = new Padding(0, 0, 0, 8) };
            var lblLanTitle = new Label
            {
                Text = "1. LAN AI SCANNER & NETWORK GUARD (Strictly RFC1918 private network — detects hidden AI servers & remote ports)",
                Location = new Point(10, 8),
                Size = new Size(930, 20),
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };
            var lblSub = new Label { Text = "Subnet (CIDR):", Location = new Point(10, 34), Size = new Size(92, 22) };
            _txtLanSubnet = new TextBox
            {
                Text = LanScanner.DetectLocalPrivateSubnetCidr(),
                Location = new Point(104, 32),
                Size = new Size(145, 23),
                Font = new Font("Consolas", 9f)
            };
            _btnLanScan = new RetroButton
            {
                Text = "Scan local network (/24)",
                Location = new Point(258, 30),
                Size = new Size(210, 26),
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 8.8f, FontStyle.Bold)
            };
            _btnLanScan.Click += async (s, e) => await RunLanScanAsync();

            _lblLanStatus = new Label
            {
                Text = "Ready. Probes Ollama (11434), LM Studio (1234), vLLM (8000), llama.cpp (8080), ComfyUI (8188), Gradio (7860), Open-WebUI (3000) and others.",
                Location = new Point(478, 34),
                Size = new Size(470, 22),
                ForeColor = RetroColors.TextMuted,
                AutoEllipsis = true
            };

            var lanGridHost = new Panel { Location = new Point(10, 62), Size = new Size(936, 156) };
            _gridLanHosts = CreateRetroGrid();
            _gridLanHosts.Columns.Add("Ip", "IP address");
            _gridLanHosts.Columns.Add("Host", "Host name");
            _gridLanHosts.Columns.Add("Mac", "MAC address");
            _gridLanHosts.Columns.Add("AiPorts", "AI ports");
            _gridLanHosts.Columns.Add("Services", "Discovered Services / Fingerprints");
            _gridLanHosts.Columns.Add("Risk", "Risk");
            _gridLanHosts.Columns[0].FillWeight = 85;
            _gridLanHosts.Columns[1].FillWeight = 110;
            _gridLanHosts.Columns[2].FillWeight = 100;
            _gridLanHosts.Columns[3].FillWeight = 80;
            _gridLanHosts.Columns[4].FillWeight = 200;
            _gridLanHosts.Columns[5].FillWeight = 60;
            lanGridHost.Controls.Add(_gridLanHosts);

            cardLan.Controls.AddRange(new Control[] { lblLanTitle, lblSub, _txtLanSubnet, _btnLanScan, _lblLanStatus, lanGridHost });

            // =========================================================================
            // CARD 2: NÄTVERKSKLUSTER (CONTROLLER / AGENT) & NÄTVERKS-KILL-SWITCH
            // =========================================================================
            var cardCluster = new BevelPanel { Width = 960, Height = 238, Padding = new Padding(10), Margin = new Padding(0, 0, 0, 8) };
            var lblClTitle = new Label
            {
                Text = "2. NETWORK CLUSTER (CONTROLLER / AGENT) & NETWORK KILL SWITCH (HMAC-SHA256 + ±60s / Nonce Replay Protection)",
                Location = new Point(10, 8),
                Size = new Size(930, 20),
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };

            var lblMode = new Label { Text = "Mode:", Location = new Point(10, 35), Size = new Size(42, 22) };
            _cmbClusterMode = new ComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Location = new Point(54, 32),
                Size = new Size(125, 23)
            };
            _cmbClusterMode.Items.AddRange(new object[] { "Standalone", "Controller", "Agent" });
            _cmbClusterMode.SelectedItem = _policy.Settings.ClusterMode ?? "Standalone";
            if (_cmbClusterMode.SelectedIndex < 0) _cmbClusterMode.SelectedIndex = 0;

            var lblHost = new Label { Text = "Controller IP:", Location = new Point(188, 35), Size = new Size(84, 22) };
            _txtClusterHost = new TextBox { Text = _policy.Settings.ClusterControllerHost ?? "127.0.0.1", Location = new Point(274, 32), Size = new Size(115, 23) };

            var lblPort = new Label { Text = "Port:", Location = new Point(396, 35), Size = new Size(34, 22) };
            _numClusterPort = new NumericUpDown
            {
                Minimum = 1024, Maximum = 65535,
                Value = Math.Max(1024, Math.Min(65535, _policy.Settings.ClusterPort > 0 ? _policy.Settings.ClusterPort : 19443)),
                Location = new Point(432, 32),
                Size = new Size(68, 23)
            };

            var lblSec = new Label { Text = "Key:", Location = new Point(504, 35), Size = new Size(48, 22) };
            _txtClusterSecret = new TextBox
            {
                Location = new Point(552, 32),
                Size = new Size(112, 23),
                Font = new Font("Consolas", 8.2f),
                ReadOnly = true
            };
            _txtClusterSecret.TextChanged += (s, e) =>
            {
                if (!_clusterSecretSync && _clusterSecretVisible) _clusterSecretValue = _txtClusterSecret.Text;
            };
            SetClusterSecretBox(_policy.Settings.ClusterSharedSecret ?? "");

            // Klusternyckeln visas maskerad. Visa/Kopiera kräver Admin-PIN när den är påslagen.
            _btnShowSecret = new RetroButton { Text = "Show", Location = new Point(667, 30), Size = new Size(44, 26) };
            _btnShowSecret.Click += (s, e) =>
            {
                if (!_clusterSecretVisible && !RequireAdminAuthIfEnabled("Show cluster key", "cluster-secret"))
                    return;
                if (_clusterSecretVisible) _clusterSecretValue = _txtClusterSecret.Text;
                _clusterSecretVisible = !_clusterSecretVisible;
                RefreshClusterSecretBox();
                try { _audit.Append("cluster", _clusterSecretVisible ? "CLUSTER_SECRET_SHOWN" : "CLUSTER_SECRET_HIDDEN", "Cluster key", _clusterSecretVisible ? "The cluster key was displayed in plain text." : "The cluster key was masked."); } catch { }
            };
            _btnCopySecret = new RetroButton { Text = "Copy", Location = new Point(713, 30), Size = new Size(60, 26) };
            _btnCopySecret.Click += (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Copy cluster key", "cluster-secret")) return;
                if (_clusterSecretVisible) _clusterSecretValue = _txtClusterSecret.Text;
                if (string.IsNullOrEmpty(_clusterSecretValue)) { SetStatusRight("No cluster key to copy."); return; }
                try
                {
                    Clipboard.SetText(_clusterSecretValue);
                    SetStatusRight("The cluster key was copied to the clipboard.");
                    try { _audit.Append("cluster", "CLUSTER_SECRET_COPIED", "Cluster key", "The cluster key was copied to the clipboard."); } catch { }
                }
                catch (Exception ex) { SetStatusRight("Failed to copy the cluster key: " + ex.Message); }
            };

            var btnGenSec = new RetroButton { Text = "New key", Location = new Point(775, 30), Size = new Size(76, 26) };
            btnGenSec.Click += (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Create new cluster key", "cluster-secret")) return;
                SetClusterSecretBox(ClusterCrypto.GenerateSharedSecret());
            };

            var btnApplyCluster = new RetroButton
            {
                Text = "Apply",
                Location = new Point(853, 30),
                Size = new Size(93, 26),
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 8.6f, FontStyle.Bold)
            };
            btnApplyCluster.Click += (s, e) =>
            {
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Change cluster mode", "cluster-mode"))
                {
                    var cur = _policy.Settings;
                    _cmbClusterMode.SelectedItem = cur.ClusterMode ?? "Standalone";
                    if (_cmbClusterMode.SelectedIndex < 0) _cmbClusterMode.SelectedIndex = 0;
                    _txtClusterHost.Text = cur.ClusterControllerHost ?? "127.0.0.1";
                    _numClusterPort.Value = Math.Max(1024, Math.Min(65535, cur.ClusterPort > 0 ? cur.ClusterPort : 19443));
                    SetClusterSecretBox(cur.ClusterSharedSecret ?? "");
                    return;
                }
                _policy.Settings.ClusterMode = _cmbClusterMode.SelectedItem.ToString();
                _policy.Settings.ClusterControllerHost = _txtClusterHost.Text.Trim();
                _policy.Settings.ClusterPort = (int)_numClusterPort.Value;
                if (_clusterSecretVisible) _clusterSecretValue = _txtClusterSecret.Text;
                _policy.Settings.ClusterSharedSecret = (_clusterSecretValue ?? "").Trim();
                if (_policy.Settings.ClusterMode == "Controller" && string.IsNullOrWhiteSpace(_policy.Settings.ClusterSharedSecret))
                {
                    _policy.Settings.ClusterSharedSecret = ClusterCrypto.GenerateSharedSecret();
                    SetClusterSecretBox(_policy.Settings.ClusterSharedSecret);
                }
                ApplyClusterModeFromSettings(true);
            };

            // Big Red Network Kill-Switch Buttons
            var btnNetKill = new RetroButton
            {
                Text = "NETWORK KILL-SWITCH: Block all AI on the entire network",
                Location = new Point(10, 64),
                Size = new Size(460, 30),
                BackColor = RetroColors.LockdownRed,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold)
            };
            btnNetKill.Click += async (s, e) =>
            {
                if (_clusterManager.ActiveMode == "Controller" && _clusterManager.Controller != null)
                {
                    _clusterManager.Controller.BroadcastLockdown(true);
                    UpdateClusterUi();
                }
                await ToggleTotalLockdownAsync(true);
            };

            var btnNetUnlock = new RetroButton
            {
                Text = "Release network lockdown (restore all nodes)",
                Location = new Point(478, 64),
                Size = new Size(310, 30),
                BackColor = RetroColors.BadgeMint,
                ForeColor = RetroColors.TextDark,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };
            btnNetUnlock.Click += async (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Release network lockdown", "killswitch-release")) return;
                if (_clusterManager.ActiveMode == "Controller" && _clusterManager.Controller != null)
                {
                    _clusterManager.Controller.BroadcastLockdown(false);
                    UpdateClusterUi();
                }
                await ToggleTotalLockdownAsync(false, true);
            };

            var btnRefreshNodes = new RetroButton { Text = "Refresh nodes", Location = new Point(796, 64), Size = new Size(150, 30) };
            btnRefreshNodes.Click += (s, e) => UpdateClusterUi();

            var nodeGridHost = new Panel { Location = new Point(10, 102), Size = new Size(936, 124) };
            _gridClusterNodes = CreateRetroGrid();
            _gridClusterNodes.Columns.Add("Host", "Computer / Node");
            _gridClusterNodes.Columns.Add("Ip", "IP address");
            _gridClusterNodes.Columns.Add("Status", "Status");
            _gridClusterNodes.Columns.Add("Lock", "AI lockdown");
            _gridClusterNodes.Columns.Add("Ai", "AI-proc");
            _gridClusterNodes.Columns.Add("Risk", "High risk");
            _gridClusterNodes.Columns.Add("Seen", "Last seen");
            nodeGridHost.Controls.Add(_gridClusterNodes);

            cardCluster.Controls.AddRange(new Control[]
            {
                lblClTitle, lblMode, _cmbClusterMode, lblHost, _txtClusterHost, lblPort, _numClusterPort,
                lblSec, _txtClusterSecret, _btnShowSecret, _btnCopySecret, btnGenSec, btnApplyCluster,
                btnNetKill, btnNetUnlock, btnRefreshNodes, nodeGridHost
            });

            // =========================================================================
            // CARD 3: ROUTER / DNS / AD GPO / AIR-GAP-EXPORT
            // =========================================================================
            var cardExport = new BevelPanel { Width = 960, Height = 135, Padding = new Padding(10), Margin = new Padding(0, 0, 0, 8) };
            var lblExpTitle = new Label
            {
                Text = "3. ROUTER / DNS / AD GPO / AIR-GAP EXPORT (for other devices on the network: mobile, Mac, Linux, IoT)",
                Location = new Point(10, 8),
                Size = new Size(930, 20),
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };

            var btnExportSuite = new RetroButton
            {
                Text = "Export the entire network package (OPNsense/pfSense/AdGuard/Pi-hole/AD GPO)",
                Location = new Point(10, 34),
                Size = new Size(510, 30),
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 8.8f, FontStyle.Bold)
            };
            btnExportSuite.Click += (s, e) =>
            {
                try
                {
                    var r = NetworkPolicyExporter.ExportNetworkSuite(_sigs, null, _audit);
                    _txtNetExportStatus.Text = "DONE: " + r.OutputFolder + " (" + r.GeneratedFiles.Count + " files, " + r.DomainCount + " AI domains + CHECKSUMS.sha256)";
                    try { Process.Start("explorer.exe", r.OutputFolder); } catch { }
                }
                catch (Exception ex)
                {
                    _txtNetExportStatus.Text = "Export error: " + ex.Message;
                }
            };

            var btnAirGapCreate = new RetroButton
            {
                Text = "Create signed Air-Gap package",
                Location = new Point(528, 34),
                Size = new Size(205, 30),
                BackColor = RetroColors.BadgeYellow
            };
            btnAirGapCreate.Click += (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Create signed Air-Gap package", AdminGate.SignAirGap)) return;
                try
                {
                    string sec = _policy.Settings.ClusterSharedSecret;
                    if (string.IsNullOrWhiteSpace(sec))
                    {
                        sec = ClusterCrypto.GenerateSharedSecret();
                        _policy.Settings.ClusterSharedSecret = sec;
                        SetClusterSecretBox(sec);
                        _policy.Save();
                    }
                    string dir = NetworkPolicyExporter.ExportSignedOfflineBundle(_sigs, null, sec, _audit);
                    _txtNetExportStatus.Text = "SIGNED AIR-GAP PACKAGE CREATED: " + dir + " (rules-bundle.json + manifest.sha256 + bundle.sig.json)";
                    try { Process.Start("explorer.exe", dir); } catch { }
                }
                catch (Exception ex) { _txtNetExportStatus.Text = "Air-Gap export error: " + ex.Message; }
            };

            var btnAirGapVerify = new RetroButton
            {
                Text = "Verify Air-Gap Package...",
                Location = new Point(740, 34),
                Size = new Size(206, 30)
            };
            btnAirGapVerify.Click += (s, e) =>
            {
                using (var fbd = new FolderBrowserDialog { Description = "Select folder with HashaGO Air-Gap bundle (bundle.sig.json)" })
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK)
                    {
                        var vr = NetworkPolicyExporter.VerifySignedOfflineBundle(fbd.SelectedPath, _policy.Settings.ClusterSharedSecret ?? "");
                        _txtNetExportStatus.Text = vr.Summary;
                        MessageBox.Show(vr.Summary, "Air-Gap Verification", MessageBoxButtons.OK, vr.Valid ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    }
                }
            };

            _txtNetExportStatus = new TextBox
            {
                Location = new Point(10, 74),
                Size = new Size(936, 48),
                Multiline = true,
                ReadOnly = true,
                BackColor = RetroColors.CrtBg,
                ForeColor = RetroColors.CrtGreen,
                Font = new Font("Consolas", 8.6f),
                Text = "Ready to export OPNsense/pfSense XML, Unbound DNS, AdGuard Home, Pi-hole, Windows Server DNS/AD GPO, hardened SYSTEM watchdog script and signed Air-Gap packages."
            };

            cardExport.Controls.AddRange(new Control[] { lblExpTitle, btnExportSuite, btnAirGapCreate, btnAirGapVerify, _txtNetExportStatus });

            // =========================================================================
            // CARD 4: HÄRDNING (ADMIN-PIN / TVÅMANSLÅS & EXTERN SIEM/SYSLOG RFC 5424)
            // =========================================================================
            var cardHard = new BevelPanel { Width = 960, Height = 165, Padding = new Padding(10), Margin = new Padding(0, 0, 0, 8) };
            var lblHardTitle = new Label
            {
                Text = "4. HARDENING: ADMIN PIN / FOUR-EYES LOCK (PBKDF2-SHA256) & EXTERNAL SIEM/SYSLOG FEED (RFC 5424)",
                Location = new Point(10, 8),
                Size = new Size(930, 20),
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };

            _lblPinStatus = new Label
            {
                Location = new Point(10, 34),
                Size = new Size(460, 22),
                Font = new Font("Segoe UI", 8.8f, FontStyle.Bold)
            };
            RefreshPinStatusLabel();

            var btnSetPin = new RetroButton { Text = "Set Admin PIN / Four-eyes lock...", Location = new Point(480, 30), Size = new Size(235, 28) };
            btnSetPin.Click += (s, e) => ConfigureAdminPinDialog();

            var btnClearPin = new RetroButton { Text = "Disable PIN lock", Location = new Point(724, 30), Size = new Size(222, 28) };
            btnClearPin.Click += (s, e) =>
            {
                if (!_policy.Settings.AdminPinEnabled) return;
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Disable Admin PIN", AdminGate.ChangeSettings)) return;
                PinManager.ClearPins(_policy.Settings);
                _policy.Save();
                RefreshPinStatusLabel();
                _audit.Append("security", "ADMIN_PIN_CLEARED", AppMeta.Name, "Admin PIN and four-eyes lock disabled.");
            };

            // Syslog / SIEM row
            _chkSyslogEnabled = new CheckBox
            {
                Text = "Stream logs in real time (RFC 5424 Syslog/SIEM)",
                Checked = _policy.Settings.SyslogEnabled,
                Location = new Point(10, 74),
                Size = new Size(315, 22)
            };
            var lblSyHost = new Label { Text = "SIEM host:", Location = new Point(330, 76), Size = new Size(68, 20) };
            _txtSyslogHost = new TextBox { Text = _policy.Settings.SyslogHost ?? "", Location = new Point(400, 73), Size = new Size(165, 23) };
            var lblSyPort = new Label { Text = "Port:", Location = new Point(572, 76), Size = new Size(34, 20) };
            _numSyslogPort = new NumericUpDown
            {
                Minimum = 1, Maximum = 65535,
                Value = Math.Max(1, Math.Min(65535, _policy.Settings.SyslogPort > 0 ? _policy.Settings.SyslogPort : 514)),
                Location = new Point(608, 73),
                Size = new Size(64, 23)
            };
            _cmbSyslogProto = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(680, 73), Size = new Size(64, 23) };
            _cmbSyslogProto.Items.AddRange(new object[] { "UDP", "TCP" });
            _cmbSyslogProto.SelectedItem = string.IsNullOrWhiteSpace(_policy.Settings.SyslogProtocol) ? "UDP" : _policy.Settings.SyslogProtocol;
            if (_cmbSyslogProto.SelectedIndex < 0) _cmbSyslogProto.SelectedIndex = 0;

            var btnSaveSiem = new RetroButton { Text = "Save SIEM", Location = new Point(752, 71), Size = new Size(92, 26), BackColor = RetroColors.TealActive, ForeColor = Color.White };
            btnSaveSiem.Click += (s, e) =>
            {
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Change SIEM/Syslog settings", AdminGate.ChangeSettings))
                {
                    var cur = _policy.Settings;
                    _chkSyslogEnabled.Checked = cur.SyslogEnabled;
                    _txtSyslogHost.Text = cur.SyslogHost ?? "";
                    _numSyslogPort.Value = Math.Max(1, Math.Min(65535, cur.SyslogPort > 0 ? cur.SyslogPort : 514));
                    _cmbSyslogProto.SelectedItem = string.IsNullOrWhiteSpace(cur.SyslogProtocol) ? "UDP" : cur.SyslogProtocol;
                    if (_cmbSyslogProto.SelectedIndex < 0) _cmbSyslogProto.SelectedIndex = 0;
                    return;
                }
                _policy.Settings.SyslogEnabled = _chkSyslogEnabled.Checked;
                _policy.Settings.SyslogHost = _txtSyslogHost.Text.Trim();
                _policy.Settings.SyslogPort = (int)_numSyslogPort.Value;
                _policy.Settings.SyslogProtocol = _cmbSyslogProto.SelectedItem.ToString();
                _policy.Save();
                _lblSyslogStatus.Text = _policy.Settings.SyslogEnabled
                    ? ("SIEM Streaming ACTIVE -> " + _policy.Settings.SyslogHost + ":" + _policy.Settings.SyslogPort + " (" + _policy.Settings.SyslogProtocol + ")")
                    : "SIEM streaming turned off (local hash-chained log continues as normal).";
            };

            var btnTestSiem = new RetroButton { Text = "Test SIEM", Location = new Point(850, 71), Size = new Size(96, 26) };
            btnTestSiem.Click += (s, e) =>
            {
                var tmp = new AppSettings
                {
                    SyslogEnabled = true,
                    SyslogHost = _txtSyslogHost.Text.Trim(),
                    SyslogPort = (int)_numSyslogPort.Value,
                    SyslogProtocol = _cmbSyslogProto.SelectedItem.ToString()
                };
                string msg;
                bool ok = SyslogForwarder.SendTestMessage(tmp, out msg);
                _lblSyslogStatus.Text = msg;
                MessageBox.Show(msg, "SIEM / Syslog Test", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            };

            _lblSyslogStatus = new Label
            {
                Text = _policy.Settings.SyslogEnabled
                    ? ("SIEM Streaming ACTIVE -> " + _policy.Settings.SyslogHost + ":" + _policy.Settings.SyslogPort + " (" + _policy.Settings.SyslogProtocol + ")")
                    : "SIEM streaming disabled (default). Configure an external Syslog server (UDP/TCP 514) for off-host logging.",
                Location = new Point(10, 112),
                Size = new Size(936, 36),
                ForeColor = RetroColors.TextMuted
            };

            cardHard.Controls.AddRange(new Control[]
            {
                lblHardTitle, _lblPinStatus, btnSetPin, btnClearPin,
                _chkSyslogEnabled, lblSyHost, _txtSyslogHost, lblSyPort, _numSyslogPort, _cmbSyslogProto, btnSaveSiem, btnTestSiem, _lblSyslogStatus
            });

            stack.Controls.Add(cardLan);
            stack.Controls.Add(cardCluster);
            stack.Controls.Add(cardExport);
            stack.Controls.Add(cardHard);

            root.Controls.Add(stack);
            root.Controls.Add(topCrt);
            UpdateClusterUi();
            return root;
        }

        private void RefreshPinStatusLabel()
        {
            if (_lblPinStatus == null) return;
            if (_policy.Settings.AdminPinEnabled && _policy.Settings.FourEyesEnabled)
            {
                _lblPinStatus.Text = "PIN protection: FOUR-EYES LOCK ACTIVE (PBKDF2-SHA256)";
                _lblPinStatus.ForeColor = RetroColors.TealActive;
            }
            else if (_policy.Settings.AdminPinEnabled)
            {
                _lblPinStatus.Text = "PIN protection: ADMIN PIN ACTIVE (PBKDF2-SHA256, 100,000 iterations)";
                _lblPinStatus.ForeColor = RetroColors.TealActive;
            }
            else
            {
                _lblPinStatus.Text = "PIN protection: Off (frictionless mode for private use)";
                _lblPinStatus.ForeColor = RetroColors.TextMuted;
            }
        }

        private void ConfigureAdminPinDialog()
        {
            if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Change Admin PIN / Four-eyes lock", AdminGate.ChangeSettings)) return;

            using (var dlg = new Form
            {
                Text = "Configure Admin PIN & Four-eyes lock",
                FormBorderStyle = FormBorderStyle.FixedDialog,
                StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false,
                MinimizeBox = false,
                BackColor = RetroColors.Bg,
                ClientSize = new Size(430, 215)
            })
            {
                var p = new BevelPanel { Dock = DockStyle.Fill };
                dlg.Controls.Add(p);

                var l1 = new Label { Text = "Admin 1 PIN (at least 4 characters):", Location = new Point(14, 18), Size = new Size(185, 22) };
                var t1 = new TextBox { Location = new Point(204, 15), Size = new Size(206, 23), PasswordChar = '*' };
                var chk4 = new CheckBox { Text = "Enable four-eyes lock (requires Admin 2)", Location = new Point(14, 54), Size = new Size(396, 22), Checked = _policy.Settings.FourEyesEnabled };
                var l2 = new Label { Text = "Admin 2 PIN (must be different):", Location = new Point(14, 88), Size = new Size(185, 22) };
                var t2 = new TextBox { Location = new Point(204, 85), Size = new Size(206, 23), PasswordChar = '*', Enabled = chk4.Checked };
                chk4.CheckedChanged += (s, e) => { t2.Enabled = chk4.Checked; };

                var lblNote = new Label
                {
                    Text = "Protects: disable Total AI lockdown, change security policies and exit the program.",
                    Location = new Point(14, 120),
                    Size = new Size(396, 30),
                    ForeColor = RetroColors.TextMuted
                };

                var btnOk = new RetroButton { Text = "Save PIN", Location = new Point(226, 162), Size = new Size(90, 30), BackColor = RetroColors.TealActive, ForeColor = Color.White, DialogResult = DialogResult.OK };
                var btnCan = new RetroButton { Text = "Cancel", Location = new Point(322, 162), Size = new Size(88, 30), DialogResult = DialogResult.Cancel };
                p.Controls.AddRange(new Control[] { l1, t1, chk4, l2, t2, lblNote, btnOk, btnCan });
                dlg.AcceptButton = btnOk;
                dlg.CancelButton = btnCan;

                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    try
                    {
                        PinManager.SetPrimaryPin(_policy.Settings, t1.Text);
                        if (chk4.Checked)
                            PinManager.SetSecondaryPin(_policy.Settings, t2.Text, t1.Text);
                        else
                        {
                            _policy.Settings.FourEyesEnabled = false;
                            _policy.Settings.SecondAdminPinSalt = "";
                            _policy.Settings.SecondAdminPinHash = "";
                        }
                        _policy.Save();
                        RefreshPinStatusLabel();
                        _audit.Append("security", "ADMIN_PIN_SET", AppMeta.Name, chk4.Checked ? "Admin PIN + Four-eyes lock activated." : "Admin PIN enabled.");
                        MessageBox.Show("Admin PIN saved with PBKDF2-SHA256 (100,000 iterations).", "HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(ex.Message, "Invalid PIN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            }
        }

        private async Task RunLanScanAsync()
        {
            if (_lanScanCts != null) { try { _lanScanCts.Cancel(); } catch { } }
            _lanScanCts = new CancellationTokenSource();
            _btnLanScan.Enabled = false;
            _btnLanScan.Text = "Scanning LAN...";
            _lblLanStatus.Text = "Scanning " + _txtLanSubnet.Text.Trim() + " (ARP + AI Ports + HTTP Fingerprint)…";
            _gridLanHosts.Rows.Clear();

            try
            {
                var res = await _lanScanner.ScanSubnetAsync(_txtLanSubnet.Text.Trim(), _lanScanCts.Token);
                if (!string.IsNullOrEmpty(res.Error))
                {
                    _lblLanStatus.Text = res.Error;
                    MessageBox.Show(res.Error, "LAN AI scanner", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                foreach (var f in res.Findings)
                {
                    string aiPortsStr = f.OpenAiPorts.Count > 0 ? string.Join(", ", f.OpenAiPorts.Select(p => p.ToString()).ToArray()) : "-";
                    string svcStr = f.DetectedServices.Count > 0 ? string.Join("; ", f.DetectedServices.ToArray()) : f.Summary;
                    int idx = _gridLanHosts.Rows.Add(
                        f.IpAddress + (f.IsLocalHost ? " (This PC)" : ""),
                        string.IsNullOrEmpty(f.Hostname) ? "-" : f.Hostname,
                        string.IsNullOrEmpty(f.MacAddress) ? "-" : f.MacAddress,
                        aiPortsStr,
                        svcStr,
                        f.RiskLevel + " (" + f.RiskScore + ")");
                    if (f.RiskLevel == "High")
                        _gridLanHosts.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 220, 220);
                    else if (f.RiskLevel == "Medium")
                        _gridLanHosts.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 248, 210);
                }

                _lblLanStatus.Text = "Done " + res.ScannedAt.ToString("HH:mm:ss") + " · Subnet " + res.SubnetCidr +
                    " · " + res.ActiveHosts + " active devices · " + res.AiHostsFound + " with AI ports";
                _audit.Append("netshield", "LAN_SCAN", res.SubnetCidr,
                    "LAN scan complete: " + res.ActiveHosts + " active devices, " + res.AiHostsFound + " AI servers.");
            }
            catch (Exception ex)
            {
                _lblLanStatus.Text = "Scan error: " + ex.Message;
            }
            finally
            {
                _btnLanScan.Enabled = true;
                _btnLanScan.Text = "Scan local network (/24)";
            }
        }
    }
}
