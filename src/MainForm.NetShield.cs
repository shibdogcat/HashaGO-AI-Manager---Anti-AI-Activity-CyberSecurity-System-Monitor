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
                if (_btnShowSecret != null) _btnShowSecret.Text = _clusterSecretVisible ? "Dölj" : "Visa";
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
                MessageBox.Show("För många felaktiga försök. Försök igen om " + wait + " sekunder.",
                    "Åtkomst tillfälligt spärrad — HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Warning);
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
                _audit.Append("security", "ADMIN_PIN_FAILED", operationTitle, "Felaktig Admin-PIN / Tvåmanslås nekad (" + action + ")." + (locked > 0 ? " Spärrad i " + AdminGate.LockoutSeconds + " s." : ""));
                MessageBox.Show("Felaktig Admin-PIN" + (st.FourEyesEnabled ? " (kräver två giltiga olika administratörskoder)." : ".") +
                    (locked > 0 ? "\n\nFör många felaktiga försök. Åtkomsten är spärrad i " + AdminGate.LockoutSeconds + " sekunder." : ""),
                    "Åtkomst nekad — HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
            _audit.Append("security", "ADMIN_PIN_OK", operationTitle, (st.FourEyesEnabled ? "Godkänd via tvåmanslås (4-ögonprincipen)" : "Godkänd via Admin-PIN") + " (" + action + ").");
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
            catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "Fjärrorder", ex.Message); }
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
                    MessageBox.Show("Klusterläge aktiverat: " + _clusterManager.ActiveMode +
                        (_clusterManager.ActiveMode == "Standalone" ? " (inga öppna portar)" :
                         _clusterManager.ActiveMode == "Controller" ? (" (lyssnar på TCP:" + _policy.Settings.ClusterPort + " med HMAC-SHA256)") :
                         (" (ansluter till " + _policy.Settings.ClusterControllerHost + ":" + _policy.Settings.ClusterPort + ")")),
                        "HashaGO NetShield Kluster", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                UpdateClusterUi();
                if (!showFeedback) { try { _audit.Append("cluster", "CLUSTER_START_FAILED", _policy.Settings.ClusterMode ?? "", ex.Message); } catch { } }
                if (showFeedback)
                    MessageBox.Show("Kunde inte starta klusterläge: " + ex.Message, "HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Error);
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
                    ? (_clusterManager.Controller.GlobalLockdownOrder.Value ? "LÅSNING AKTIV" : "UPPLÅST")
                    : "Ingen aktiv order";
                _lblClusterStatus.Text = "CONTROLLER AKTIV · TCP:" + _clusterManager.Controller.ListeningPort +
                    " · Noder online: " + online + "/" + nodes.Count + " · Flottstatus: " + order;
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
                            n.TotalLockdownActive ? "LÅST" : "Normal",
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
                _lblClusterStatus.Text = "AGENT AKTIV · " + _clusterManager.Agent.LastStatus;
                _lblClusterStatus.ForeColor = _clusterManager.Agent.ConnectedToController ? RetroColors.CrtGreen : Color.Gold;
            }
            else
            {
                _lblClusterStatus.Text = "FRISTÅENDE (Standard) · 0 lyssnande portar · Byt till Controller/Agent för nätverkskluster.";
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
                Text = "NETSHIELD v" + AppMeta.Version + " — HELA NÄTVERKET SKYDDAS (LAN-SKANNER · KLUSTER KILL-SWITCH · ROUTER/DNS/GPO · AIR-GAP · SIEM)",
                Dock = DockStyle.Top,
                Height = 20,
                Font = new Font("Consolas", 9.5f, FontStyle.Bold),
                ForeColor = RetroColors.CrtGreen,
                BackColor = RetroColors.CrtBg
            };
            _lblClusterStatus = new Label
            {
                Text = "FRISTÅENDE (Standard) · 0 lyssnande portar",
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
                Text = "1. LAN AI-SKANNER & NÄTVERKSVAKT (Strikt RFC1918 privata nätverk — upptäcker dolda AI-servrar & fjärrportar)",
                Location = new Point(10, 8),
                Size = new Size(930, 20),
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };
            var lblSub = new Label { Text = "Subnät (CIDR):", Location = new Point(10, 34), Size = new Size(92, 22) };
            _txtLanSubnet = new TextBox
            {
                Text = LanScanner.DetectLocalPrivateSubnetCidr(),
                Location = new Point(104, 32),
                Size = new Size(145, 23),
                Font = new Font("Consolas", 9f)
            };
            _btnLanScan = new RetroButton
            {
                Text = "Skanna lokalt nätverk (/24)",
                Location = new Point(258, 30),
                Size = new Size(210, 26),
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 8.8f, FontStyle.Bold)
            };
            _btnLanScan.Click += async (s, e) => await RunLanScanAsync();

            _lblLanStatus = new Label
            {
                Text = "Redo. Probar Ollama (11434), LM Studio (1234), vLLM (8000), llama.cpp (8080), ComfyUI (8188), Gradio (7860), Open-WebUI (3000) m.fl.",
                Location = new Point(478, 34),
                Size = new Size(470, 22),
                ForeColor = RetroColors.TextMuted,
                AutoEllipsis = true
            };

            var lanGridHost = new Panel { Location = new Point(10, 62), Size = new Size(936, 156) };
            _gridLanHosts = CreateRetroGrid();
            _gridLanHosts.Columns.Add("Ip", "IP-adress");
            _gridLanHosts.Columns.Add("Host", "Värdnamn");
            _gridLanHosts.Columns.Add("Mac", "MAC-adress");
            _gridLanHosts.Columns.Add("AiPorts", "AI-portar");
            _gridLanHosts.Columns.Add("Services", "Upptäckta tjänster / fingeravtryck");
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
                Text = "2. NÄTVERKSKLUSTER (CONTROLLER / AGENT) & NÄTVERKS-KILL-SWITCH (HMAC-SHA256 + ±60s / Nonce Replay-skydd)",
                Location = new Point(10, 8),
                Size = new Size(930, 20),
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };

            var lblMode = new Label { Text = "Läge:", Location = new Point(10, 35), Size = new Size(42, 22) };
            _cmbClusterMode = new ComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Location = new Point(54, 32),
                Size = new Size(125, 23)
            };
            _cmbClusterMode.Items.AddRange(new object[] { "Standalone", "Controller", "Agent" });
            _cmbClusterMode.SelectedItem = _policy.Settings.ClusterMode ?? "Standalone";
            if (_cmbClusterMode.SelectedIndex < 0) _cmbClusterMode.SelectedIndex = 0;

            var lblHost = new Label { Text = "Controller-IP:", Location = new Point(188, 35), Size = new Size(84, 22) };
            _txtClusterHost = new TextBox { Text = _policy.Settings.ClusterControllerHost ?? "127.0.0.1", Location = new Point(274, 32), Size = new Size(115, 23) };

            var lblPort = new Label { Text = "Port:", Location = new Point(396, 35), Size = new Size(34, 22) };
            _numClusterPort = new NumericUpDown
            {
                Minimum = 1024, Maximum = 65535,
                Value = Math.Max(1024, Math.Min(65535, _policy.Settings.ClusterPort > 0 ? _policy.Settings.ClusterPort : 19443)),
                Location = new Point(432, 32),
                Size = new Size(68, 23)
            };

            var lblSec = new Label { Text = "Nyckel:", Location = new Point(504, 35), Size = new Size(48, 22) };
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
            _btnShowSecret = new RetroButton { Text = "Visa", Location = new Point(667, 30), Size = new Size(44, 26) };
            _btnShowSecret.Click += (s, e) =>
            {
                if (!_clusterSecretVisible && !RequireAdminAuthIfEnabled("Visa klusternyckel", "cluster-secret"))
                    return;
                if (_clusterSecretVisible) _clusterSecretValue = _txtClusterSecret.Text;
                _clusterSecretVisible = !_clusterSecretVisible;
                RefreshClusterSecretBox();
                try { _audit.Append("cluster", _clusterSecretVisible ? "CLUSTER_SECRET_SHOWN" : "CLUSTER_SECRET_HIDDEN", "Klusternyckel", _clusterSecretVisible ? "Klusternyckeln visades i klartext." : "Klusternyckeln maskerades."); } catch { }
            };
            _btnCopySecret = new RetroButton { Text = "Kopiera", Location = new Point(713, 30), Size = new Size(60, 26) };
            _btnCopySecret.Click += (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Kopiera klusternyckel", "cluster-secret")) return;
                if (_clusterSecretVisible) _clusterSecretValue = _txtClusterSecret.Text;
                if (string.IsNullOrEmpty(_clusterSecretValue)) { SetStatusRight("Ingen klusternyckel att kopiera."); return; }
                try
                {
                    Clipboard.SetText(_clusterSecretValue);
                    SetStatusRight("Klusternyckeln kopierades till urklipp.");
                    try { _audit.Append("cluster", "CLUSTER_SECRET_COPIED", "Klusternyckel", "Klusternyckeln kopierades till urklipp."); } catch { }
                }
                catch (Exception ex) { SetStatusRight("Kunde inte kopiera klusternyckeln: " + ex.Message); }
            };

            var btnGenSec = new RetroButton { Text = "Ny nyckel", Location = new Point(775, 30), Size = new Size(76, 26) };
            btnGenSec.Click += (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Skapa ny klusternyckel", "cluster-secret")) return;
                SetClusterSecretBox(ClusterCrypto.GenerateSharedSecret());
            };

            var btnApplyCluster = new RetroButton
            {
                Text = "Verkställ",
                Location = new Point(853, 30),
                Size = new Size(93, 26),
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 8.6f, FontStyle.Bold)
            };
            btnApplyCluster.Click += (s, e) =>
            {
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Ändra klusterläge", "cluster-mode"))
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
                Text = "NÄTVERKS-KILL-SWITCH: Blockera all AI på hela nätverket",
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
                Text = "Släpp nätverkslåsning (Återställ alla noder)",
                Location = new Point(478, 64),
                Size = new Size(310, 30),
                BackColor = RetroColors.BadgeMint,
                ForeColor = RetroColors.TextDark,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };
            btnNetUnlock.Click += async (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Släpp nätverkslåsning", "killswitch-release")) return;
                if (_clusterManager.ActiveMode == "Controller" && _clusterManager.Controller != null)
                {
                    _clusterManager.Controller.BroadcastLockdown(false);
                    UpdateClusterUi();
                }
                await ToggleTotalLockdownAsync(false, true);
            };

            var btnRefreshNodes = new RetroButton { Text = "Uppdatera noder", Location = new Point(796, 64), Size = new Size(150, 30) };
            btnRefreshNodes.Click += (s, e) => UpdateClusterUi();

            var nodeGridHost = new Panel { Location = new Point(10, 102), Size = new Size(936, 124) };
            _gridClusterNodes = CreateRetroGrid();
            _gridClusterNodes.Columns.Add("Host", "Dator / Nod");
            _gridClusterNodes.Columns.Add("Ip", "IP-adress");
            _gridClusterNodes.Columns.Add("Status", "Status");
            _gridClusterNodes.Columns.Add("Lock", "AI-låsning");
            _gridClusterNodes.Columns.Add("Ai", "AI-proc");
            _gridClusterNodes.Columns.Add("Risk", "Högrisk");
            _gridClusterNodes.Columns.Add("Seen", "Senast sedd");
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
                Text = "3. ROUTER / DNS / AD GPO / AIR-GAP-EXPORT (Skyddar ALLA enheter på nätverket: mobil, Mac, Linux, IoT)",
                Location = new Point(10, 8),
                Size = new Size(930, 20),
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };

            var btnExportSuite = new RetroButton
            {
                Text = "Exportera hela nätverkspaketet (OPNsense/pfSense/AdGuard/Pi-hole/AD GPO)",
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
                    _txtNetExportStatus.Text = "KLAR: " + r.OutputFolder + " (" + r.GeneratedFiles.Count + " filer, " + r.DomainCount + " AI-domäner + CHECKSUMS.sha256)";
                    try { Process.Start("explorer.exe", r.OutputFolder); } catch { }
                }
                catch (Exception ex)
                {
                    _txtNetExportStatus.Text = "Exportfel: " + ex.Message;
                }
            };

            var btnAirGapCreate = new RetroButton
            {
                Text = "Skapa signerat Air-Gap-paket",
                Location = new Point(528, 34),
                Size = new Size(205, 30),
                BackColor = RetroColors.BadgeYellow
            };
            btnAirGapCreate.Click += (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Skapa signerat Air-Gap-paket", AdminGate.SignAirGap)) return;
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
                    _txtNetExportStatus.Text = "SIGNERAT AIR-GAP-PAKET SKAPAT: " + dir + " (rules-bundle.json + manifest.sha256 + bundle.sig.json)";
                    try { Process.Start("explorer.exe", dir); } catch { }
                }
                catch (Exception ex) { _txtNetExportStatus.Text = "Air-Gap exportfel: " + ex.Message; }
            };

            var btnAirGapVerify = new RetroButton
            {
                Text = "Verifiera Air-Gap-paket...",
                Location = new Point(740, 34),
                Size = new Size(206, 30)
            };
            btnAirGapVerify.Click += (s, e) =>
            {
                using (var fbd = new FolderBrowserDialog { Description = "Välj mapp med HashaGO Air-Gap-paket (bundle.sig.json)" })
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK)
                    {
                        var vr = NetworkPolicyExporter.VerifySignedOfflineBundle(fbd.SelectedPath, _policy.Settings.ClusterSharedSecret ?? "");
                        _txtNetExportStatus.Text = vr.Summary;
                        MessageBox.Show(vr.Summary, "Air-Gap Verifiering", MessageBoxButtons.OK, vr.Valid ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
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
                Text = "Redo att exportera OPNsense/pfSense XML, Unbound DNS, AdGuard Home, Pi-hole, Windows Server DNS/AD GPO, härdat SYSTEM-watchdog-skript och signerade Air-Gap-paket."
            };

            cardExport.Controls.AddRange(new Control[] { lblExpTitle, btnExportSuite, btnAirGapCreate, btnAirGapVerify, _txtNetExportStatus });

            // =========================================================================
            // CARD 4: HÄRDNING (ADMIN-PIN / TVÅMANSLÅS & EXTERN SIEM/SYSLOG RFC 5424)
            // =========================================================================
            var cardHard = new BevelPanel { Width = 960, Height = 165, Padding = new Padding(10), Margin = new Padding(0, 0, 0, 8) };
            var lblHardTitle = new Label
            {
                Text = "4. HÄRDNING: ADMIN-PIN / TVÅMANSLÅS (PBKDF2-SHA256) & EXTERN SIEM/SYSLOG-STRÖMNING (RFC 5424)",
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

            var btnSetPin = new RetroButton { Text = "Ställ in Admin-PIN / Tvåmanslås...", Location = new Point(480, 30), Size = new Size(235, 28) };
            btnSetPin.Click += (s, e) => ConfigureAdminPinDialog();

            var btnClearPin = new RetroButton { Text = "Inaktivera PIN-lås", Location = new Point(724, 30), Size = new Size(222, 28) };
            btnClearPin.Click += (s, e) =>
            {
                if (!_policy.Settings.AdminPinEnabled) return;
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Inaktivera Admin-PIN", AdminGate.ChangeSettings)) return;
                PinManager.ClearPins(_policy.Settings);
                _policy.Save();
                RefreshPinStatusLabel();
                _audit.Append("security", "ADMIN_PIN_CLEARED", AppMeta.Name, "Admin-PIN och tvåmanslås inaktiverat.");
            };

            // Syslog / SIEM row
            _chkSyslogEnabled = new CheckBox
            {
                Text = "Strömma loggar i realtid (RFC 5424 Syslog/SIEM)",
                Checked = _policy.Settings.SyslogEnabled,
                Location = new Point(10, 74),
                Size = new Size(315, 22)
            };
            var lblSyHost = new Label { Text = "SIEM-värd:", Location = new Point(330, 76), Size = new Size(68, 20) };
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

            var btnSaveSiem = new RetroButton { Text = "Spara SIEM", Location = new Point(752, 71), Size = new Size(92, 26), BackColor = RetroColors.TealActive, ForeColor = Color.White };
            btnSaveSiem.Click += (s, e) =>
            {
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Ändra SIEM/Syslog-inställningar", AdminGate.ChangeSettings))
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
                    ? ("SIEM-strömning AKTIV -> " + _policy.Settings.SyslogHost + ":" + _policy.Settings.SyslogPort + " (" + _policy.Settings.SyslogProtocol + ")")
                    : "SIEM-strömning avstängd (lokal hash-kedjad logg fortsätter som vanligt).";
            };

            var btnTestSiem = new RetroButton { Text = "Testa SIEM", Location = new Point(850, 71), Size = new Size(96, 26) };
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
                    ? ("SIEM-strömning AKTIV -> " + _policy.Settings.SyslogHost + ":" + _policy.Settings.SyslogPort + " (" + _policy.Settings.SyslogProtocol + ")")
                    : "SIEM-strömning avstängd (standard). Konfigurera extern Syslog-server (UDP/TCP 514) för manipulationssäker WORM-loggning.",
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
                _lblPinStatus.Text = "PIN-skydd: TVÅMANSLÅS (4-ögonprincipen) AKTIVT (PBKDF2-SHA256)";
                _lblPinStatus.ForeColor = RetroColors.TealActive;
            }
            else if (_policy.Settings.AdminPinEnabled)
            {
                _lblPinStatus.Text = "PIN-skydd: ADMIN-PIN AKTIVT (PBKDF2-SHA256, 100 000 varv)";
                _lblPinStatus.ForeColor = RetroColors.TealActive;
            }
            else
            {
                _lblPinStatus.Text = "PIN-skydd: Avstängt (friktionsfritt läge för privat bruk)";
                _lblPinStatus.ForeColor = RetroColors.TextMuted;
            }
        }

        private void ConfigureAdminPinDialog()
        {
            if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Ändra Admin-PIN / Tvåmanslås", AdminGate.ChangeSettings)) return;

            using (var dlg = new Form
            {
                Text = "Konfigurera Admin-PIN & Tvåmanslås",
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

                var l1 = new Label { Text = "Admin 1 PIN (minst 4 tecken):", Location = new Point(14, 18), Size = new Size(185, 22) };
                var t1 = new TextBox { Location = new Point(204, 15), Size = new Size(206, 23), PasswordChar = '*' };
                var chk4 = new CheckBox { Text = "Aktivera Tvåmanslås (4-ögonprincipen — kräver Admin 2)", Location = new Point(14, 54), Size = new Size(396, 22), Checked = _policy.Settings.FourEyesEnabled };
                var l2 = new Label { Text = "Admin 2 PIN (måste skilja sig):", Location = new Point(14, 88), Size = new Size(185, 22) };
                var t2 = new TextBox { Location = new Point(204, 85), Size = new Size(206, 23), PasswordChar = '*', Enabled = chk4.Checked };
                chk4.CheckedChanged += (s, e) => { t2.Enabled = chk4.Checked; };

                var lblNote = new Label
                {
                    Text = "Skyddar: avaktivera Total AI-låsning, ändra säkerhetspolicys och avsluta programmet.",
                    Location = new Point(14, 120),
                    Size = new Size(396, 30),
                    ForeColor = RetroColors.TextMuted
                };

                var btnOk = new RetroButton { Text = "Spara PIN", Location = new Point(226, 162), Size = new Size(90, 30), BackColor = RetroColors.TealActive, ForeColor = Color.White, DialogResult = DialogResult.OK };
                var btnCan = new RetroButton { Text = "Avbryt", Location = new Point(322, 162), Size = new Size(88, 30), DialogResult = DialogResult.Cancel };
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
                        _audit.Append("security", "ADMIN_PIN_SET", AppMeta.Name, chk4.Checked ? "Admin-PIN + Tvåmanslås aktiverat." : "Admin-PIN aktiverat.");
                        MessageBox.Show("Admin-PIN sparat med PBKDF2-SHA256 (100 000 iterationer).", "HashaGO NetShield", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(ex.Message, "Ogiltig PIN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            }
        }

        private async Task RunLanScanAsync()
        {
            if (_lanScanCts != null) { try { _lanScanCts.Cancel(); } catch { } }
            _lanScanCts = new CancellationTokenSource();
            _btnLanScan.Enabled = false;
            _btnLanScan.Text = "Skannar LAN...";
            _lblLanStatus.Text = "Skannar " + _txtLanSubnet.Text.Trim() + " (ARP + AI-portar + HTTP-fingeravtryck)...";
            _gridLanHosts.Rows.Clear();

            try
            {
                var res = await _lanScanner.ScanSubnetAsync(_txtLanSubnet.Text.Trim(), _lanScanCts.Token);
                if (!string.IsNullOrEmpty(res.Error))
                {
                    _lblLanStatus.Text = res.Error;
                    MessageBox.Show(res.Error, "LAN AI-skanner", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                foreach (var f in res.Findings)
                {
                    string aiPortsStr = f.OpenAiPorts.Count > 0 ? string.Join(", ", f.OpenAiPorts.Select(p => p.ToString()).ToArray()) : "-";
                    string svcStr = f.DetectedServices.Count > 0 ? string.Join("; ", f.DetectedServices.ToArray()) : f.Summary;
                    int idx = _gridLanHosts.Rows.Add(
                        f.IpAddress + (f.IsLocalHost ? " (Denna PC)" : ""),
                        string.IsNullOrEmpty(f.Hostname) ? "-" : f.Hostname,
                        string.IsNullOrEmpty(f.MacAddress) ? "-" : f.MacAddress,
                        aiPortsStr,
                        svcStr,
                        f.RiskLevel + " (" + f.RiskScore + ")");
                    if (f.RiskLevel == "Hög")
                        _gridLanHosts.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 220, 220);
                    else if (f.RiskLevel == "Medel")
                        _gridLanHosts.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 248, 210);
                }

                _lblLanStatus.Text = "Klar " + res.ScannedAt.ToString("HH:mm:ss") + " · Subnät " + res.SubnetCidr +
                    " · " + res.ActiveHosts + " aktiva enheter · " + res.AiHostsFound + " med AI-portar";
                _audit.Append("netshield", "LAN_SCAN", res.SubnetCidr,
                    "LAN-skanning klar: " + res.ActiveHosts + " aktiva enheter, " + res.AiHostsFound + " AI-servrar.");
            }
            catch (Exception ex)
            {
                _lblLanStatus.Text = "Skanningsfel: " + ex.Message;
            }
            finally
            {
                _btnLanScan.Enabled = true;
                _btnLanScan.Text = "Skanna lokalt nätverk (/24)";
            }
        }
    }
}
