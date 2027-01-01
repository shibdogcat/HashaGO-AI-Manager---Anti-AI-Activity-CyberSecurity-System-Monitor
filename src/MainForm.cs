using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public partial class MainForm : Form
    {
        private readonly string _baseDir;
        private readonly SignatureDb _sigs;
        private readonly PolicyEngine _policy;
        private readonly AuditLog _audit;
        private readonly ProcessGuard _procGuard;
        private readonly NetworkGuard _netGuard;
        private readonly ShadowAiScanner _shadowScanner;
        private readonly ModelScanner _modelScanner;
        private readonly McpAuditor _mcpAuditor;
        private readonly BehaviorRules _behaviorRules;
        private readonly PersistenceAuditor _persistAuditor;
        private readonly ThreatEngine _threatEngine;
        private readonly LockdownEnforcer _enforcer;

        private ScanReport _lastReport = new ScanReport { ScannedAt = DateTime.Now };
        private readonly Timer _pollTimer = new Timer();
        private readonly ScanScheduler _scheduler = new ScanScheduler();
        private readonly ThreatLogger _threatLogger = new ThreatLogger();
        private readonly AdminGate _adminGate = new AdminGate();
        private static readonly Font BannerFontBold = new Font("Segoe UI", 9f, FontStyle.Bold);
        private static readonly Font BannerFontRegular = new Font("Segoe UI", 9f, FontStyle.Regular);
        private bool _slowScanDone;
        private string _stickyStatus;
        private bool _exiting;
        private bool _loadWarningShown;
        private bool _auditVerifyBusy;
        private bool _integrityBusy;
        private AuditVerifyResult _lastVerify;
        private List<AuditEntry> _lastAuditEntries;
        private List<BehaviorAlert> _eventLogAlerts = new List<BehaviorAlert>();
        private readonly List<ModelScanFinding> _manualModels = new List<ModelScanFinding>();
        private RetroButton _btnAcceptPolicy;
        private string _activeTab = "Overview";

        private NotifyIcon _trayIcon;
        private ToolStripMenuItem _miTrayHud;
        private SysMonHudForm _sysMonHud;
        private RetroButton _btnHudToggle;
        private bool _allowClose = false;

        // Header & Banner controls
        private Label _lblSubtitle;
        private Label _lblPolicyBadge;
        private Label _lblFackBadge;
        private ToolTip _badgeTip = new ToolTip();
        private CheckBox _chkProcOnlyRisky;
        private BevelPanel _bannerPanel;
        private Label _lblBanner;
        private Label _lblStatusLeft;
        private Label _lblStatusRight;

        // Navigation
        private readonly Dictionary<string, RetroButton> _navButtons = new Dictionary<string, RetroButton>();
        private Panel _contentHost;
        private readonly Dictionary<string, Control> _pages = new Dictionary<string, Control>();

        // Overview controls
        private Label _lblCrtTitle;
        private TextBox _txtCrt;
        private MetricCard _cardPoster, _cardTrovardiga, _cardOkanda, _cardOsakra, _cardHogrisk, _cardFjarr;
        private RetroButton _btnLockdown;
        private ListBox _lstAlerts;

        // v2.1.1: clickable status boxes -> filtered list page
        private string _cardFilterKey;
        private Label _lblFilterBanner;
        private DataGridView _gridFilter;
        private bool _lockdownBusy;
        private readonly List<RetroButton> _lockdownButtons = new List<RetroButton>();

        // Grids & Page controls
        private DataGridView _gridProcs, _gridNet, _gridModels, _gridMcp, _gridShadow, _gridBehavior;
        private DataGridView _gridWinAi, _gridRemote, _gridPersist, _gridExtensions, _gridRules, _gridLog;
        private TextBox _txtSearchProcs, _txtBaselineInfo, _txtChangelog, _txtAbout, _txtExportStatus;
        private Label _lblLogVerify, _lblRulesHeader, _lblPolicyIntegrity, _lblNetSummary;
        private CheckBox _chkAutoBlock, _chkStartWin, _chkToastOsaker, _chkToastHigh, _chkTerminateLock;
        private CheckBox _chkBlockDoh, _chkBlockAiIps, _chkEventLogBehavior, _chkShowHud;
        private NumericUpDown _numPoll;

        public MainForm(string baseDir)
        {
            _baseDir = baseDir;
            Directory.CreateDirectory(_baseDir);

            _sigs = new SignatureDb();
            _sigs.LoadExternalToml(Path.Combine(_baseDir, "signatures.toml"));
            _policy = new PolicyEngine(_baseDir);
            _audit = new AuditLog(_baseDir);
            _threatLogger.EnablePersistence(_baseDir);
            _procGuard = new ProcessGuard(_sigs, _policy);
            _netGuard = new NetworkGuard(_sigs, _policy);
            _shadowScanner = new ShadowAiScanner();
            _modelScanner = new ModelScanner(_baseDir);
            _mcpAuditor = new McpAuditor(_baseDir);
            _behaviorRules = new BehaviorRules();
            _persistAuditor = new PersistenceAuditor();
            _threatEngine = new ThreatEngine(_baseDir);
            _enforcer = new LockdownEnforcer(_sigs, _policy, _procGuard, _audit);

            Text = AppMeta.Name + " v" + AppMeta.Version;
            Size = new Size(1220, 790);
            MinimumSize = new Size(1020, 680);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = RetroColors.Bg;
            ForeColor = RetroColors.TextDark;
            Font = new Font("Segoe UI", 9f);
            KeyPreview = true;
            KeyDown += MainForm_KeyDown;
            FormClosing += MainForm_FormClosing;

            InitNetShield();
            InitSiem();
            InitMcpGate();
            LoadIconsAndTray();
            BuildLayout();
            InitSysMonHud();
            SwitchTab("Overview");

            _audit.Append("system", "APP_START", AppMeta.Name, "Started v" + AppMeta.Version + " (Rules " + AppMeta.RulesVersion + ", Admin=" + LockdownEnforcer.IsElevated() + ")");

            _pollTimer.Interval = Math.Max(2, _policy.Settings.PollSecs) * 1000;
            _pollTimer.Tick += async (s, e) => await RunScanAsync(false);
            _pollTimer.Start();

            string warn = GetPolicyWarning();
            if (warn != null)
            {
                _audit.Append("policy", _policy.TamperDetected ? "POLICY_TAMPER" : "POLICY_LOAD_WARNING", "POLICY", warn.Replace("\n", " | "));
                _txtCrt.Text = "!! WARNING:   " + warn.Replace("\n", "\r\n!! WARNING:   ") + "\r\n" + _txtCrt.Text;
                ApplyPolicyWarningToStatus();
            }

            Shown += async (s, e) =>
            {
                var first = RunScanAsync(true);
                ProcessPendingRemoteOrder();
                ShowPolicyWarningOnce();
                await first;
            };
        }

        private void LoadIconsAndTray()
        {
            Icon appIcon = null;
            string icoPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "hashago-ai-manager.ico");
            if (!File.Exists(icoPath)) icoPath = Path.Combine(_baseDir, "hashago-ai-manager.ico");
            if (File.Exists(icoPath))
            {
                try { appIcon = new Icon(icoPath); } catch { }
            }
            if (appIcon != null) Icon = appIcon;

            var trayMenu = new ContextMenuStrip();
            trayMenu.Items.Add("Open HashaGO AI-Manager v" + AppMeta.Version, null, (s, e) => RestoreFromTray());
            _miTrayHud = new ToolStripMenuItem("Show/Hide System Monitor (HUD)", null, (s, e) => ToggleSysMonHud());
            trayMenu.Items.Add(_miTrayHud);
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add("Block All AI (Total Temporary Lockdown)", null, async (s, e) => await ToggleTotalLockdownAsync(true));
            trayMenu.Items.Add("End Total AI lockdown (Restore)", null, async (s, e) => await ToggleTotalLockdownAsync(false));
            trayMenu.Items.Add("Scan now", null, async (s, e) => await RunScanAsync(true));
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add("Exit", null, (s, e) => { if (!RequireAdminAuthIfEnabled("Exit HashaGO AI-Manager", AdminGate.ExitApp)) return; _allowClose = true; Close(); });

            _trayIcon = new NotifyIcon
            {
                Icon = appIcon ?? SystemIcons.Shield,
                Text = AppMeta.Name + " v" + AppMeta.Version,
                ContextMenuStrip = trayMenu,
                Visible = true
            };
            _trayIcon.DoubleClick += (s, e) => RestoreFromTray();
            _trayIcon.BalloonTipClicked += (s, e) => { RestoreFromTray(); if ((_trayIcon.BalloonTipTitle ?? "").IndexOf("MCP", StringComparison.OrdinalIgnoreCase) >= 0) OpenMcpGateTab(); };
        }

        private void RestoreFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (!_allowClose && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                _trayIcon.ShowBalloonTip(2500, AppMeta.Name + " v" + AppMeta.Version,
                    "Continues monitoring in the system tray (0% telemetry). Double-click the icon to open.", ToolTipIcon.Info);
                return;
            }
            // Other closure attempts (except Windows shutdown) also require permission.
            if (!_allowClose && (e.CloseReason == CloseReason.TaskManagerClosing || e.CloseReason == CloseReason.None)
                && !RequireAdminAuthIfEnabled("Exit HashaGO AI-Manager", AdminGate.ExitApp))
            {
                e.Cancel = true;
                return;
            }
            _exiting = true;
            _pollTimer.Stop();
            if (_mcpGate != null) { try { _mcpGate.Dispose(); } catch { } }
            SiemShutdown();
            if (_clusterManager != null) { try { _clusterManager.Dispose(); } catch { } }
            if (_sysMonHud != null) { try { _sysMonHud.Close(); _sysMonHud.Dispose(); } catch { } _sysMonHud = null; }
            if (_trayIcon != null) { _trayIcon.Visible = false; _trayIcon.Dispose(); }
            _audit.Append("system", "APP_EXIT", AppMeta.Name, "The program ended normally.");
        }

        private void MainForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyCode == Keys.F5)
            {
                e.Handled = true;
                var _ = RunScanAsync(true);
            }
            else if (e.KeyCode == Keys.Oem2 || (e.Control && e.KeyCode == Keys.F))
            {
                SwitchTab("Processes");
                if (_txtSearchProcs != null) _txtSearchProcs.Focus();
            }
        }

        private Image LoadLogoImage()
        {
            string[] candidates =
            {
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "hashago-ai-manager-logo.jpg"),
                Path.Combine(_baseDir, "hashago-ai-manager-logo.jpg")
            };
            foreach (var c in candidates)
            {
                if (File.Exists(c))
                {
                    try { using (var fs = File.OpenRead(c)) return Image.FromStream(fs); } catch { }
                }
            }
            return null;
        }

        private void BuildLayout()
        {
            // 1. HEADER BAR
            var header = new BevelPanel { Dock = DockStyle.Top, Height = 64, Padding = new Padding(10, 6, 10, 6) };

            var picSmall = new PictureBox
            {
                Location = new Point(10, 8),
                Size = new Size(46, 46),
                SizeMode = PictureBoxSizeMode.Zoom,
                BorderStyle = BorderStyle.FixedSingle,
                Image = LoadLogoImage(),
                BackColor = RetroColors.CrtBg
            };
            header.Controls.Add(picSmall);

            var lblTitle = new Label
            {
                Text = AppMeta.Name,
                Location = new Point(66, 5),
                AutoSize = true,
                Font = new Font("Segoe UI", 14.5f, FontStyle.Bold),
                ForeColor = RetroColors.TextDark
            };
            header.Controls.Add(lblTitle);

            var lblVerBadge = new Label
            {
                Text = "v" + AppMeta.Version,
                Location = new Point(lblTitle.Left + lblTitle.PreferredWidth + 8, 12),
                AutoSize = true,
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                Font = new Font("Consolas", 8.5f, FontStyle.Bold),
                Padding = new Padding(5, 2, 5, 2)
            };
            header.Controls.Add(lblVerBadge);

            var lblRulesBadge = new Label
            {
                Text = "Rules " + AppMeta.RulesVersion,
                Location = new Point(lblVerBadge.Left + lblVerBadge.PreferredWidth + 6, 12),
                AutoSize = true,
                BackColor = RetroColors.PanelBg,
                ForeColor = RetroColors.TextDark,
                Font = new Font("Consolas", 8f, FontStyle.Regular),
                Padding = new Padding(5, 2, 5, 2)
            };
            header.Controls.Add(lblRulesBadge);

            _lblSubtitle = new Label
            {
                Text = AppMeta.Edition,
                Location = new Point(68, Math.Max(38, lblTitle.Top + lblTitle.PreferredHeight - 2)),
                AutoSize = true,
                Font = new Font("Segoe UI", 9f),
                ForeColor = RetroColors.TextMuted,
                UseMnemonic = false
            };
            header.Controls.Add(_lblSubtitle);

            var rightFlow = new FlowLayoutPanel
            {
                Dock = DockStyle.Right,
                Width = 520,
                WrapContents = false,
                FlowDirection = FlowDirection.RightToLeft,
                Padding = new Padding(0, 10, 4, 0),
                BackColor = Color.Transparent
            };

            var btnRefresh = new RetroButton
            {
                Text = "Refresh",
                Size = new Size(88, 30),
                Font = new Font("Segoe UI", 9f),
                Margin = new Padding(6, 0, 0, 0)
            };
            btnRefresh.Click += async (s, e) => await RunScanAsync(true);

            _lblFackBadge = new Label
            {
                Text = "Scanning...",
                AutoSize = false,
                Size = new Size(140, 30),
                TextAlign = ContentAlignment.MiddleCenter,
                BackColor = RetroColors.BadgeMint,
                ForeColor = RetroColors.TextDark,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Margin = new Padding(6, 0, 0, 0),
                Cursor = Cursors.Hand
            };
            _lblFackBadge.Click += (s, e) => OnNeedsReviewClicked();
            _badgeTip.SetToolTip(_lblFackBadge, "Click to review items needing attention");

            _lblPolicyBadge = new Label
            {
                Text = "ALLOW ALL",
                AutoSize = false,
                Size = new Size(150, 30),
                TextAlign = ContentAlignment.MiddleCenter,
                BackColor = Color.White,
                ForeColor = RetroColors.TextDark,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Margin = new Padding(6, 0, 0, 0)
            };

            _btnHudToggle = new RetroButton
            {
                Text = _policy.Settings.ShowSysMonHud ? "HUD: ON" : "HUD: OFF",
                Size = new Size(96, 30),
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                BackColor = _policy.Settings.ShowSysMonHud ? RetroColors.BadgeMint : RetroColors.PanelBg,
                Margin = new Padding(6, 0, 0, 0)
            };
            _btnHudToggle.Click += (s, e) => ToggleSysMonHud();
            rightFlow.Controls.Add(btnRefresh);
            rightFlow.Controls.Add(_btnHudToggle);
            rightFlow.Controls.Add(_lblFackBadge);
            rightFlow.Controls.Add(_lblPolicyBadge);
            header.Controls.Add(rightFlow);

            // 2. POLICY / LOCKDOWN BANNER
            _bannerPanel = new BevelPanel { Dock = DockStyle.Top, Height = 34, Padding = new Padding(12, 6, 12, 6) };
            _lblBanner = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 9f),
                Text = "Default: allow all and monitor. 'Block all AI' temporarily blocks ALL AI, including allowlisted AI."
            };
            _bannerPanel.Controls.Add(_lblBanner);

            // 3. STATUS BAR
            var statusBar = new BevelPanel { Dock = DockStyle.Bottom, Height = 26, Inset = true, Padding = new Padding(8, 2, 8, 2) };
            _lblStatusLeft = new Label
            {
                Dock = DockStyle.Left,
                Width = 650,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 8.5f),
                Text = "Initializing protection engine v" + AppMeta.Version + "..."
            };
            _lblStatusRight = new Label
            {
                Dock = DockStyle.Right,
                Width = 500,
                TextAlign = ContentAlignment.MiddleRight,
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = RetroColors.TextMuted,
                Text = "v" + AppMeta.Version + " · Rules " + AppMeta.RulesVersion + " · 0% telemetry · / searches · F5 refreshes"
            };
            statusBar.Controls.Add(_lblStatusLeft);
            statusBar.Controls.Add(_lblStatusRight);

            // 4. MAIN BODY (SIDEBAR + CONTENT)
            var body = new Panel { Dock = DockStyle.Fill, BackColor = RetroColors.Bg, Padding = new Padding(6) };

            var sidebar = new BevelPanel { Dock = DockStyle.Left, Width = 184, Padding = new Padding(6), AutoScroll = true };
            string[] tabs =
            {
                "Overview", "Processes", "Network", "Network Shield", SiemTab, "Models & MCP", "Behavior (Sigma)",
                "Windows AI", "Remote access", "Persistence", "Baseline", "Rules",
                "Log (SIEM)", "Other devices", CleanerTab, "Settings", "Changelog", "About"
            };

            int y = 6;
            foreach (string t in tabs)
            {
                string tabName = t;
                var btn = new RetroButton
                {
                    Text = tabName,
                    Location = new Point(6, y),
                    Size = new Size(166, 25),
                    Font = new Font("Segoe UI", 8.7f),
                    TextAlign = ContentAlignment.MiddleLeft
                };
                btn.Click += (s, e) => SwitchTab(tabName);
                sidebar.Controls.Add(btn);
                _navButtons[tabName] = btn;
                y += 28;
            }

            _contentHost = new BevelPanel { Dock = DockStyle.Fill, Inset = true, Padding = new Padding(10), AutoScroll = true };

            body.Controls.Add(_contentHost);
            body.Controls.Add(new Panel { Dock = DockStyle.Left, Width = 6, BackColor = RetroColors.Bg });
            body.Controls.Add(sidebar);

            Controls.Add(body);
            Controls.Add(statusBar);
            Controls.Add(_bannerPanel);
            Controls.Add(header);

            // Build all pages
            _pages["Overview"] = BuildOverviewPage();
            _pages["Processes"] = BuildProcessesPage();
            _pages["Network"] = BuildNetworkPage();
            _pages["Network Shield"] = BuildNetShieldPage();
            _pages[SiemTab] = BuildSiemPage();
            _pages["Models & MCP"] = BuildModelsAndMcpPage();
            _pages["Behavior (Sigma)"] = BuildBehaviorPage();
            _pages["Windows AI"] = BuildWindowsAiPage();
            _pages["Remote access"] = BuildRemotePage();
            _pages["Persistence"] = BuildPersistencePage();
            _pages["Baseline"] = BuildBaselinePage();
            _pages["Rules"] = BuildRulesPage();
            _pages["Log (SIEM)"] = BuildLogPage();
            _pages["Other devices"] = BuildMultiDevicePage();
            _pages[CleanerTab] = BuildCleanerPage();
            _pages["Settings"] = BuildSettingsPage();
            _pages["Changelog"] = BuildChangelogPage();
            _pages["About"] = BuildAboutPage();
            _pages["Filter list"] = BuildFilterPage();

            foreach (var p in _pages.Values)
            {
                p.Dock = DockStyle.Fill;
                p.Visible = false;
                _contentHost.Controls.Add(p);
            }
        }

        private void SwitchTab(string tab)
        {
            _activeTab = tab;
            foreach (var kv in _navButtons)
            {
                kv.Value.IsActiveTab = kv.Key == tab;
                kv.Value.Invalidate();
            }
            foreach (var kv in _pages)
                kv.Value.Visible = kv.Key == tab;
            if (tab == SiemTab) SiemRefresh();
        }

        private Control BuildOverviewPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg, AutoScroll = true };

            // Hero card: Shiba logo + CRT terminal
            var hero = new BevelPanel { Dock = DockStyle.Top, Height = 206, Padding = new Padding(12) };
            var picHero = new PictureBox
            {
                Location = new Point(12, 12),
                Size = new Size(172, 172),
                SizeMode = PictureBoxSizeMode.Zoom,
                BorderStyle = BorderStyle.FixedSingle,
                Image = LoadLogoImage(),
                BackColor = RetroColors.CrtBg
            };
            hero.Controls.Add(picHero);

            _lblCrtTitle = new Label
            {
                Text = "SYS_INIT OK · v" + AppMeta.Version,
                Location = new Point(196, 12),
                AutoSize = true,
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
                ForeColor = RetroColors.TextDark
            };
            hero.Controls.Add(_lblCrtTitle);

            _txtCrt = new TextBox
            {
                Location = new Point(196, 40),
                Size = new Size(760, 152),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                ReadOnly = true,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = RetroColors.CrtBg,
                ForeColor = RetroColors.CrtGreen,
                Font = new Font("Consolas", 8.8f),
                Text = "Policy: Allow all\r\nInitializing defense in depth v" + AppMeta.Version + "..."
            };
            hero.Controls.Add(_txtCrt);

            // 6 Metric Cards
            var metricsPanel = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                Height = 92,
                ColumnCount = 6,
                RowCount = 1,
                Padding = new Padding(0, 8, 0, 8),
                BackColor = RetroColors.Bg
            };
            for (int i = 0; i < 6; i++)
                metricsPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 16.66f));

            _cardPoster = new MetricCard("Items") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardTrovardiga = new MetricCard("Trusted") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardOkanda = new MetricCard("Unknown") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardOsakra = new MetricCard("Unsafe") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardHogrisk = new MetricCard("High risk") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardFjarr = new MetricCard("Remote/Tunnel") { Dock = DockStyle.Fill, Margin = new Padding(0) };

            metricsPanel.Controls.Add(_cardPoster, 0, 0);
            metricsPanel.Controls.Add(_cardTrovardiga, 1, 0);
            metricsPanel.Controls.Add(_cardOkanda, 2, 0);
            metricsPanel.Controls.Add(_cardOsakra, 3, 0);
            metricsPanel.Controls.Add(_cardHogrisk, 4, 0);
            metricsPanel.Controls.Add(_cardFjarr, 5, 0);

            // v2.1.1: every status box is clickable and opens the exact list it counts.
            WireCard(_cardPoster, DashboardFilters.Poster);
            WireCard(_cardTrovardiga, DashboardFilters.Trovardiga);
            WireCard(_cardOkanda, DashboardFilters.Okanda);
            WireCard(_cardOsakra, DashboardFilters.Osakra);
            WireCard(_cardHogrisk, DashboardFilters.Hogrisk);
            WireCard(_cardFjarr, DashboardFilters.Fjarr);

            // Actions panel
            var actions = new BevelPanel { Dock = DockStyle.Top, Height = 122, Padding = new Padding(12) };
            actions.Controls.Add(new Label
            {
                Text = "Actions & Quick Checks",
                UseMnemonic = false,
                Location = new Point(12, 10),
                AutoSize = true,
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold)
            });
            actions.Controls.Add(new Label
            {
                Text = "'Block all AI' temporarily blocks ALL AI, including allowlisted AI. 'Restore' brings back your saved rules.",
                UseMnemonic = false,
                Location = new Point(12, 34),
                AutoSize = true,
                ForeColor = RetroColors.TextMuted
            });

            _btnLockdown = new RetroButton
            {
                Text = "Block all AI",
                Location = new Point(12, 66),
                Size = new Size(160, 36),
                BackColor = RetroColors.BtnBlush,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
            };
            _btnLockdown.Click += async (s, e) => await ToggleTotalLockdownAsync(!_policy.TotalLockdownActive);

            var btnRestore = new RetroButton
            {
                Text = "Restore",
                Location = new Point(180, 66),
                Size = new Size(100, 36)
            };
            btnRestore.Click += async (s, e) => await ToggleTotalLockdownAsync(false);

            var btnNetLock = new RetroButton
            {
                Text = "Network Lock (Admin)",
                Location = new Point(288, 66),
                Size = new Size(200, 36)
            };
            btnNetLock.Click += async (s, e) =>
            {
                string extra = _policy.Settings.BlockPublicDohOnLockdown ? " --block-doh" : "";
                bool ok = await Task.Run(() => LockdownEnforcer.RunElevatedSelf("--elevated-action block-all" + extra));
                _audit.Append("firewall", "ADMIN_NET_LOCK", "FIREWALL+HOSTS+DOT", ok ? "Network lock (Firewall + DoT 853 + Hosts) enabled." : "UAC was cancelled or failed.");
                await RunScanAsync(true);
            };

            var btnExport = new RetroButton
            {
                Text = "Export for other devices",
                Location = new Point(496, 66),
                Size = new Size(210, 36)
            };
            btnExport.Click += (s, e) => RunMultiDeviceExport();

            var btnIntegrity = new RetroButton
            {
                Text = "Verify integrity",
                Location = new Point(714, 66),
                Size = new Size(160, 36)
            };
            btnIntegrity.Click += (s, e) => RunSelfIntegrityPopup();

            actions.Controls.Add(_btnLockdown);
            actions.Controls.Add(btnRestore);
            actions.Controls.Add(btnNetLock);
            actions.Controls.Add(btnExport);
            actions.Controls.Add(btnIntegrity);

            // Live Threat Alerts (with MITRE ATLAS & OWASP tags)
            var alertsBox = new BevelPanel { Dock = DockStyle.Fill, Padding = new Padding(12) };
            _lstAlerts = new ListBox
            {
                Dock = DockStyle.Fill,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.8f),
                BackColor = Color.FromArgb(250, 250, 248)
            };
            var lblAlertsHdr = new Label
            {
                Text = "Alerts & Defense-in-Depth Warnings (MITRE ATLAS · OWASP LLM/Agentic/MCP)",
                Dock = DockStyle.Top,
                Height = 26,
                UseMnemonic = false,
                Font = new Font("Segoe UI", 10f, FontStyle.Bold)
            };
            alertsBox.Controls.Add(_lstAlerts);
            alertsBox.Controls.Add(lblAlertsHdr);

            root.Controls.Add(alertsBox);
            root.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 8, BackColor = RetroColors.Bg });
            root.Controls.Add(actions);
            root.Controls.Add(metricsPanel);
            root.Controls.Add(hero);
            return root;
        }

        private Control BuildProcessesPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(8, 6, 8, 6) };

            bar.Controls.Add(new Label { Text = "Search:", Location = new Point(8, 12), AutoSize = true });
            _txtSearchProcs = new TextBox { Location = new Point(68, 9), Width = 200 };
            _txtSearchProcs.TextChanged += (s, e) => PopulateProcessGrid();
            bar.Controls.Add(_txtSearchProcs);

            int bx = 278;
            Action<string, int, EventHandler> addBtn = (text, w, h) =>
            {
                var b = new RetroButton { Text = text, Location = new Point(bx, 7), Size = new Size(w, 28) };
                b.Click += h;
                bar.Controls.Add(b);
                bx += w + 6;
            };
            addBtn("Allow", 90, async (s, e) => await ActOnSelectedProcess("allow"));
            addBtn("Block", 88, async (s, e) => await ActOnSelectedProcess("block"));
            addBtn("Pause", 74, async (s, e) => await ActOnSelectedProcess("suspend"));
            addBtn("Resume", 92, async (s, e) => await ActOnSelectedProcess("resume"));
            addBtn("Kill PID", 98, async (s, e) => await ActOnSelectedProcess("kill"));
            _chkProcOnlyRisky = new CheckBox { Text = "High risk / Unsafe only", Location = new Point(bx + 8, 11), AutoSize = true, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold) };
            _chkProcOnlyRisky.CheckedChanged += (s, e) => PopulateProcessGrid();
            bar.Controls.Add(_chkProcOnlyRisky);

            _gridProcs = CreateRetroGrid();
            _gridProcs.Columns.Add("Pid", "PID");
            _gridProcs.Columns.Add("Name", "Process");
            _gridProcs.Columns.Add("Category", "Category");
            _gridProcs.Columns.Add("Signed", "Publisher");
            _gridProcs.Columns.Add("Risk", "Risk");
            _gridProcs.Columns.Add("Policy", "Policy");
            _gridProcs.Columns.Add("Parent", "Parent");
            _gridProcs.Columns.Add("Sha256", "SHA-256");

            root.Controls.Add(_gridProcs);
            root.Controls.Add(bar);
            return root;
        }

        private async Task ActOnSelectedProcess(string action)
        {
            if (_gridProcs.SelectedRows.Count == 0) return;
            var pf = _gridProcs.SelectedRows[0].Tag as ProcessFinding;
            if (pf == null) return;
            if (pf.IsSelfProtected && (action == "block" || action == "suspend" || action == "kill"))
            {
                MessageBox.Show("The process is system protected and cannot be blocked.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (action == "allow" || action == "block")
            {
                if (!EnsurePolicyWritable(true)) return;
                if (!RequireAdminAuthIfEnabled((action == "allow" ? "Allow " : "Block ") + pf.Name, AdminGate.EditRule)) return;
            }
            else if (action == "resume")
            {
                if (!RequireAdminAuthIfEnabled("Resume paused process", AdminGate.ResumeProcess)) return;
            }

            if (action == "allow")
            {
                _policy.SetAllow(pf.Id, "trovardig", pf.Sha256);
                _audit.Append("policy", "ALLOWLIST", pf.Name, "Allowed in overrides.json (ID: " + pf.Id + ", SHA-256: " + (pf.Sha256 ?? "-") + ")");
            }
            else if (action == "block")
            {
                _policy.SetBlock(pf.Id);
                if (NativeProcessOps.SuspendProcess(pf.Pid)) _procGuard.SuspendedPids.Add(pf.Pid);
                _audit.Append("policy", "BLOCK", pf.Name, "Blocked & Paused (PID " + pf.Pid + ")");
            }
            else if (action == "suspend")
            {
                if (NativeProcessOps.SuspendProcess(pf.Pid)) _procGuard.SuspendedPids.Add(pf.Pid);
                _audit.Append("process", "SUSPEND", pf.Name, "Paused manually (PID " + pf.Pid + ")");
            }
            else if (action == "resume")
            {
                NativeProcessOps.ResumeProcess(pf.Pid);
                _procGuard.SuspendedPids.Remove(pf.Pid);
                _audit.Append("process", "RESUME", pf.Name, "Resumed manually (PID " + pf.Pid + ")");
            }
            else if (action == "kill")
            {
                if (MessageBox.Show("Terminate process " + pf.Name + " (PID " + pf.Pid + ")?", "Confirm", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    try { Process.GetProcessById(pf.Pid).Kill(); _audit.Append("process", "KILL", pf.Name, "Terminated (PID " + pf.Pid + ")"); } catch { }
                }
            }
            await RunScanAsync(true);
        }

        private Control BuildNetworkPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 54, Padding = new Padding(8, 6, 8, 6) };

            _lblNetSummary = new Label
            {
                Location = new Point(8, 5),
                Size = new Size(500, 44),
                TextAlign = ContentAlignment.MiddleLeft,
                UseMnemonic = false,
                Text = "IPv4/IPv6 TCP & UDP · LAN exposure · tunnels · DoH/DoT"
            };
            bar.Controls.Add(_lblNetSummary);

            var btnFwOn = new RetroButton { Text = "Network Lock + DoT (Admin)", Location = new Point(516, 10), Size = new Size(240, 30), BackColor = RetroColors.BtnBlush };
            btnFwOn.Click += async (s, e) =>
            {
                string extra = _policy.Settings.BlockPublicDohOnLockdown ? " --block-doh" : "";
                await Task.Run(() => LockdownEnforcer.RunElevatedSelf("--elevated-action block-all" + extra));
                await RunScanAsync(true);
            };
            var btnFwOff = new RetroButton { Text = "Remove Network Lock", Location = new Point(764, 10), Size = new Size(196, 30) };
            btnFwOff.Click += async (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Remove Network Lock", AdminGate.RemoveNetLock)) return;
                bool ok = await Task.Run(() => LockdownEnforcer.RunElevatedSelf("--elevated-action unblock-all"));
                _audit.Append("firewall", "ADMIN_NET_UNLOCK", "FIREWALL+HOSTS+DOT", ok ? "Network lock removed." : "UAC was cancelled or failed.");
                await RunScanAsync(true);
            };
            bar.Controls.Add(btnFwOn);
            bar.Controls.Add(btnFwOff);

            _gridNet = CreateRetroGrid();
            _gridNet.Columns.Add("Proto", "Protocol");
            _gridNet.Columns.Add("Pid", "PID");
            _gridNet.Columns.Add("Proc", "Process");
            _gridNet.Columns.Add("Local", "Local");
            _gridNet.Columns.Add("Remote", "Remote");
            _gridNet.Columns.Add("State", "Status");
            _gridNet.Columns.Add("Label", "Assessment");
            _gridNet.Columns.Add("Tags", "Tags");
            _gridNet.Columns.Add("Policy", "Policy");

            root.Controls.Add(_gridNet);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildModelsAndMcpPage()
        {
            var tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9f) };

            // Sub-tab 1: Static Model Scanner & Quarantine
            var tpModels = new TabPage("Models && quarantine") { BackColor = RetroColors.Bg };
            var barM = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnScanFile = new RetroButton { Text = "Scan model file...", Location = new Point(8, 8), Size = new Size(180, 28) };
            btnScanFile.Click += (s, e) =>
            {
                using (var ofd = new OpenFileDialog
                {
                    Title = "Select an AI model file for static inspection (never executed)",
                    Filter = "AI models|*.pkl;*.pickle;*.pt;*.pth;*.ckpt;*.bin;*.gguf;*.safetensors;*.onnx;*.h5;*.keras|All files|*.*"
                })
                {
                    if (ofd.ShowDialog() == DialogResult.OK)
                    {
                        var f = _modelScanner.InspectFile(ofd.FileName);
                        _lastReport.Models.RemoveAll(x => x.FilePath.Equals(f.FilePath, StringComparison.OrdinalIgnoreCase));
                        _lastReport.Models.Insert(0, f);
                        lock (_manualModels)
                        {
                            _manualModels.RemoveAll(x => string.Equals(x.FilePath, f.FilePath, StringComparison.OrdinalIgnoreCase));
                            _manualModels.Add(f);
                        }
                        try { _threatLogger.LogNew(_lastReport, _audit); } catch { }
                        PopulateModelsGrid();
                        _audit.Append("model", "MANUAL_MODEL_SCAN", f.FileName, f.Format + " | Risk=" + f.RiskScore + " | " + f.Details);
                        MessageBox.Show("File: " + f.FileName + "\nFormat: " + f.Format + "\nRisk: " + f.RiskLevel.ToUpperInvariant() + " (" + f.RiskScore + ")\nMITRE/OWASP: " + f.MitreAtlas + " / " + f.OwaspTag + "\n\n" + f.Details,
                            "Static Model Scanner (0% execution)", MessageBoxButtons.OK, f.RiskScore >= 70 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                    }
                }
            };
            var btnQuarantine = new RetroButton { Text = "Quarantine selected", Location = new Point(196, 8), Size = new Size(190, 28), BackColor = RetroColors.BtnBlush };
            btnQuarantine.Click += async (s, e) =>
            {
                if (_gridModels.SelectedRows.Count == 0) return;
                var mf = _gridModels.SelectedRows[0].Tag as ModelScanFinding;
                if (mf == null || !File.Exists(mf.FilePath)) return;
                if (MessageBox.Show("Move '" + mf.FileName + "' to safe quarantine (can be restored)?\n\n" + mf.FilePath,
                    "Confirm Quarantine", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                {
                    try
                    {
                        var rec = _modelScanner.QuarantineFile(mf.FilePath, mf.Details, _audit);
                        MessageBox.Show("The file was moved to quarantine:\n" + rec.QuarantinedPath + "\nSHA-256: " + rec.Sha256, "Quarantine done", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        await RunScanAsync(true);
                    }
                    catch (Exception ex) { MessageBox.Show("Couldn't move to quarantine: " + ex.Message, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error); }
                }
            };
            var btnRestoreQ = new RetroButton { Text = "View / restore quarantine", Location = new Point(394, 8), Size = new Size(230, 28) };
            btnRestoreQ.Click += async (s, e) =>
            {
                var qList = _modelScanner.ListQuarantined();
                if (qList.Count == 0)
                {
                    MessageBox.Show("The quarantine is empty.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                var latest = qList[qList.Count - 1];
                if (MessageBox.Show("Quarantine contains " + qList.Count + " file(s).\nLatest: " + latest.FileName + "\nOrigin: " + latest.OriginalPath + "\nSHA-256: " + latest.Sha256 + "\n\nDo you want to restore the latest file?",
                    "Quarantine management", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    if (!RequireAdminAuthIfEnabled("Restore file from quarantine", AdminGate.RestoreQuarantine)) return;
                    bool ok = _modelScanner.RestoreQuarantinedFile(latest.Id, _audit);
                    MessageBox.Show(ok ? "The file was restored." : "Failed to restore file (target file may already exist).", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    await RunScanAsync(true);
                }
            };
            barM.Controls.Add(btnScanFile);
            barM.Controls.Add(btnQuarantine);
            barM.Controls.Add(btnRestoreQ);

            _gridModels = CreateRetroGrid();
            _gridModels.Columns.Add("Name", "Model file");
            _gridModels.Columns.Add("Fmt", "Format");
            _gridModels.Columns.Add("Risk", "Risk");
            _gridModels.Columns.Add("Tags", "Tags");
            _gridModels.Columns.Add("Details", "Analysis");
            _gridModels.Columns.Add("Path", "Path");
            tpModels.Controls.Add(_gridModels);
            tpModels.Controls.Add(barM);

            // Sub-tab 2: MCP & Agent Auditor with Rug-Pull Pinning
            var tpMcp = new TabPage("MCP && agents") { BackColor = RetroColors.Bg };
            var barMcp = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnPinMcp = new RetroButton { Text = "Approve & pin MCP (SHA-256)", Location = new Point(8, 8), Size = new Size(260, 28) };
            btnPinMcp.Click += async (s, e) =>
            {
                if (_gridMcp.SelectedRows.Count == 0) return;
                var mf = _gridMcp.SelectedRows[0].Tag as McpAuditFinding;
                if (mf == null) return;
                if (!RequireAdminAuthIfEnabled("Approve and pin MCP server", AdminGate.PinMcp)) return;
                _mcpAuditor.ApprovePin(mf, _audit);
                MessageBox.Show("The MCP server '" + mf.ServerName + "' is now SHA-256 pinned in mcp-pins.json.\nIf the file is modified afterwards, a CRITICAL Rug-Pull alert is triggered.",
                    "MCP pinning saved", MessageBoxButtons.OK, MessageBoxIcon.Information);
                await RunScanAsync(true);
            };
            var lblMcpHint = new Label { Text = "100% static analysis — no MCP servers are ever started during scanning.", Location = new Point(280, 13), AutoSize = true, ForeColor = RetroColors.TextMuted };
            barMcp.Controls.Add(btnPinMcp);
            barMcp.Controls.Add(lblMcpHint);

            _gridMcp = CreateRetroGrid();
            _gridMcp.Columns.Add("Srv", "Server / file");
            _gridMcp.Columns.Add("Pin", "Pin status");
            _gridMcp.Columns.Add("Risk", "Risk");
            _gridMcp.Columns.Add("Tags", "Tags");
            _gridMcp.Columns.Add("Cmd", "Command");
            _gridMcp.Columns.Add("Details", "Findings");
            _gridMcp.Columns.Add("Path", "Config file");
            tpMcp.Controls.Add(_gridMcp);
            tpMcp.Controls.Add(barMcp);

            // Sub-tab 3: Shadow-AI & Masked API Keys
            var tpShadow = new TabPage("Shadow AI && API keys") { BackColor = RetroColors.Bg };
            _gridShadow = CreateRetroGrid();
            _gridShadow.Columns.Add("Kind", "Type");
            _gridShadow.Columns.Add("Title", "Findings");
            _gridShadow.Columns.Add("Risk", "Risk");
            _gridShadow.Columns.Add("Location", "Location");
            _gridShadow.Columns.Add("Details", "Details (masked)");
            tpShadow.Controls.Add(_gridShadow);

            _modelsMcpTabs = tabs;
            tabs.TabPages.Add(BuildMcpGateTabPage());
            tabs.TabPages.Add(tpModels);
            tabs.TabPages.Add(tpMcp);
            tabs.TabPages.Add(tpShadow);
            return tabs;
        }

        private Control BuildBehaviorPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var info = new BevelPanel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(10, 10, 10, 6) };
            info.Controls.Add(new Label
            {
                Dock = DockStyle.Fill,
                Text = "Sigma-inspired behavior rules: AI launching PowerShell/cmd/mshta/curl, encoded commands (-enc), renamed system binaries (PE OriginalFilename) as well as optional Security (4688) / Sysmon (Event ID 1)."
            });

            _gridBehavior = CreateRetroGrid();
            _gridBehavior.Columns.Add("Rule", "Rule ID");
            _gridBehavior.Columns.Add("Name", "Behavior rule");
            _gridBehavior.Columns.Add("Risk", "Risk");
            _gridBehavior.Columns.Add("Tags", "Tags");
            _gridBehavior.Columns.Add("Proc", "Process (PID)");
            _gridBehavior.Columns.Add("Parent", "Parent");
            _gridBehavior.Columns.Add("Details", "Details");

            root.Controls.Add(_gridBehavior);
            root.Controls.Add(info);
            return root;
        }

        private Control BuildWindowsAiPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            _gridWinAi = CreateRetroGrid();
            _gridWinAi.Columns.Add("Comp", "Component");
            _gridWinAi.Columns.Add("Status", "Status");
            _gridWinAi.Columns.Add("Risk", "Risk");
            _gridWinAi.Columns.Add("Path", "Path");
            root.Controls.Add(_gridWinAi);
            return root;
        }

        private Control BuildRemotePage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            _gridRemote = CreateRetroGrid();
            _gridRemote.Columns.Add("Type", "Type");
            _gridRemote.Columns.Add("Name", "Resource");
            _gridRemote.Columns.Add("Risk", "Risk");
            _gridRemote.Columns.Add("Details", "Details");
            root.Controls.Add(_gridRemote);
            return root;
        }

        private Control BuildPersistencePage()
        {
            var tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9f) };

            var tpDeep = new TabPage("Deep persistence") { BackColor = RetroColors.Bg };
            _gridPersist = CreateRetroGrid();
            _gridPersist.Columns.Add("Source", "Source");
            _gridPersist.Columns.Add("Name", "Name");
            _gridPersist.Columns.Add("Risk", "Risk");
            _gridPersist.Columns.Add("New", "New");
            _gridPersist.Columns.Add("Tags", "Tags");
            _gridPersist.Columns.Add("Why", "Assessment");
            _gridPersist.Columns.Add("Cmd", "Target");
            tpDeep.Controls.Add(_gridPersist);

            var tpExt = new TabPage("Browser extensions") { BackColor = RetroColors.Bg };
            _gridExtensions = CreateRetroGrid();
            _gridExtensions.Columns.Add("Browser", "Browser");
            _gridExtensions.Columns.Add("Profile", "Profile");
            _gridExtensions.Columns.Add("Name", "Extension");
            _gridExtensions.Columns.Add("Ai", "AI related");
            _gridExtensions.Columns.Add("Risk", "Risk");
            _gridExtensions.Columns.Add("Perms", "Risky permissions");
            _gridExtensions.Columns.Add("Tags", "Tags");
            tpExt.Controls.Add(_gridExtensions);

            tabs.TabPages.Add(tpDeep);
            tabs.TabPages.Add(tpExt);
            return tabs;
        }

        private Control BuildBaselinePage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnSave = new RetroButton { Text = "Save new baseline now", Location = new Point(8, 8), Size = new Size(220, 28) };
            btnSave.Click += async (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Save new system baseline", AdminGate.SaveBaseline)) return;
                if (!_slowScanDone) { MessageBox.Show("Wait for the first full scan to complete.", AppMeta.Name); return; }
                _threatEngine.SaveBaseline(_lastReport, _audit, _persistAuditor);
                await RunScanAsync(true);
                MessageBox.Show("New system baseline saved!", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            };
            bar.Controls.Add(btnSave);

            _txtBaselineInfo = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.5f),
                BackColor = Color.White
            };

            root.Controls.Add(_txtBaselineInfo);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildRulesPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 54, Padding = new Padding(8, 6, 8, 6) };
            _lblRulesHeader = new Label { Location = new Point(8, 6), AutoSize = true, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), Text = "Saved rules (overrides.json)" };
            _lblPolicyIntegrity = new Label { Location = new Point(8, 28), AutoSize = true, ForeColor = RetroColors.TextMuted, Text = "" };
            var btnDel = new RetroButton { Text = "Delete selected rule", Location = new Point(560, 12), Size = new Size(190, 28) };
            btnDel.Click += async (s, e) =>
            {
                if (_gridRules.SelectedRows.Count == 0) return;
                string id = _gridRules.SelectedRows[0].Cells[0].Value as string;
                if (!string.IsNullOrEmpty(id))
                {
                    if (!EnsurePolicyWritable(true)) return;
                    if (!RequireAdminAuthIfEnabled("Delete rule", AdminGate.DeleteRule)) return;
                    _policy.RemoveRule(id);
                    _audit.Append("policy", "REMOVE_OVERRIDE", id, "Rule removed.");
                    await RunScanAsync(true);
                }
            };
            bar.Controls.Add(_lblRulesHeader);
            bar.Controls.Add(_lblPolicyIntegrity);
            bar.Controls.Add(btnDel);
            _btnAcceptPolicy = new RetroButton { Text = "Accept changed policy", Location = new Point(758, 12), Size = new Size(200, 28), BackColor = RetroColors.BadgeYellow, Visible = _policy.TamperDetected };
            _btnAcceptPolicy.Click += async (s, e) =>
            {
                if (!_policy.TamperDetected || !EnsurePolicyWritable(true) || !EnsurePolicyWritable(false)) return;
                if (MessageBox.Show("The policy files have been modified outside of the program.\n\nHave you reviewed the rules and want to approve current content?", "Accept changed policy", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                if (!RequireAdminAuthIfEnabled("Accept changed policy", AdminGate.ChangeSettings)) return;
                _policy.AcceptCurrentState();
                _audit.Append("policy", "POLICY_TAMPER_ACCEPTED", "POLICY", "User accepted current policy content.");
                _btnAcceptPolicy.Visible = false;
                await RunScanAsync(true);
            };
            bar.Controls.Add(_btnAcceptPolicy);

            _gridRules = CreateRetroGrid();
            _gridRules.Columns.Add("Id", "Rule ID");
            _gridRules.Columns.Add("Saved", "Saved rule");
            _gridRules.Columns.Add("Effective", "Effective status");

            root.Controls.Add(_gridRules);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildLogPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };

            var btnVerify = new RetroButton { Text = "Verify SHA-256 chain", Location = new Point(8, 8), Size = new Size(200, 28) };
            btnVerify.Click += (s, e) => UpdateAuditView(true);

            var btnCsv = new RetroButton { Text = "Export CSV", Location = new Point(216, 8), Size = new Size(116, 28) };
            btnCsv.Click += (s, e) =>
            {
                using (var sfd = new SaveFileDialog { Filter = "CSV|*.csv", FileName = "hashago-ai-siem-log.csv" })
                    if (sfd.ShowDialog() == DialogResult.OK) { _audit.ExportCsv(sfd.FileName); MessageBox.Show("Exported to " + sfd.FileName); }
            };

            var btnJson = new RetroButton { Text = "Export JSON", Location = new Point(340, 8), Size = new Size(126, 28) };
            btnJson.Click += (s, e) =>
            {
                using (var sfd = new SaveFileDialog { Filter = "JSON|*.json", FileName = "hashago-ai-siem-log.json" })
                    if (sfd.ShowDialog() == DialogResult.OK) { _audit.ExportJson(sfd.FileName); MessageBox.Show("Exported to " + sfd.FileName); }
            };

            _lblLogVerify = new Label { Location = new Point(478, 13), AutoSize = true, Font = new Font("Segoe UI", 9f, FontStyle.Bold) };
            bar.Controls.Add(btnVerify);
            bar.Controls.Add(btnCsv);
            bar.Controls.Add(btnJson);
            bar.Controls.Add(_lblLogVerify);

            _gridLog = CreateRetroGrid();
            _gridLog.Columns.Add("Seq", "#");
            _gridLog.Columns.Add("Time", "Time (local)");
            _gridLog.Columns.Add("Kind", "Category");
            _gridLog.Columns.Add("Action", "Action");
            _gridLog.Columns.Add("Target", "Target");
            _gridLog.Columns.Add("Details", "Details");
            _gridLog.Columns.Add("Hash", "SHA-256");

            root.Controls.Add(_gridLog);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildMultiDevicePage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var top = new BevelPanel { Dock = DockStyle.Top, Height = 100, Padding = new Padding(12) };
            top.Controls.Add(new Label
            {
                Text = "Protect other devices (Android · Router/DNS · Linux · Windows)",
                Location = new Point(12, 10),
                AutoSize = true,
                Font = new Font("Segoe UI", 11f, FontStyle.Bold)
            });
            top.Controls.Add(new Label
            {
                Text = "Exports ready-made, 100% local blocklists and firewall scripts with SHA-256 checksums to the Desktop.",
                Location = new Point(12, 36),
                AutoSize = true,
                ForeColor = RetroColors.TextMuted
            });
            var btnExp = new RetroButton
            {
                Text = "Export all to Desktop now",
                Location = new Point(12, 62),
                Size = new Size(250, 28),
                BackColor = RetroColors.BadgeMint,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };
            btnExp.Click += (s, e) => RunMultiDeviceExport();
            top.Controls.Add(btnExp);

            _txtExportStatus = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.2f),
                BackColor = Color.White,
                Text =
@"THE EXPORT PACKAGE CONTAINS 11 VERIFIED FILES:
  1. hosts-ai-blocklist.txt            — Windows / macOS / Linux / Android NetGuard
  2. adguard-home-rules.txt            — AdGuard Home (||domain^)
  3. pihole-domains.txt                — Pi-hole Exact Deny
  4. dnsmasq-ai-block.conf             — OpenWrt / dnsmasq
  5. unbound-ai-block.conf             — OPNsense / pfSense / Unbound
  6. rpz-ai-block.zone                 — BIND9 / DNS Response Policy Zone (RPZ)
  7. technitium-blocklist.txt          — Technitium DNS Server
  8. linux-nftables-ai-block.sh        — Linux nftables (with --undo)
  9. windows-firewall-ai-lockdown.ps1  — Windows Firewall + DoT 853 + optional -BlockDoh (with -Undo)
 10. GUIDE-OTHER-DEVICES.txt           — Step-by-step guide (incl. Android RethinkDNS & NetGuard)
 11. CHECKSUMS.sha256                  — SHA-256 checksums for all exported files

Click 'Export all to Desktop now' to create a time-stamped export folder.".Replace("\r\n", "\n").Replace("\n", "\r\n")
            };

            root.Controls.Add(_txtExportStatus);
            root.Controls.Add(top);
            return root;
        }

        private void RunMultiDeviceExport()
        {
            try
            {
                var res = MultiDeviceExporter.ExportAll(_sigs, null, _audit);
                string msg = "EXPORT DONE (" + res.GeneratedFiles.Count + " files + CHECKSUMS.sha256)\r\n" +
                             "Folder: " + res.OutputFolder + "\r\n" +
                             "AI domains: " + res.DomainCount + " st\r\n\r\n" +
                             "Files:\r\n  • " + string.Join("\r\n  • ", res.GeneratedFiles) + "\r\n  • CHECKSUMS.sha256";
                if (_txtExportStatus != null) _txtExportStatus.Text = msg;
                MessageBox.Show("Exported " + res.GeneratedFiles.Count + " files + CHECKSUMS.sha256 to:\n" + res.OutputFolder,
                    "Export for other devices ready", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Export failed: " + ex.Message, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private Control BuildSettingsPage()
        {
            var root = new BevelPanel { Padding = new Padding(16), AutoScroll = true };
            int y = 14;
            root.Controls.Add(new Label { Text = "Settings & Protection Level (v" + AppMeta.Version + ")", Location = new Point(16, y), AutoSize = true, Font = new Font("Segoe UI", 11.5f, FontStyle.Bold) });
            y += 34;

            _chkAutoBlock = new CheckBox { Text = "Auto-block AI processes classified as 'unsafe'", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.AutoBlockOsaker };
            y += 28;
            _chkTerminateLock = new CheckBox { Text = "Kill AI processes on Total AI lockdown instead of Suspend", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.TerminateOnLockdown };
            y += 28;
            _chkBlockDoh = new CheckBox { Text = "Block known public DoH resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9, etc. on 443) during Total AI lockdown", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.BlockPublicDohOnLockdown };
            y += 28;
            _chkBlockAiIps = new CheckBox { Text = "Block resolved IP addresses of major AI domains in Windows Firewall during Total AI lockdown", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.BlockResolvedAiIpsOnLockdown };
            y += 28;
            _chkEventLogBehavior = new CheckBox { Text = "Enable Windows Security (4688) / Sysmon (Event ID 1) for Sigma behavior rules", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.EnableEventLogBehaviorCheck };
            y += 28;
            _chkStartWin = new CheckBox { Text = "Start HashaGO AI-Manager automatically with Windows", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.StartWithWindows };
            y += 28;
            _chkToastOsaker = new CheckBox { Text = "Show tray notification for unsafe findings", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.ToastOsaker };
            y += 28;
            _chkToastHigh = new CheckBox { Text = "Show tray notification for high-risk/critical alerts", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.ToastHighRisk };
            y += 28;
            _chkShowHud = new CheckBox { Text = "Display built-in System Monitor (HUD) automatically at startup", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.ShowSysMonHud };
            y += 34;

            root.Controls.Add(new Label { Text = "Scan interval (seconds):", Location = new Point(16, y + 3), AutoSize = true });
            _numPoll = new NumericUpDown { Location = new Point(215, y), Width = 70, Minimum = 2, Maximum = 60, Value = Math.Max(2, Math.Min(60, _policy.Settings.PollSecs)) };
            y += 36;

            root.Controls.Add(new Label { Text = "MCP Gate protection mode:", Location = new Point(16, y + 3), AutoSize = true, Font = new Font("Segoe UI", 9f, FontStyle.Bold) });
            _cmbMcpGateMode = new ComboBox { Location = new Point(215, y), Width = 340, DropDownStyle = ComboBoxStyle.DropDownList };
            _cmbMcpGateMode.Items.Add("Alert only (notify & flag pending — safe default)");
            _cmbMcpGateMode.Items.Add("Suspend until approved (freeze process on launch)");
            _cmbMcpGateMode.Items.Add("Block unknown (terminate unapproved MCP servers)");
            string curGateMode = McpGateModes.Normalize(_policy.Settings.McpGateMode);
            _cmbMcpGateMode.SelectedIndex = curGateMode == McpGateModes.SuspendUntilApproved ? 1 : (curGateMode == McpGateModes.BlockUnknown ? 2 : 0);
            y += 32;

            _chkMcpGateEgress = new CheckBox { Text = "Block internet (outbound egress) by default for unapproved / offline-only MCP servers", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.McpGateEgressDenyPending };
            y += 36;

            var btnSave = new RetroButton { Text = "Save settings", Location = new Point(16, y), Size = new Size(170, 34), BackColor = RetroColors.BadgeMint, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
            btnSave.Click += (s, e) =>
            {
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Change settings", AdminGate.ChangeSettings))
                {
                    ResetSettingsControls();
                    return;
                }
                _policy.Settings.AutoBlockOsaker = _chkAutoBlock.Checked;
                _policy.Settings.TerminateOnLockdown = _chkTerminateLock.Checked;
                _policy.Settings.BlockPublicDohOnLockdown = _chkBlockDoh.Checked;
                _policy.Settings.BlockResolvedAiIpsOnLockdown = _chkBlockAiIps.Checked;
                _policy.Settings.EnableEventLogBehaviorCheck = _chkEventLogBehavior.Checked;
                _policy.Settings.StartWithWindows = _chkStartWin.Checked;
                _policy.Settings.ToastOsaker = _chkToastOsaker.Checked;
                _policy.Settings.ToastHighRisk = _chkToastHigh.Checked;
                _policy.Settings.ShowSysMonHud = _chkShowHud.Checked;
                _policy.Settings.PollSecs = (int)_numPoll.Value;
                _policy.Settings.McpGateMode = _cmbMcpGateMode.SelectedIndex == 1 ? McpGateModes.SuspendUntilApproved : (_cmbMcpGateMode.SelectedIndex == 2 ? McpGateModes.BlockUnknown : McpGateModes.AlertOnly);
                _policy.Settings.McpGateEgressDenyPending = _chkMcpGateEgress.Checked;
                _policy.Save();
                SyncMcpGateSettings();
                if (_mcpGate != null) { _mcpGate.RefreshInventory(false); PopulateMcpGateGrid(); }
                ApplySysMonHudVisibility(_policy.Settings.ShowSysMonHud);
                _pollTimer.Interval = _policy.Settings.PollSecs * 1000;
                ApplyStartupRegistry(_policy.Settings.StartWithWindows);
                _audit.Append("settings", "SAVE_SETTINGS", "SETTINGS", "Settings updated (DoH=" + _policy.Settings.BlockPublicDohOnLockdown + ", AiIPs=" + _policy.Settings.BlockResolvedAiIpsOnLockdown + ")");
                MessageBox.Show(_policy.TamperDetected ? "Settings saved. The warning that the policy has been changed outside the program remains until you accept the change on the Rules page." : "Settings saved and SHA-256 signed in policy.sha256!", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            };

            root.Controls.Add(_chkAutoBlock);
            root.Controls.Add(_chkTerminateLock);
            root.Controls.Add(_chkBlockDoh);
            root.Controls.Add(_chkBlockAiIps);
            root.Controls.Add(_chkEventLogBehavior);
            root.Controls.Add(_chkStartWin);
            root.Controls.Add(_chkToastOsaker);
            root.Controls.Add(_chkToastHigh);
            root.Controls.Add(_chkShowHud);
            root.Controls.Add(_numPoll);
            root.Controls.Add(_cmbMcpGateMode);
            root.Controls.Add(_chkMcpGateEgress);
            root.Controls.Add(btnSave);
            return root;
        }

        private static void ApplyStartupRegistry(bool enable)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (k == null) return;
                    if (enable) k.SetValue("HashaGO-AI Manager", "\"" + Process.GetCurrentProcess().MainModule.FileName + "\"");
                    else k.DeleteValue("HashaGO-AI Manager", false);
                }
            }
            catch { }
        }

        private Control BuildChangelogPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            _txtChangelog = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.2f),
                BackColor = Color.White,
                Text = ChangelogData.GetFullChangelog()
            };
            root.Controls.Add(_txtChangelog);
            return root;
        }

        private Control BuildAboutPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnVerifySelf = new RetroButton { Text = "Verify app integrity (SHA-256)", Location = new Point(8, 8), Size = new Size(280, 28), BackColor = RetroColors.BadgeMint };
            btnVerifySelf.Click += (s, e) => RunSelfIntegrityPopup();
            bar.Controls.Add(btnVerifySelf);

            _txtAbout = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.3f),
                BackColor = Color.White,
                Text =
                    AppMeta.Name + " " + AppMeta.PreviewLabel + "\r\n" +
                AppMeta.PreviewNote + "\r\n" +
                "License: MIT\r\n" +
                    "Rules database: " + AppMeta.RulesVersion + " · Build date: " + AppMeta.BuildDate + "\r\n" +
                    AppMeta.Edition + "\r\n" +
                    AppMeta.Telemetry + "\r\n\r\n" +
                    "DATA FOLDER: " + _baseDir + "\r\n\r\n" +
                    "FRAMEWORKS & SECURITY INSPIRATION (100% local, independent implementation):\r\n" +
                    "• MITRE ATLAS (2026.12) — AI Threat Matrix (AML.T0010, AML.T0040, AML.T0044, AML.T0048, AML.T0051, AML.T0136)\r\n" +
                    "• OWASP Top 10 for LLM, Agentic Applications (2026) & MCP Top 10\r\n" +
                    "• Static model inspection without execution (Pickle opcodes, GGUF CVE-2024-34359, Safetensors, ONNX, Keras)\r\n" +
                    "• Local MCP Audit & SHA-256 Rug-Pull Pinning (mcp-pins.json)\r\n" +
                    "• DoH/DoT resistant network blocking, IPv4/IPv6 TCP/UDP, reverse tunnels & Sigma behavior rules\r\n" +
                    "• Export for Android (RethinkDNS / NetGuard), Router/DNS (AdGuard/Pi-hole/Unbound/dnsmasq/RPZ/Technitium) & Linux"
            };
            root.Controls.Add(_txtAbout);
            root.Controls.Add(bar);
            root.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 6 });
            root.Controls.Add(BuildCreditsPanel());
            return root;
        }

        private async void RunSelfIntegrityPopup()
        {
            if (_integrityBusy) return;
            _integrityBusy = true;
            IntegrityCheckResult res;
            try
            {
                res = await Task.Run(() => SelfIntegrityChecker.Verify(_baseDir, _audit, _policy, _mcpAuditor));
            }
            catch (Exception ex)
            {
                if (!_exiting) MessageBox.Show("Could not verify program integrity: " + ex.Message, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            finally { _integrityBusy = false; }
            if (_exiting) return;
            _lastReport.SelfIntegrity = res;
            var sb = new StringBuilder();
            sb.AppendLine(res.Summary);
            sb.AppendLine();
            foreach (var item in res.Items)
            {
                sb.AppendLine((item.Valid ? "[OK] " : "[MISMATCH] ") + item.Name);
                sb.AppendLine("   Status:  " + item.Status);
                if (!string.IsNullOrEmpty(item.Sha256))
                    sb.AppendLine("   SHA-256: " + item.Sha256);
            }
            _audit.Append("integrity", "VERIFY_SELF_INTEGRITY", AppMeta.Name, res.Summary);
            MessageBox.Show(sb.ToString(), "Program Integrity — HashaGO AI-Manager v" + AppMeta.Version,
                MessageBoxButtons.OK, res.AllValid ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private async Task ToggleTotalLockdownAsync(bool activate, bool bypassPin = false, string remoteFrom = null, bool fromSiem = false)
        {
            bool remote = remoteFrom != null;
            if (_lockdownBusy) return;
            if (!activate && !bypassPin && !RequireAdminAuthIfEnabled("End Total AI lockdown", AdminGate.UnlockLockdown)) return;
            if (_lockdownBusy) return;
            _lockdownBusy = true;
            string prevText = _btnLockdown != null ? _btnLockdown.Text : "";
            try
            {
                if (_btnLockdown != null)
                {
                    _btnLockdown.Enabled = false;
                    _btnLockdown.Text = activate ? "Enabling..." : "Ending...";
                }
                UseWaitCursor = false;
                if (_lblStatusRight != null) _lblStatusRight.Text = activate ? "Enabling Total AI lockdown..." : "Ending Total AI lockdown...";

                var findings = _lastReport.Processes;
                LockdownResult res;
                // v2.1.1: all lockdown work (processes, firewall, DNS, hosts, UAC) runs off the UI thread.
                if (activate)
                    res = await Task.Run(() => _enforcer.ActivateTotalLockdown(findings, true));
                else
                    res = await Task.Run(() => _enforcer.DeactivateTotalLockdown(true));

                // v2.2.0: flip HUD AI LEDs immediately (zero delay) before showing confirmation dialog
                SyncHudAiState();
                SiemLockdownChanged(activate, fromSiem);

                if (fromSiem)
                {
                    string title = activate ? "Automatic Action: Total AI lockdown ENABLED" : "Total AI lockdown ENDED";
                    _audit.Append("response", "AR_LOCKDOWN_APPLIED", remoteFrom, res.Summary);
                    _stickyStatus = DateTime.Now.ToString("HH:mm:ss") + " " + title + " (" + remoteFrom + ")";
                    SetStatusRight(_stickyStatus);
                    ShowBalloon(6000, title, remoteFrom + ": " + res.Summary, activate ? ToolTipIcon.Warning : ToolTipIcon.Info);
                }
                else if (remote)
                {
                    // Remote order must never block with a modal dialogue.
                    string title = activate ? "Remote command: Total AI lockdown ENABLED" : "Remote command: Total AI lockdown ENDED";
                    _audit.Append("cluster", "REMOTE_ORDER_APPLIED", remoteFrom, res.Summary);
                    _stickyStatus = DateTime.Now.ToString("HH:mm:ss") + " " + title + " (" + remoteFrom + ")" + (res.CleanupIncomplete ? " · rules remain" : "");
                    SetStatusRight(_stickyStatus);
                    ShowBalloon(6000, title, "From " + remoteFrom + ": " + res.Summary, activate || res.CleanupIncomplete ? ToolTipIcon.Warning : ToolTipIcon.Info);
                }
                else
                {
                    MessageBox.Show(res.Summary, activate ? "TOTAL AI LOCKDOWN ENABLED" : "Total AI lockdown ENDED",
                        MessageBoxButtons.OK, activate ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                string msg = "Couldn't " + (activate ? "activate" : "end") + " Total AI lockdown: " + ex.Message;
                if (fromSiem)
                {
                    try { _audit.Append("response", "AR_LOCKDOWN_FAILED", remoteFrom, msg); } catch { }
                    SetStatusRight(msg);
                }
                else if (remote)
                {
                    try { _audit.Append("cluster", "REMOTE_ORDER_FAILED", remoteFrom, msg); } catch { }
                    _stickyStatus = msg;
                    SetStatusRight(msg);
                    ShowBalloon(6000, "Remote command failed", msg, ToolTipIcon.Error);
                }
                else MessageBox.Show(msg, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                if (_btnLockdown != null)
                {
                    _btnLockdown.Enabled = true;
                    _btnLockdown.Text = prevText;
                }
                _lockdownBusy = false;
            }
            await RunScanAsync(true);
        }

        private void SetStatusRight(string text)
        {
            if (_lblStatusRight != null && !_exiting) _lblStatusRight.Text = text;
        }

        private void ShowBalloon(int ms, string title, string text, ToolTipIcon icon)
        {
            if (_trayIcon == null || _exiting) return;
            try
            {
                title = string.IsNullOrEmpty(title) ? AppMeta.Name : title;
                text = string.IsNullOrEmpty(text) ? title : text;
                if (title.Length > 63) title = title.Substring(0, 60) + "...";
                if (text.Length > 255) text = text.Substring(0, 252) + "...";
                _trayIcon.ShowBalloonTip(ms, title, text, icon);
            }
            catch { }
        }

        /// <summary>Run a scan step; in case of error, the error is logged once and the previous result is retained.</summary>
        private T SafeScan<T>(string source, Func<T> scan, T fallback)
        {
            try
            {
                T v = scan();
                return v == null ? fallback : v;
            }
            catch (Exception ex)
            {
                _threatLogger.LogErrorOnce(_audit, source, ex.Message);
                return fallback;
            }
        }

        private void LogScanErrors(string source, List<string> errors)
        {
            if (errors == null) return;
            foreach (var e in new List<string>(errors)) _threatLogger.LogErrorOnce(_audit, source, e);
        }

        private async Task RunScanAsync(bool fullSlowScan)
        {
            if (_exiting) return;
            bool wantFull = fullSlowScan;
            while (!_exiting)
            {
                int slowEvery = _policy.Settings.SlowEvery > 0 ? _policy.Settings.SlowEvery : 12;
                bool doFull;
                if (!_scheduler.TryBegin(wantFull, slowEvery, out doFull))
                {
                    if (wantFull && _stickyStatus == null) SetStatusRight("Full scan queued – starts when current scan is finished.");
                    return;
                }
                if (!_slowScanDone) doFull = true;
                bool full = doFull;
                bool manual = wantFull;
                try
                {
                    if (full && manual && _stickyStatus == null) SetStatusRight("Full scan in progress...");
                    var prev = _lastReport;
                    var fresh = new List<ThreatEvent>();
                    var report = await Task.Run(() =>
                    {
                        var r = new ScanReport
                        {
                            ScannedAt = DateTime.Now,
                            IsAdmin = LockdownEnforcer.IsElevated()
                        };
                        r.Processes = _procGuard.ScanProcesses();
                        if (!string.IsNullOrEmpty(_procGuard.LastError)) _threatLogger.LogErrorOnce(_audit, "Processes", _procGuard.LastError);
                        var all = _procGuard.AllProcesses;
                        if (all == null || all.Count == 0) all = r.Processes;
                        _enforcer.EnforceOngoingLockdown(r.Processes);
                        r.Network = SafeScan("Network", () => _netGuard.ScanTcpConnections(all), prev.Network);
                        r.Privacy = SafeScan("Camera/microphone", () => _shadowScanner.ScanCameraMicUsage(), prev.Privacy);
                        r.BehaviorAlerts = SafeScan("Behavior rules", () => _behaviorRules.EvaluateAll(all, false), new List<BehaviorAlert>());
                        if (!_policy.Settings.EnableEventLogBehaviorCheck) _eventLogAlerts = new List<BehaviorAlert>();
                        else if (full) _eventLogAlerts = SafeScan("Event log", () => _behaviorRules.EvaluateAll(null, true), _eventLogAlerts);
                        r.BehaviorAlerts.AddRange(_eventLogAlerts);

                        if (full)
                        {
                            r.ShadowAi = SafeScan("Shadow AI", () => _shadowScanner.ScanShadowAi(), prev.ShadowAi);
                            var models = new List<ModelScanFinding>(SafeScan("Models", () => _modelScanner.ScanDefaultModelLocations(), prev.Models));
                            lock (_manualModels)
                            {
                                _manualModels.RemoveAll(x => string.IsNullOrEmpty(x.FilePath) || !File.Exists(x.FilePath));
                                foreach (var mm in _manualModels)
                                    if (!models.Any(x => string.Equals(x.FilePath, mm.FilePath, StringComparison.OrdinalIgnoreCase))) models.Insert(0, mm);
                            }
                            r.Models = models;
                            r.McpConfigs = SafeScan("MCP", () => _mcpAuditor.ScanAll(), prev.McpConfigs);
                            r.WindowsAi = SafeScan("Windows AI", () => _shadowScanner.ScanWindowsAi(), prev.WindowsAi);
                            r.Persistence = SafeScan("Persistence", () => _threatEngine.ScanWithBaseline(_persistAuditor, _audit, Application.ExecutablePath), prev.Persistence);
                            r.Extensions = SafeScan("Browser extension", () => _persistAuditor.ScanAllBrowserExtensions(), prev.Extensions);
                            r.SelfIntegrity = SafeScan("Program Integrity", () => SelfIntegrityChecker.Verify(_baseDir, _audit, _policy, _mcpAuditor), prev.SelfIntegrity);
                            // Scan errors (unreadable files/keys etc.) are written once each to the audit log.
                            try
                            {
                                if (_modelScanner.LastResult != null) _modelScanner.LastResult.LogErrors(_threatLogger, _audit);
                                LogScanErrors("ModelScanner", _modelScanner.LastScanErrors);
                                LogScanErrors("MCP", _mcpAuditor.LastScanErrors);
                                LogScanErrors("Persistence", _persistAuditor.LastScanErrors);
                            }
                            catch (Exception lex) { _threatLogger.LogErrorOnce(_audit, "Scan error", lex.Message); }
                            _slowScanDone = true;
                        }
                        else
                        {
                            r.ShadowAi = prev.ShadowAi;
                            r.Models = prev.Models;
                            r.McpConfigs = prev.McpConfigs;
                            r.WindowsAi = prev.WindowsAi;
                            r.Persistence = prev.Persistence;
                            r.Extensions = prev.Extensions;
                            r.SelfIntegrity = prev.SelfIntegrity;
                        }

                        if (_mcpGate != null)
                        {
                            SyncMcpGateSettings();
                            r.McpGateEntries = SafeScan("MCP Gate", () => _mcpGate.RefreshInventory(true), prev.McpGateEntries ?? new List<McpServerEntry>());
                            if (r.Network != null && r.Network.Count > 0)
                            {
                                var conns = r.Network.Where(n => n != null && !string.IsNullOrEmpty(n.RemoteAddress) && n.RemotePort > 0)
                                    .Select(n => new McpActiveConnection { Pid = n.Pid, RemoteAddress = n.RemoteAddress, RemotePort = n.RemotePort })
                                    .ToList();
                                SafeScan("MCP Gate Egress", () => _mcpGate.InspectActiveConnections(conns), new List<McpGateActionResult>());
                            }
                        }
                        r.FirewallLockdownActive = _enforcer.IsFirewallLockdownActive();
                        r.HostsLockdownActive = _enforcer.IsHostsLockdownActive();
                        r.DotBlocked = _enforcer.IsDotBlocked();
                        r.DohBlocked = _enforcer.IsDohBlocked();
                        r.FimAlerts = SafeScan("File integrity", () => SiemActiveFim(), new List<RuleAlert>());
                        _threatEngine.Analyze(r, _policy.TotalLockdownActive);

                        // New threat findings are written once each to the hash-chained log (and thus Syslog/SIEM).
                        fresh = SafeScan("Threat logging", () => _threatLogger.LogNew(r, _audit), fresh);
                        try { SiemOnScan(r, full); } catch (Exception sex) { _threatLogger.LogErrorOnce(_audit, "SIEM", sex.Message); }
                        r.AuditVerify = VerifyChainSafe();
                        r.AuditEntries = SafeScan("Log reading", () => _audit.ReadAll(250), prev.AuditEntries ?? new List<AuditEntry>());
                        return r;
                    });

                    if (_exiting) return;
                    _lastReport = report;
                    _lastVerify = report.AuditVerify;
                    _lastAuditEntries = report.AuditEntries;
                    if (full && manual)
                    {
                        SetStatusRight(_stickyStatus ?? ("Full scan done " + DateTime.Now.ToString("HH:mm:ss") + " · F5 refreshes"));
                        _stickyStatus = null;
                    }
                    ProcessPendingRemoteOrder();
                    UpdateUi();
                    NotifyNewThreats(fresh);
                }
                catch (Exception ex)
                {
                    _threatLogger.LogErrorOnce(_audit, "Scanning", ex.Message);
                    SetStatusRight("Scan error: " + ex.Message);
                }
                finally
                {
                    wantFull = _scheduler.End();
                }
                if (!wantFull) return;
            }
        }

        private static string ThreatLabel(string action)
        {
            switch (action)
            {
                case "THREAT_TUNNEL": return "Tunnel";
                case "THREAT_SIEM": return "SIEM alerts";
                case "THREAT_FIM": return "File change";
                case "THREAT_REMOTE": return "Remote access";
                case "THREAT_PROCESS": return "Process";
                case "THREAT_BEHAVIOR": return "Behavior alert";
                case "THREAT_EXPOSED_PORT": return "Exposed port";
                case "THREAT_MODEL": return "Model file";
                case "THREAT_MCP": return "MCP";
                case "THREAT_PERSISTENCE": return "Startup";
                case "THREAT_EXTENSION": return "Extension";
                default: return "Unsafe process";
            }
        }

        private void NotifyNewThreats(List<ThreatEvent> fresh)
        {
            var list = ThreatLogger.SelectForToast(fresh, _policy.Settings).OrderByDescending(e => e.HighRisk).ToList();
            if (list.Count == 0) return;
            int high = list.Count(e => e.HighRisk);
            string title = high > 0
                ? "HashaGO: " + high + (high == 1 ? " new high-risk finding" : " new high-risk findings")
                : "HashaGO: " + list.Count + (list.Count == 1 ? " new unsafe finding" : " new unsafe findings");
            var lines = list.Take(3).Select(e =>
            {
                string l = ThreatLabel(e.Action) + ": " + e.Target;
                return l.Length > 70 ? l.Substring(0, 67) + "..." : l;
            }).ToList();
            if (list.Count > 3) lines.Add("… and " + (list.Count - 3) + " more.");
            ShowBalloon(6000, title, string.Join("\n", lines), high > 0 ? ToolTipIcon.Warning : ToolTipIcon.Info);
        }

        private string GetPolicyWarning()
        {
            var parts = new List<string>();
            if (!string.IsNullOrEmpty(_policy.LoadWarning)) parts.Add(_policy.LoadWarning);
            else if (_policy.RulesReadOnly || _policy.SettingsReadOnly) parts.Add("The program runs in read-only mode for policy files.");
            if (_policy.TamperDetected) parts.Add("The policy files (settings or rules) have been changed outside the program. Review them and approve the change on the Rules page.");
            return parts.Count == 0 ? null : string.Join("\n", parts);
        }

        private void ApplyPolicyWarningToStatus()
        {
            string w = GetPolicyWarning();
            if (w == null) { _lblStatusLeft.ForeColor = RetroColors.TextDark; return; }
            string tag = _policy.RulesReadOnly || _policy.SettingsReadOnly ? "WARNING: POLICY FILE COULD NOT BE READ (READ-ONLY)" : "WARNING: POLICY CHANGED OUTSIDE THE APP";
            _lblStatusLeft.ForeColor = RetroColors.LockdownRed;
            _lblStatusLeft.Text = tag + " · " + _lblStatusLeft.Text;
        }

        private void ShowPolicyWarningOnce()
        {
            if (_loadWarningShown) return;
            _loadWarningShown = true;
            string w = GetPolicyWarning();
            if (w == null) return;
            MessageBox.Show(this, w.Replace("\n", "\n\n"), "Warning – policy files", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        private bool EnsurePolicyWritable(bool rules)
        {
            if (rules ? !_policy.RulesReadOnly : !_policy.SettingsReadOnly) return true;
            MessageBox.Show((rules ? "The rules" : "The settings") + " are read-only because the file could not be read at startup.\n\n" + _policy.LoadWarning,
                "Read-only mode", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }

        private void ResetSettingsControls()
        {
            var st = _policy.Settings;
            _chkAutoBlock.Checked = st.AutoBlockOsaker;
            _chkTerminateLock.Checked = st.TerminateOnLockdown;
            _chkBlockDoh.Checked = st.BlockPublicDohOnLockdown;
            _chkBlockAiIps.Checked = st.BlockResolvedAiIpsOnLockdown;
            _chkEventLogBehavior.Checked = st.EnableEventLogBehaviorCheck;
            _chkStartWin.Checked = st.StartWithWindows;
            _chkToastOsaker.Checked = st.ToastOsaker;
            _chkToastHigh.Checked = st.ToastHighRisk;
            _chkShowHud.Checked = st.ShowSysMonHud;
            _numPoll.Value = Math.Max(2, Math.Min(60, st.PollSecs));
            if (_cmbMcpGateMode != null)
            {
                string gm = McpGateModes.Normalize(st.McpGateMode);
                _cmbMcpGateMode.SelectedIndex = gm == McpGateModes.SuspendUntilApproved ? 1 : (gm == McpGateModes.BlockUnknown ? 2 : 0);
            }
            if (_chkMcpGateEgress != null) _chkMcpGateEgress.Checked = st.McpGateEgressDenyPending;
        }

        private void InitSysMonHud()
        {
            try
            {
                _sysMonHud = new SysMonHudForm(
                    _baseDir,
                    () => RestoreFromTray(),
                    async act => await ToggleTotalLockdownAsync(act),
                    () =>
                    {
                        _policy.Settings.ShowSysMonHud = false;
                        _policy.Save();
                        ApplySysMonHudVisibility(false);
                    });
                SyncHudAiState();
                ApplySysMonHudVisibility(_policy.Settings.ShowSysMonHud);
            }
            catch { }
        }

        private void ToggleSysMonHud()
        {
            bool next = !(_sysMonHud != null && _sysMonHud.Visible);
            _policy.Settings.ShowSysMonHud = next;
            _policy.Save();
            ApplySysMonHudVisibility(next);
        }

        private void ApplySysMonHudVisibility(bool show)
        {
            if (_sysMonHud != null && !_sysMonHud.IsDisposed)
            {
                if (show) { if (!_sysMonHud.Visible) _sysMonHud.Show(); }
                else { if (_sysMonHud.Visible) _sysMonHud.Hide(); }
            }
            if (_btnHudToggle != null)
            {
                _btnHudToggle.Text = show ? "HUD: ON" : "HUD: OFF";
                _btnHudToggle.BackColor = show ? RetroColors.BadgeMint : RetroColors.PanelBg;
            }
            if (_chkShowHud != null) _chkShowHud.Checked = show;
            if (_miTrayHud != null) _miTrayHud.Checked = show;
        }

        private void SyncHudAiState()
        {
            if (_sysMonHud == null || _sysMonHud.IsDisposed) return;
            try
            {
                bool locked = _policy.TotalLockdownActive;
                bool portOpen = !locked && AiActivityEvaluator.IsLocalLlmPortOpen();
                var snap = AiActivityEvaluator.Compute(
                    locked,
                    _lastReport != null ? _lastReport.Processes : null,
                    _lastReport != null ? _lastReport.Network : null,
                    _policy,
                    portOpen);
                _sysMonHud.UpdateAiState(snap);
            }
            catch { }
        }

        private void UpdateUi()
        {
            SyncHudAiState();
            bool locked = _policy.TotalLockdownActive;
            int allowCount = _policy.Overrides.Values.Count(v => v.Allowlisted && !v.Blocked);

            int totalItems = DashboardFilters.Count(_lastReport, DashboardFilters.Poster);
            int trov = DashboardFilters.Count(_lastReport, DashboardFilters.Trovardiga);
            int okand = DashboardFilters.Count(_lastReport, DashboardFilters.Okanda);
            int osak = DashboardFilters.Count(_lastReport, DashboardFilters.Osakra);
            int hog = DashboardFilters.Count(_lastReport, DashboardFilters.Hogrisk);
            int fjarr = DashboardFilters.Count(_lastReport, DashboardFilters.Fjarr);

            if (locked)
            {
                _lblSubtitle.Text = "TOTAL AI LOCKDOWN · all AI blocked";
                _lblSubtitle.ForeColor = RetroColors.LockdownRed;
                _lblPolicyBadge.Text = "TOTAL LOCKDOWN";
                _lblPolicyBadge.BackColor = RetroColors.LockdownRed;
                _lblPolicyBadge.ForeColor = Color.White;
                _lblFackBadge.Text = "LOCKED";
                _lblFackBadge.BackColor = RetroColors.LockdownRed;
                _lblFackBadge.ForeColor = Color.White;
                _badgeTip.SetToolTip(_lblFackBadge, "Total AI Lockdown is active. Click for details.");

                _bannerPanel.BackColor = RetroColors.LockdownBanner;
                _lblBanner.ForeColor = Color.White;
                _lblBanner.Font = BannerFontBold;
                _lblBanner.Text = "TOTAL AI LOCKDOWN: all AI blocked, including " + allowCount + " allowlisted. 'Restore' brings back saved rules.";

                _btnLockdown.Text = "END LOCKDOWN";
                _btnLockdown.BackColor = RetroColors.LockdownRed;
                _btnLockdown.ForeColor = Color.White;
                _lblCrtTitle.Text = "TOTAL AI LOCKDOWN ACTIVE · v" + AppMeta.Version;
                _lblCrtTitle.ForeColor = RetroColors.LockdownRed;
            }
            else
            {
                _lblSubtitle.Text = AppMeta.Edition;
                _lblSubtitle.ForeColor = RetroColors.TextMuted;
                _lblPolicyBadge.Text = "ALLOW ALL";
                _lblPolicyBadge.BackColor = Color.White;
                _lblPolicyBadge.ForeColor = RetroColors.TextDark;
                var nrSummary = DashboardFilters.ComputeNeedsReview(_lastReport);
                bool needsLook = nrSummary.NeedsReview;
                _lblFackBadge.Text = needsLook ? "Needs review" : "All clear";
                _lblFackBadge.BackColor = needsLook ? RetroColors.BadgeYellow : RetroColors.BadgeMint;
                _lblFackBadge.ForeColor = RetroColors.TextDark;
                _badgeTip.SetToolTip(_lblFackBadge, needsLook ? "Click to open items needing review" : "All clear — nothing needs review");

                _bannerPanel.BackColor = RetroColors.Bg;
                _lblBanner.ForeColor = RetroColors.TextDark;
                _lblBanner.Font = BannerFontRegular;
                _lblBanner.Text = "Default: allow all, monitor, log and warn. 'Block all AI' temporarily blocks ALL AI, including allowlisted AI.";

                _btnLockdown.Text = "Block all AI";
                _btnLockdown.BackColor = RetroColors.BtnBlush;
                _btnLockdown.ForeColor = RetroColors.TextDark;
                _lblCrtTitle.Text = "SYS_INIT OK · v" + AppMeta.Version;
                _lblCrtTitle.ForeColor = RetroColors.TextDark;
            }

            var vr = _lastVerify ?? new AuditVerifyResult { Valid = true, Message = "Verification in progress..." };
            string polWarn = GetPolicyWarning();
            bool integOk = _lastReport.SelfIntegrity == null || _lastReport.SelfIntegrity.AllValid;
            if (polWarn != null && !locked) { _lblCrtTitle.Text = "WARNING · POLICY · v" + AppMeta.Version; _lblCrtTitle.ForeColor = RetroColors.LockdownRed; }
            _txtCrt.Text =
                (polWarn != null ? "!! WARNING:   " + polWarn.Replace("\n", "\r\n!! WARNING:   ") + "\r\n" : "") +
                "Version:      " + AppMeta.Name + " v" + AppMeta.Version + " · Rules " + AppMeta.RulesVersion + " (" + (_lastReport.IsAdmin ? "Admin" : "Standard user") + ")\r\n" +
                "Policy:       " + (locked ? "TOTAL AI LOCKDOWN (ALL AI BLOCKED incl. allowlisted)" : "Allow all · Defense in depth active") + "\r\n" +
                "Allowed AI:   " + allowCount + " saved rules" + (locked ? " [TEMPORARILY OVERRIDDEN]" : " [ACTIVE]") + "\r\n" +
                "Network lock: Firewall=" + (_lastReport.FirewallLockdownActive ? "ACTIVE" : "OFF") + " · DoT(853)=" + (_lastReport.DotBlocked ? "BLOCKED" : "OFF") + " · DoH=" + (_lastReport.DohBlocked ? "BLOCKED" : "OFF") + " · Hosts=" + (_lastReport.HostsLockdownActive ? "ACTIVE" : "OFF") + "\r\n" +
                "Defense:      Models=" + _lastReport.Models.Count + " · MCP=" + _lastReport.McpConfigs.Count + " · Sigma=" + _lastReport.BehaviorAlerts.Count + " · Extensions=" + _lastReport.Extensions.Count + "\r\n" +
                "Integrity:    " + (integOk && vr.Valid ? "INTACT (" + vr.TotalEntries + " SHA-256 SIEM records)" : "WARNING — run Verify integrity") + "\r\n" +
                "Last scan:    " + _lastReport.ScannedAt.ToString("HH:mm:ss") + " · Camera=" + _lastReport.ActiveCameraUsers + " · Microphone=" + _lastReport.ActiveMicUsers;

            _cardPoster.SetValue(totalItems);
            _cardTrovardiga.SetValue(trov, Color.FromArgb(13, 100, 50));
            _cardOkanda.SetValue(okand);
            _cardOsakra.SetValue(osak, osak > 0 ? RetroColors.LockdownRed : RetroColors.TextDark);
            _cardHogrisk.SetValue(hog, hog > 0 ? RetroColors.LockdownRed : RetroColors.TextDark);
            _cardFjarr.SetValue(fjarr, fjarr > 0 ? Color.DarkOrange : RetroColors.TextDark);

            _lstAlerts.Items.Clear();
            if (_lastReport.Alerts.Count == 0)
            {
                _lstAlerts.Items.Add("• No active high-risk or critical alerts in this scan.");
            }
            else
            {
                foreach (var al in _lastReport.Alerts)
                {
                    string tags = (!string.IsNullOrEmpty(al.MitreAtlas) ? al.MitreAtlas : "") +
                                  (!string.IsNullOrEmpty(al.OwaspTag) ? " / " + al.OwaspTag : "");
                    _lstAlerts.Items.Add("[" + al.Severity + " · " + tags + "] " + al.Title + " — " + al.Details);
                }
            }

            PopulateProcessGrid();
            PopulateNetworkGrid();
            PopulateModelsGrid();
            PopulateMcpGrid();
            PopulateMcpGateGrid();
            MaybeShowMcpFirstRunWizard();
            PopulateShadowGrid();
            PopulateBehaviorGrid();
            PopulateWinAiGrid();
            PopulateRemoteGrid();
            PopulatePersistGrid();
            PopulateExtensionsGrid();
            PopulateRulesGrid();
            UpdateAuditView(false);
            PopulateBaselineView();
            if (_cardFilterKey != null && _activeTab == "Filter list") PopulateFilterGrid();

            _lblPolicyIntegrity.Text = "Policy Integrity: " + _policy.PolicyIntegrityStatus + (_policy.RulesReadOnly ? " · READ-ONLY" : "");
            if (_btnAcceptPolicy != null) _btnAcceptPolicy.Visible = _policy.TamperDetected;
            _lblStatusLeft.Text = totalItems + " entries · " + osak + " unsafe · " + _lastReport.Models.Count + " models · " + _lastReport.McpConfigs.Count + " MCP · " + _lastReport.BehaviorAlerts.Count + " Sigma · Integrity: " + (integOk && vr.Valid ? "INTACT" : "WARNING");
            ApplyPolicyWarningToStatus();
            _trayIcon.Text = AppMeta.Name + " v" + AppMeta.Version + (locked ? " [TOTAL LOCKDOWN]" : " [Monitoring]");
        }

        private void PopulateProcessGrid()
        {
            string q = (_txtSearchProcs != null ? _txtSearchProcs.Text : "").Trim().ToLowerInvariant();
            _gridProcs.Rows.Clear();
            bool onlyRisky = _chkProcOnlyRisky != null && _chkProcOnlyRisky.Checked;
            foreach (var pf in _lastReport.Processes)
            {
                if (onlyRisky && !DashboardFilters.IsUnsafeProcess(pf) && !DashboardFilters.IsHighRiskProcess(pf))
                    continue;
                if (!string.IsNullOrEmpty(q) &&
                    !pf.Name.ToLowerInvariant().Contains(q) &&
                    !(pf.ExePath ?? "").ToLowerInvariant().Contains(q) &&
                    !(pf.Category ?? "").ToLowerInvariant().Contains(q))
                    continue;

                bool allowedClean = DashboardFilters.IsAllowlistedWithoutIntegrityIssue(pf);
                string shortHash = string.IsNullOrEmpty(pf.Sha256) ? "-" : pf.Sha256.Substring(0, Math.Min(14, pf.Sha256.Length)) + "...";
                string riskCell = pf.RiskLevel.ToUpperInvariant() + " (" + pf.RiskScore + ")" + (allowedClean ? " · Allowed" : "");
                string policyCell = pf.HashChangedSinceAllow ? "HASH CHANGED (was allowed)" : (allowedClean ? "Allowed by you" : (pf.Decision != null ? pf.Decision.SwedishLabel : ""));
                int idx = _gridProcs.Rows.Add(
                    pf.Pid,
                    pf.Name + (pf.IsSuspended ? " [PAUSED]" : ""),
                    pf.Category,
                    pf.IsSigned ? ("✓ " + pf.Publisher) : "✗ Unsigned",
                    riskCell,
                    policyCell,
                    pf.ParentName + " (" + pf.ParentPid + ")",
                    shortHash
                );
                _gridProcs.Rows[idx].Tag = pf;
                string tip = "Risk " + pf.RiskScore + " (" + pf.RiskLevel + "): " + (pf.Reason ?? "");
                for (int c = 0; c < _gridProcs.Rows[idx].Cells.Count; c++) _gridProcs.Rows[idx].Cells[c].ToolTipText = tip;
                if (pf.HashChangedSinceAllow || (pf.Decision != null && pf.Decision.IsBlocked))
                    _gridProcs.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 224, 224);
                else if (allowedClean)
                    _gridProcs.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(232, 248, 236);
            }
        }

        private void PopulateNetworkGrid()
        {
            _gridNet.Rows.Clear();
            foreach (var n in _lastReport.Network)
            {
                int idx = _gridNet.Rows.Add(
                    n.Protocol ?? "TCP4",
                    n.Pid, n.ProcessName,
                    n.LocalAddress + ":" + n.LocalPort,
                    n.RemoteAddress + ":" + n.RemotePort,
                    n.State, n.EndpointLabel,
                    (n.MitreAtlas ?? "") + " / " + (n.OwaspTag ?? ""),
                    n.Decision != null ? n.Decision.SwedishLabel : ""
                );
                if (n.IsTunnel || n.IsLanExposed || (n.Decision != null && n.Decision.IsBlocked))
                    _gridNet.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 224, 224);
            }
        }

        private void PopulateModelsGrid()
        {
            _gridModels.Rows.Clear();
            foreach (var m in _lastReport.Models)
            {
                int idx = _gridModels.Rows.Add(
                    m.FileName, m.Format,
                    m.RiskLevel.ToUpperInvariant() + " (" + m.RiskScore + ")",
                    (m.MitreAtlas ?? "") + " / " + (m.OwaspTag ?? ""),
                    m.Details, m.FilePath
                );
                _gridModels.Rows[idx].Tag = m;
                if (m.RiskScore >= 70)
                    _gridModels.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 215, 215);
            }
        }

        private void PopulateMcpGrid()
        {
            _gridMcp.Rows.Clear();
            foreach (var m in _lastReport.McpConfigs)
            {
                int idx = _gridMcp.Rows.Add(
                    m.ServerName, m.PinStatus,
                    m.RiskLevel.ToUpperInvariant() + " (" + m.RiskScore + ")",
                    (m.MitreAtlas ?? "") + " / " + (m.OwaspTag ?? ""),
                    m.Command, m.Details, m.ConfigPath
                );
                _gridMcp.Rows[idx].Tag = m;
                if (m.IsRugPull || m.RiskScore >= 70)
                    _gridMcp.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 210, 210);
            }
        }

        private void PopulateShadowGrid()
        {
            _gridShadow.Rows.Clear();
            foreach (var s in _lastReport.ShadowAi)
                _gridShadow.Rows.Add(s.Kind, s.Title, s.RiskLevel.ToUpperInvariant() + " (" + s.RiskScore + ")", s.Location, s.Details);
        }

        private void PopulateBehaviorGrid()
        {
            _gridBehavior.Rows.Clear();
            foreach (var b in _lastReport.BehaviorAlerts)
            {
                int idx = _gridBehavior.Rows.Add(
                    b.RuleId, b.RuleName,
                    b.RiskLevel.ToUpperInvariant() + " (" + b.RiskScore + ")",
                    (b.MitreAtlas ?? "") + " / " + (b.OwaspTag ?? ""),
                    b.ProcessName + " (" + b.Pid + ")",
                    b.ParentName, b.Details + (string.IsNullOrEmpty(b.CommandLine) ? "" : " | " + b.CommandLine)
                );
                _gridBehavior.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 220, 220);
            }
        }

        private void PopulateWinAiGrid()
        {
            _gridWinAi.Rows.Clear();
            foreach (var w in _lastReport.WindowsAi)
                _gridWinAi.Rows.Add(w.Component, w.Status, w.RiskLevel.ToUpperInvariant(), w.RegistryOrPath);
        }

        private void PopulateRemoteGrid()
        {
            _gridRemote.Rows.Clear();
            foreach (var p in _lastReport.Processes.Where(x => x.IsRemoteAccess))
                _gridRemote.Rows.Add("Remote process", p.Name + " (PID " + p.Pid + ")", p.RiskLevel.ToUpperInvariant(), p.ExePath);
            foreach (var n in _lastReport.Network.Where(x => x.IsTunnel))
                _gridRemote.Rows.Add("Reverse Tunnel", n.ProcessName + " (" + n.Protocol + " :" + n.LocalPort + ")", "CRITICAL", n.EndpointLabel);
            foreach (var c in _lastReport.Privacy.ActiveCameraApps)
                _gridRemote.Rows.Add("Camera ACTIVE", c, "HIGH", "Windows ConsentStore active camera session");
            foreach (var m in _lastReport.Privacy.ActiveMicApps)
                _gridRemote.Rows.Add("Microphone ACTIVE", m, "HIGH", "Windows ConsentStore active microphone session");
        }

        private void PopulatePersistGrid()
        {
            _gridPersist.Rows.Clear();
            foreach (var per in _lastReport.Persistence)
            {
                int idx = _gridPersist.Rows.Add(
                    per.Source, per.Name, per.RiskLevel.ToUpperInvariant() + " (" + per.RiskScore + ")",
                    per.IsNewSinceBaseline ? "YES (NEW)" : "No",
                    (per.MitreAtlas ?? "") + " / " + (per.OwaspTag ?? ""),
                    per.Reason ?? "",
                    per.Command
                );
                if (per.IsNewSinceBaseline || per.RiskScore >= 70)
                    _gridPersist.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 210);
            }
        }

        private void PopulateExtensionsGrid()
        {
            _gridExtensions.Rows.Clear();
            foreach (var ext in _lastReport.Extensions)
            {
                int idx = _gridExtensions.Rows.Add(
                    ext.Browser, ext.Profile, ext.Name,
                    ext.IsAiRelated ? "YES (AI)" : "Permission risk",
                    ext.RiskLevel.ToUpperInvariant() + " (" + ext.RiskScore + ")",
                    ext.HighRiskPermissions,
                    (ext.MitreAtlas ?? "") + " / " + (ext.OwaspTag ?? "")
                );
                if (ext.RiskScore >= 75)
                    _gridExtensions.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 210);
            }
        }

        private void PopulateRulesGrid()
        {
            _gridRules.Rows.Clear();
            foreach (var kv in _policy.Overrides)
            {
                string saved = kv.Value.Blocked ? "BLOCKED" : (kv.Value.Allowlisted ? "ALLOWED (Allowlisted)" : "Monitored");
                var dec = _policy.Evaluate(kv.Key, true, false, kv.Value.Verdict ?? "unknown");
                int idx = _gridRules.Rows.Add(kv.Key, saved, dec.SwedishLabel);
                if (dec.OverriddenAllowlist)
                    _gridRules.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 215, 215);
            }
        }

        private AuditVerifyResult VerifyChainSafe()
        {
            try { return _audit.VerifyChain(); }
            catch (Exception ex) { return new AuditVerifyResult { Valid = false, Message = "Could not verify the log chain: " + ex.Message }; }
        }

        private async void UpdateAuditView(bool showPopup)
        {
            AuditVerifyResult vr = _lastVerify;
            if (showPopup)
            {
                if (_auditVerifyBusy) return;
                _auditVerifyBusy = true;
                _lblLogVerify.Text = "Verifying the log chain...";
                try
                {
                    var data = await Task.Run(() => Tuple.Create(VerifyChainSafe(), SafeScan("Log reading", () => _audit.ReadAll(250), new List<AuditEntry>())));
                    vr = _lastVerify = data.Item1;
                    _lastAuditEntries = data.Item2;
                }
                catch (Exception ex) { vr = new AuditVerifyResult { Valid = false, Message = ex.Message }; }
                finally { _auditVerifyBusy = false; }
                if (_exiting) return;
            }
            if (vr == null) return;
            _lblLogVerify.Text = vr.Valid ? ("✓ " + vr.Message) : ("✗ " + vr.Message);
            _lblLogVerify.ForeColor = vr.Valid ? Color.FromArgb(13, 100, 50) : RetroColors.LockdownRed;

            var entries = _lastAuditEntries ?? new List<AuditEntry>();
            _gridLog.Rows.Clear();
            for (int i = entries.Count - 1; i >= 0; i--)
            {
                var e = entries[i];
                if (e == null) continue;
                string h = e.entry_hash != null && e.entry_hash.Length > 14 ? e.entry_hash.Substring(0, 14) + "..." : e.entry_hash;
                _gridLog.Rows.Add(e.seq, e.ts_local, e.kind, e.action, e.target, e.details, h);
            }
            if (showPopup)
                MessageBox.Show(vr.Message, "Cryptographic Log Integrity", MessageBoxButtons.OK, vr.Valid ? MessageBoxIcon.Information : MessageBoxIcon.Error);
        }

        private void PopulateBaselineView()
        {
            var b = _threatEngine.CurrentBaseline;
            if (b == null)
            {
                _txtBaselineInfo.Text = "No baseline exists yet. It is created automatically on the first full scan.\r\nAfter that, all new Run keys, autostart files and services are flagged.";
                return;
            }
            _txtBaselineInfo.Text =
                "BASELINE ACTIVE\r\n" +
                "Created:         " + b.CreatedAt + "\r\n" +
                "Origin:       " + (b.Origin ?? "Older format") + "\r\n" +
                "Processes:      " + b.ProcessIds.Count + " st\r\n" +
                "Persistence:     " + b.PersistenceIds.Count + " st\r\n" +
                "Shadow-AI/MCP:  " + b.ShadowAiIds.Count + " st\r\n\r\n" +
                "New persistence records since baseline: " + _lastReport.Persistence.Count(x => x.IsNewSinceBaseline) + "\r\n" +
                string.Join("", _lastReport.Persistence.Where(x => x.IsNewSinceBaseline).Take(50).Select(x => "  • [" + x.RiskScore + "] " + x.Source + ": " + x.Name + "\r\n").ToArray()) +
                "\r\nClick 'Save New Baseline Now' to accept the current state.";
        }

        private void WireCard(MetricCard card, string key)
        {
            if (card == null) return;
            string k = key;
            card.MakeClickable("Click to open the list: " + DashboardFilters.DisplayName(k));
            card.CardClicked += (s, e) => OpenCardFilter(k);
        }

        private Control BuildFilterPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 78, Padding = new Padding(8, 6, 8, 6) };

            var btnBack = new RetroButton
            {
                Text = "Back to Overview",
                Size = new Size(140, 28),
                Location = new Point(8, 8)
            };
            btnBack.Click += (s, e) => { _cardFilterKey = null; SwitchTab("Overview"); };
            bar.Controls.Add(btnBack);

            int fx = 156;
            Action<string, int, EventHandler> addFBtn = (txt, w, h) =>
            {
                var b = new RetroButton { Text = txt, Size = new Size(w, 28), Location = new Point(fx, 8) };
                b.Click += h;
                bar.Controls.Add(b);
                fx += w + 6;
            };
            addFBtn("Allow", 82, async (s, e) => await ActOnFilterSelection("allow"));
            addFBtn("Block", 82, async (s, e) => await ActOnFilterSelection("block"));
            addFBtn("Pause", 78, async (s, e) => await ActOnFilterSelection("suspend"));
            addFBtn("Open tab", 94, (s, e) => OpenSelectedFilterTarget());

            _lblFilterBanner = new Label
            {
                Text = "Filter active",
                Location = new Point(8, 44),
                AutoSize = true,
                UseMnemonic = false,
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };
            bar.Controls.Add(_lblFilterBanner);

            _gridFilter = CreateRetroGrid();
            _gridFilter.Columns.Add("Type", "Type");
            _gridFilter.Columns.Add("Name", "Name");
            _gridFilter.Columns.Add("Category", "Category");
            _gridFilter.Columns.Add("Verdict", "Verdict");
            _gridFilter.Columns.Add("Risk", "Risk");
            _gridFilter.Columns.Add("Details", "Details");
            _gridFilter.Columns["Type"].FillWeight = 60;
            _gridFilter.Columns["Name"].FillWeight = 120;
            _gridFilter.Columns["Category"].FillWeight = 80;
            _gridFilter.Columns["Verdict"].FillWeight = 60;
            _gridFilter.Columns["Risk"].FillWeight = 60;
            _gridFilter.Columns["Details"].FillWeight = 260;
            _gridFilter.CellDoubleClick += (s, e) =>
            {
                if (e.RowIndex < 0) return;
                var it = _gridFilter.Rows[e.RowIndex].Tag as DashboardItem;
                if (it != null && !string.IsNullOrEmpty(it.TargetTab) && it.TargetTab != "Overview" && _pages.ContainsKey(it.TargetTab))
                    SwitchTab(it.TargetTab);
            };

            root.Controls.Add(_gridFilter);
            root.Controls.Add(bar);
            return root;
        }

        private void OpenCardFilter(string key)
        {
            _cardFilterKey = key;
            PopulateFilterGrid();
            SwitchTab("Filter list");
            if (_navButtons.ContainsKey("Overview"))
            {
                _navButtons["Overview"].IsActiveTab = true;
                _navButtons["Overview"].Invalidate();
            }
        }

        private void PopulateFilterGrid()
        {
            if (_gridFilter == null || _cardFilterKey == null) return;
            var items = DashboardFilters.Select(_lastReport, _cardFilterKey);
            _lblFilterBanner.Text = DashboardFilters.BannerText(_lastReport, _cardFilterKey, items.Count);
            _gridFilter.Rows.Clear();
            foreach (var it in items)
            {
                int idx = _gridFilter.Rows.Add(it.Type, it.Name, it.Category, it.Verdict, it.Risk, it.Details);
                _gridFilter.Rows[idx].Tag = it;
                if (it.Risk != null && (it.Risk.StartsWith("HIGH") || it.Risk.StartsWith("CRITICAL") || it.Verdict == "unsafe"))
                    _gridFilter.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 210);
            }
            if (items.Count == 0)
            {
                int idx = _gridFilter.Rows.Add("", "There are currently no items in this category.", "", "", "", "");
                _gridFilter.Rows[idx].DefaultCellStyle.ForeColor = RetroColors.TextMuted;
            }
            else if (_gridFilter.Rows.Count > 0)
            {
                _gridFilter.ClearSelection();
                _gridFilter.Rows[0].Selected = true;
            }
        }

        private void OpenSelectedFilterTarget()
        {
            if (_gridFilter == null || _gridFilter.SelectedRows.Count == 0) return;
            var it = _gridFilter.SelectedRows[0].Tag as DashboardItem;
            if (it != null && !string.IsNullOrEmpty(it.TargetTab) && it.TargetTab != "Overview" && _pages.ContainsKey(it.TargetTab))
                SwitchTab(it.TargetTab);
        }

        private ProcessFinding ResolveProcessFromFilterItem(DashboardItem it)
        {
            if (it == null) return null;
            var pf = it.Source as ProcessFinding;
            if (pf != null) return pf;
            var al = it.Source as ThreatAlert;
            if (al != null && _lastReport != null && _lastReport.Processes != null)
            {
                if (al.SourcePid > 0)
                {
                    var byPid = _lastReport.Processes.FirstOrDefault(p => p.Pid == al.SourcePid);
                    if (byPid != null) return byPid;
                }
                if (!string.IsNullOrEmpty(al.SourceProcessName))
                {
                    var byName = _lastReport.Processes.FirstOrDefault(p => string.Equals(p.Name, al.SourceProcessName, StringComparison.OrdinalIgnoreCase));
                    if (byName != null) return byName;
                }
            }
            var nf = it.Source as NetworkFinding;
            if (nf != null && _lastReport != null && _lastReport.Processes != null)
                return _lastReport.Processes.FirstOrDefault(p => p.Pid == nf.Pid);
            return null;
        }

        private async Task ActOnFilterSelection(string action)
        {
            if (_gridFilter == null || _gridFilter.SelectedRows.Count == 0) return;
            var it = _gridFilter.SelectedRows[0].Tag as DashboardItem;
            var pf = ResolveProcessFromFilterItem(it);
            if (pf == null)
            {
                MessageBox.Show("Select a process or process-linked alert to " + action + ", or click Open tab to inspect this item.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (pf.IsSelfProtected && (action == "block" || action == "suspend"))
            {
                MessageBox.Show("The process is system protected and cannot be blocked.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (action == "allow" || action == "block")
            {
                if (!EnsurePolicyWritable(true)) return;
                if (!RequireAdminAuthIfEnabled((action == "allow" ? "Allow " : "Block ") + pf.Name, AdminGate.EditRule)) return;
            }
            if (action == "allow")
            {
                _policy.SetAllow(pf.Id, "trovardig", pf.Sha256);
                _audit.Append("policy", "ALLOWLIST", pf.Name, "Allowed from review list (ID: " + pf.Id + ")");
            }
            else if (action == "block")
            {
                _policy.SetBlock(pf.Id);
                if (NativeProcessOps.SuspendProcess(pf.Pid)) _procGuard.SuspendedPids.Add(pf.Pid);
                _audit.Append("policy", "BLOCK", pf.Name, "Blocked & Paused from review list (PID " + pf.Pid + ")");
            }
            else if (action == "suspend")
            {
                if (NativeProcessOps.SuspendProcess(pf.Pid)) _procGuard.SuspendedPids.Add(pf.Pid);
                _audit.Append("process", "SUSPEND", pf.Name, "Paused from review list (PID " + pf.Pid + ")");
            }
            await RunScanAsync(true);
            PopulateFilterGrid();
        }

        private void OnNeedsReviewClicked()
        {
            if (_policy != null && _policy.Settings != null && _policy.Settings.TotalLockdownActive)
            {
                MessageBox.Show("Total AI Lockdown is currently active. Click END LOCKDOWN to restore your saved rules.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var summary = DashboardFilters.ComputeNeedsReview(_lastReport);
            if (!summary.NeedsReview)
            {
                MessageBox.Show("All clear — nothing needs review right now.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (summary.Causes.Count == 1)
            {
                JumpToReviewCause(summary.Causes[0]);
                return;
            }
            using (var dlg = new Form())
            {
                dlg.Text = "Needs review — " + AppMeta.Name;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.MinimizeBox = false; dlg.MaximizeBox = false;
                dlg.BackColor = RetroColors.Bg;
                dlg.ClientSize = new Size(440, 74 + summary.Causes.Count * 42);
                dlg.Controls.Add(new Label { Text = "Choose what you want to review and act on:", Location = new Point(14, 14), AutoSize = true, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) });
                int y = 44;
                NeedsReviewCause chosen = null;
                foreach (var cause in summary.Causes)
                {
                    var cLocal = cause;
                    dlg.Controls.Add(new Label { Text = cLocal.Label + " (" + cLocal.Count + ")", Location = new Point(16, y + 6), AutoSize = true, Font = new Font("Segoe UI", 9f) });
                    var b = new RetroButton { Text = "Review", Size = new Size(92, 28), Location = new Point(332, y), BackColor = RetroColors.BadgeYellow };
                    b.Click += (s, e) => { chosen = cLocal; dlg.DialogResult = DialogResult.OK; dlg.Close(); };
                    dlg.Controls.Add(b);
                    y += 42;
                }
                if (dlg.ShowDialog(this) == DialogResult.OK && chosen != null)
                    JumpToReviewCause(chosen);
            }
        }

        private void JumpToReviewCause(NeedsReviewCause c)
        {
            if (c == null) return;
            if (c.Key == "unsafe_procs" || c.Key == "high_procs")
            {
                if (_txtSearchProcs != null) _txtSearchProcs.Text = "";
                if (_chkProcOnlyRisky != null) _chkProcOnlyRisky.Checked = true;
                PopulateProcessGrid();
                SwitchTab("Processes");
                if (_gridProcs != null && _gridProcs.Rows.Count > 0)
                {
                    _gridProcs.ClearSelection();
                    _gridProcs.Rows[0].Selected = true;
                }
                return;
            }
            if (c.Key == "pending_mcp")
            {
                OpenMcpGateTab();
                return;
            }
            if (c.Key == "unsafe_models")
            {
                SwitchTab("Models & MCP");
                return;
            }
            OpenCardFilter(string.IsNullOrEmpty(c.FilterKey) ? DashboardFilters.Hogrisk : c.FilterKey);
        }

        private static DataGridView CreateRetroGrid()
        {
            var g = new DataGridView
            {
                Dock = DockStyle.Fill,
                BackgroundColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                ReadOnly = true,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false,
                RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                Font = new Font("Segoe UI", 8.8f)
            };
            g.ColumnHeadersDefaultCellStyle.BackColor = RetroColors.Bg;
            g.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 8.8f, FontStyle.Bold);
            g.EnableHeadersVisualStyles = false;
            return g;
        }
    }
}
