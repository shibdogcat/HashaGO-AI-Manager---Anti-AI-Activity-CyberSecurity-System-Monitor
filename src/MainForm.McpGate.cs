using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public partial class MainForm
    {
        private McpGateEngine _mcpGate;
        private TabControl _modelsMcpTabs;
        private TabPage _tpMcpGate;
        private DataGridView _gridMcpGate;
        private Label _lblMcpGateStatus;
        private Panel _pnlHeldBanner;
        private Label _lblHeldInfo;
        private ComboBox _cmbMcpGateMode;
        private CheckBox _chkMcpGateEgress;

        private void InitMcpGate()
        {
            _mcpGate = new McpGateEngine(_baseDir, _audit);
            SyncMcpGateSettings();
            _mcpGate.EmitSiemAlert = a => { if (_siem != null) _siem.RecordExternalAlert(a); };
            _mcpGate.OnGateAction = res =>
            {
                if (IsHandleCreated && !IsDisposed)
                {
                    try
                    {
                        BeginInvoke((Action)(() =>
                        {
                            PopulateMcpGateGrid();
                            if (res.Action == "Suspended" || res.Action == "Terminated" || res.RuleId == "HG-MCP-006" || res.RuleId == "HG-MCP-007")
                            {
                                ShowTrayMcpNotice("MCP Gate: " + res.Action, res.Reason);
                            }
                        }));
                    }
                    catch { }
                }
            };
            _mcpGate.OnNewServerDetected = entry =>
            {
                if (IsHandleCreated && !IsDisposed)
                {
                    try
                    {
                        BeginInvoke((Action)(() =>
                        {
                            PopulateMcpGateGrid();
                            string msg = "A new MCP server was added to " + entry.ClientName + ": " + entry.ServerName + ". It is blocked from the internet until you review it.";
                            ShowTrayMcpNotice("New MCP server added", msg);
                        }));
                    }
                    catch { }
                }
            };
            _mcpGate.OnConfigFileChanged = path =>
            {
                if (IsHandleCreated && !IsDisposed)
                {
                    try { BeginInvoke((Action)PopulateMcpGateGrid); } catch { }
                }
            };
            _mcpGate.StartWatchers();
        }

        private void SyncMcpGateSettings()
        {
            if (_mcpGate == null || _policy == null || _policy.Settings == null) return;
            _mcpGate.Mode = McpGateModes.Normalize(_policy.Settings.McpGateMode);
            _mcpGate.EgressDenyPending = _policy.Settings.McpGateEgressDenyPending;
            _mcpGate.TotalLockdownActive = _policy.Settings.TotalLockdownActive;
            _mcpGate.TerminateOnLockdown = _policy.Settings.TerminateOnLockdown;
        }

        private void ShowTrayMcpNotice(string title, string body)
        {
            try
            {
                if (_trayIcon != null && _trayIcon.Visible)
                {
                    _trayIcon.BalloonTipTitle = title;
                    _trayIcon.BalloonTipText = body.Length > 240 ? body.Substring(0, 237) + "..." : body;
                    _trayIcon.BalloonTipIcon = ToolTipIcon.Warning;
                    _trayIcon.ShowBalloonTip(7000);
                }
            }
            catch { }
        }

        private void OpenMcpGateTab()
        {
            SwitchTab("Models & MCP");
            if (_modelsMcpTabs != null && _tpMcpGate != null)
                _modelsMcpTabs.SelectedTab = _tpMcpGate;
        }

        private TabPage BuildMcpGateTabPage()
        {
            _tpMcpGate = new TabPage("MCP Gate (Pre-Approval)") { BackColor = RetroColors.Bg };

            var topBar = new BevelPanel { Dock = DockStyle.Top, Height = 86, Padding = new Padding(8, 6, 8, 6) };
            _lblMcpGateStatus = new Label
            {
                Text = "MCP Gate: loading...",
                Location = new Point(10, 8),
                AutoSize = true,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
            };
            var lblLimits = new Label
            {
                Text = "Runs in user mode: static scans can miss obfuscated code, and suspending a fast payload can lose a race — egress blocking is the strongest protection.",
                Location = new Point(10, 28),
                AutoSize = true,
                ForeColor = RetroColors.TextMuted,
                Font = new Font("Segoe UI", 8.2f)
            };

            int bx = 10;
            var btnReview = new RetroButton { Text = "Review selected", Location = new Point(bx, 50), Size = new Size(135, 28), BackColor = RetroColors.BadgeYellow, Font = new Font("Segoe UI", 8.8f, FontStyle.Bold) };
            btnReview.Click += (s, e) => OpenSelectedMcpReview();
            bx += 143;

            var btnApproveSafe = new RetroButton { Text = "Approve safe ones", Location = new Point(bx, 50), Size = new Size(145, 28), BackColor = RetroColors.BadgeMint };
            btnApproveSafe.Click += (s, e) =>
            {
                if (_mcpGate == null) return;
                int count = _mcpGate.GetEntries().Count(x => x.Status == McpApprovalStatus.Pending && x.TrafficLight == McpTrafficLight.Green);
                if (count == 0)
                {
                    MessageBox.Show("There are no green (safe) pending MCP servers to approve right now.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                if (MessageBox.Show("Approve " + count + " pending MCP server(s) with a GREEN pre-flight scan?\r\nYellow and Red servers will remain pending for manual review.", AppMeta.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                    return;
                _mcpGate.ApproveSafeOnes();
                PopulateMcpGateGrid();
                RefreshNeedsReviewBadgeOnly();
            };
            bx += 153;

            var btnBlock = new RetroButton { Text = "Block selected", Location = new Point(bx, 50), Size = new Size(118, 28), BackColor = Color.FromArgb(255, 204, 204) };
            btnBlock.Click += (s, e) =>
            {
                var entry = GetSelectedMcpEntry();
                if (entry == null || _mcpGate == null) return;
                _mcpGate.Block(entry, "Blocked from MCP Gate tab");
                PopulateMcpGateGrid();
                RefreshNeedsReviewBadgeOnly();
            };
            bx += 126;

            var btnCheckMiou = new RetroButton { Text = "Check for MIOU/Beretta", Location = new Point(bx, 50), Size = new Size(170, 28), BackColor = RetroColors.PanelBg };
            btnCheckMiou.Click += (s, e) => RunMiouIocCheckDialog();
            bx += 178;

            var btnRescan = new RetroButton { Text = "Rescan", Location = new Point(bx, 50), Size = new Size(80, 28) };
            btnRescan.Click += (s, e) =>
            {
                if (_mcpGate != null) _mcpGate.RefreshInventory(false);
                PopulateMcpGateGrid();
                RefreshNeedsReviewBadgeOnly();
            };

            topBar.Controls.Add(_lblMcpGateStatus);
            topBar.Controls.Add(lblLimits);
            topBar.Controls.Add(btnReview);
            topBar.Controls.Add(btnApproveSafe);
            topBar.Controls.Add(btnBlock);
            topBar.Controls.Add(btnCheckMiou);
            topBar.Controls.Add(btnRescan);

            // Held/Suspended banner (shown only when a process is currently paused awaiting user decision)
            _pnlHeldBanner = new Panel { Dock = DockStyle.Top, Height = 40, BackColor = Color.FromArgb(255, 204, 204), Visible = false, Padding = new Padding(8, 6, 8, 6) };
            _lblHeldInfo = new Label { Location = new Point(10, 10), AutoSize = true, Font = new Font("Segoe UI", 8.8f, FontStyle.Bold) };
            var btnHeldApprove = new RetroButton { Text = "Approve & Resume", Dock = DockStyle.Right, Width = 140, BackColor = RetroColors.BadgeMint };
            btnHeldApprove.Click += (s, e) => HandleFirstHeldProcess(true);
            var btnHeldKill = new RetroButton { Text = "Block & Terminate", Dock = DockStyle.Right, Width = 140, BackColor = RetroColors.BadgeYellow };
            btnHeldKill.Click += (s, e) => HandleFirstHeldProcess(false);
            _pnlHeldBanner.Controls.Add(_lblHeldInfo);
            _pnlHeldBanner.Controls.Add(btnHeldKill);
            _pnlHeldBanner.Controls.Add(btnHeldApprove);

            _gridMcpGate = CreateRetroGrid();
            _gridMcpGate.Columns.Add("Light", "Scan");
            _gridMcpGate.Columns.Add("Client", "Client");
            _gridMcpGate.Columns.Add("Server", "Server");
            _gridMcpGate.Columns.Add("Status", "Approval");
            _gridMcpGate.Columns.Add("Egress", "Internet");
            _gridMcpGate.Columns.Add("Origin", "Where it comes from");
            _gridMcpGate.Columns.Add("Summary", "Summary");
            _gridMcpGate.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) OpenSelectedMcpReview(); };

            _tpMcpGate.Controls.Add(_gridMcpGate);
            _tpMcpGate.Controls.Add(_pnlHeldBanner);
            _tpMcpGate.Controls.Add(topBar);
            return _tpMcpGate;
        }

        private McpServerEntry GetSelectedMcpEntry()
        {
            if (_gridMcpGate == null || _gridMcpGate.SelectedRows.Count == 0) return null;
            return _gridMcpGate.SelectedRows[0].Tag as McpServerEntry;
        }

        private void HandleFirstHeldProcess(bool approve)
        {
            if (_mcpGate == null) return;
            var held = _mcpGate.GetHeldProcesses();
            if (held.Count == 0) return;
            var h = held[0];
            var entry = _mcpGate.GetEntries().FirstOrDefault(x => string.Equals(x.Id, h.EntryId, StringComparison.OrdinalIgnoreCase));
            if (approve)
            {
                if (entry != null) _mcpGate.Approve(entry, false, "Approved from suspended process banner");
                else _mcpGate.ResumeHeldPid(h.Pid);
            }
            else
            {
                if (entry != null) _mcpGate.Block(entry, "Blocked from suspended process banner");
                else _mcpGate.KillHeldPid(h.Pid);
            }
            PopulateMcpGateGrid();
            RefreshNeedsReviewBadgeOnly();
        }

        private void PopulateMcpGateGrid()
        {
            if (_gridMcpGate == null || _mcpGate == null) return;
            var entries = _mcpGate.GetEntries();
            var held = _mcpGate.GetHeldProcesses();

            int pending = entries.Count(e => e.Status == McpApprovalStatus.Pending);
            int blocked = entries.Count(e => e.Status == McpApprovalStatus.Blocked);
            _lblMcpGateStatus.Text = "MCP Gate: " + McpGateModes.DisplayName(_mcpGate.Mode) +
                "  ·  Watcher: " + _mcpGate.WatcherMode +
                "  ·  " + entries.Count + " server(s) (" + pending + " pending, " + blocked + " blocked)";

            if (held.Count > 0)
            {
                _pnlHeldBanner.Visible = true;
                _lblHeldInfo.Text = "PAUSED ON LAUNCH: " + held[0].ServerName + " (PID " + held[0].Pid + ", " + held[0].ClientName + ") — " + held.Count + " suspended";
            }
            else
            {
                _pnlHeldBanner.Visible = false;
            }

            _gridMcpGate.Rows.Clear();
            foreach (var e in entries.OrderBy(x => x.Status == McpApprovalStatus.Pending ? 0 : (x.Status == McpApprovalStatus.Blocked ? 1 : 2)).ThenBy(x => x.ClientName))
            {
                string lightLabel = e.TrafficLight == McpTrafficLight.Red ? "RED" : (e.TrafficLight == McpTrafficLight.Yellow ? "YELLOW" : "GREEN");
                string statusLabel = e.IsTrustedAndClean && e.Status == McpApprovalStatus.Pending ? "Trusted (info)"
                    : (e.Status == McpApprovalStatus.ApprovedOfflineOnly ? "Approved (offline)" : e.Status);
                string egressLabel = (e.Status == McpApprovalStatus.Approved && !e.HasCompromiseSignal) || e.IsTrustedAndClean ? "Allowed"
                    : (e.FirewallBlocked ? "Blocked (Firewall)" : "Blocked (Runtime)");
                string origin = !string.IsNullOrEmpty(e.UiReason) ? e.UiReason : (e.Provenance != null ? e.Provenance.Summary : "Unknown");
                string summary = !string.IsNullOrEmpty(e.ChangeReason) ? e.ChangeReason : (e.PreFlight != null ? e.PreFlight.Summary : "");

                int idx = _gridMcpGate.Rows.Add(lightLabel, e.ClientName, e.ServerName, statusLabel, egressLabel, origin, summary);
                var row = _gridMcpGate.Rows[idx];
                row.Tag = e;
                if (e.TrafficLight == McpTrafficLight.Red || e.Status == McpApprovalStatus.Blocked || e.HasCompromiseSignal)
                    row.DefaultCellStyle.BackColor = Color.FromArgb(255, 228, 228);
                else if (e.IsTrustedAndClean)
                    row.DefaultCellStyle.BackColor = Color.FromArgb(228, 244, 255);
                else if (e.Status == McpApprovalStatus.Pending || e.TrafficLight == McpTrafficLight.Yellow)
                    row.DefaultCellStyle.BackColor = Color.FromArgb(255, 249, 219);
                else
                    row.DefaultCellStyle.BackColor = Color.FromArgb(228, 249, 234);
            }
        }

        private void OpenSelectedMcpReview()
        {
            var entry = GetSelectedMcpEntry();
            if (entry == null) return;
            ShowMcpReviewDialog(entry);
        }

        private void ShowMcpReviewDialog(McpServerEntry entry)
        {
            if (entry == null || _mcpGate == null) return;
            using (var dlg = new Form())
            {
                dlg.Text = "Review MCP server — " + entry.ServerName;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.MinimizeBox = false;
                dlg.MaximizeBox = false;
                dlg.BackColor = RetroColors.Bg;
                dlg.ClientSize = new Size(640, 470);

                int y = 14;
                string lightText = entry.TrafficLight == McpTrafficLight.Red ? "RED — HIGH RISK"
                    : (entry.TrafficLight == McpTrafficLight.Yellow ? "YELLOW — CAUTION" : "GREEN — NO OBVIOUS FLAGS");
                Color lightBg = entry.TrafficLight == McpTrafficLight.Red ? Color.FromArgb(255, 204, 204)
                    : (entry.TrafficLight == McpTrafficLight.Yellow ? RetroColors.BadgeYellow : RetroColors.BadgeMint);

                var lblHead = new Label
                {
                    Text = entry.ServerName + "  (" + entry.ClientName + ")   [" + lightText + "]",
                    Location = new Point(16, y),
                    AutoSize = true,
                    BackColor = lightBg,
                    Padding = new Padding(6, 3, 6, 3),
                    Font = new Font("Segoe UI", 10f, FontStyle.Bold)
                };
                dlg.Controls.Add(lblHead);
                y += 38;

                var sbPlain = new StringBuilder();
                sbPlain.AppendLine("WHAT IT RUNS:");
                sbPlain.AppendLine("  " + entry.Command + (string.IsNullOrEmpty(entry.ArgsDisplay) ? "" : " " + entry.ArgsDisplay));
                sbPlain.AppendLine();
                sbPlain.AppendLine("WHERE IT COMES FROM:");
                sbPlain.AppendLine("  " + (entry.Provenance != null ? entry.Provenance.Summary : "Unknown origin"));
                if (entry.Provenance != null && entry.Provenance.Warnings != null)
                {
                    foreach (var w in entry.Provenance.Warnings) sbPlain.AppendLine("  ! " + w);
                }
                sbPlain.AppendLine();
                sbPlain.AppendLine("PRE-FLIGHT SCAN RESULT:");
                sbPlain.AppendLine("  " + (entry.PreFlight != null ? entry.PreFlight.Summary : "Not scanned"));
                if (entry.PreFlight != null && entry.PreFlight.Findings != null)
                {
                    foreach (var f in entry.PreFlight.Findings)
                        sbPlain.AppendLine("  [" + f.Severity + "] " + f.Reason);
                }
                if (!string.IsNullOrEmpty(entry.InstallScriptRiskReason))
                    sbPlain.AppendLine("  [YELLOW] " + entry.InstallScriptRiskReason);
                if (!string.IsNullOrEmpty(entry.ChangeReason))
                    sbPlain.AppendLine("  [STATUS] " + entry.ChangeReason);

                var txtPlain = new TextBox
                {
                    Multiline = true,
                    ReadOnly = true,
                    ScrollBars = ScrollBars.Vertical,
                    Location = new Point(16, y),
                    Size = new Size(608, 220),
                    BackColor = Color.White,
                    Font = new Font("Segoe UI", 9f),
                    Text = sbPlain.ToString()
                };
                dlg.Controls.Add(txtPlain);
                y += 228;

                // Technical Details expander (collapsed by default so there is no jargon by default)
                var txtTech = new TextBox
                {
                    Multiline = true,
                    ReadOnly = true,
                    ScrollBars = ScrollBars.Vertical,
                    Location = new Point(16, y + 30),
                    Size = new Size(608, 130),
                    BackColor = Color.FromArgb(245, 245, 245),
                    Font = new Font("Consolas", 8.5f),
                    Visible = false,
                    Text = "Config file:   " + entry.ConfigPath + "\r\n" +
                           "Resolved exe:  " + (string.IsNullOrEmpty(entry.ResolvedExePath) ? "(unresolved)" : entry.ResolvedExePath) + "\r\n" +
                           "Exe SHA-256:   " + (string.IsNullOrEmpty(entry.ExeSha256) ? "(n/a)" : entry.ExeSha256) + "\r\n" +
                           "Local venv:    " + (string.IsNullOrEmpty(entry.LocalVenvExePath) ? "(none)" : entry.LocalVenvExePath) + "\r\n" +
                           "Env key names: " + (entry.EnvKeys.Count > 0 ? string.Join(", ", entry.EnvKeys.ToArray()) : "(none)") + " (values are never read or stored)\r\n" +
                           "Package:       " + (string.IsNullOrEmpty(entry.PackageManager) ? "(none)" : entry.PackageManager + " " + entry.PackageName + " @ " + (string.IsNullOrEmpty(entry.PackageVersion) ? "UNPINNED" : entry.PackageVersion)) + "\r\n" +
                           "Fingerprint:   " + entry.Fingerprint
                };
                var btnDetails = new RetroButton { Text = "Show technical details ▾", Location = new Point(16, y), Size = new Size(185, 24) };
                btnDetails.Click += (s, e) =>
                {
                    bool show = !txtTech.Visible;
                    txtTech.Visible = show;
                    btnDetails.Text = show ? "Hide technical details ▴" : "Show technical details ▾";
                    dlg.ClientSize = new Size(640, show ? 605 : 470);
                };
                dlg.Controls.Add(btnDetails);
                dlg.Controls.Add(txtTech);

                var lblHonest = new Label
                {
                    Text = "Limit: static scans can miss obfuscated code. 'Approve offline only' lets this server run locally while keeping it blocked from the internet.",
                    Location = new Point(16, 382),
                    Size = new Size(608, 30),
                    ForeColor = RetroColors.TextMuted,
                    Font = new Font("Segoe UI", 8.2f)
                };
                dlg.Controls.Add(lblHonest);

                var pnlBtns = new Panel { Dock = DockStyle.Bottom, Height = 52, Padding = new Padding(14, 8, 14, 8), BackColor = RetroColors.PanelBg };
                var btnApprove = new RetroButton { Text = "Approve", Location = new Point(16, 8), Size = new Size(140, 36), BackColor = RetroColors.BadgeMint, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
                var btnOffline = new RetroButton { Text = "Approve offline only", Location = new Point(168, 8), Size = new Size(205, 36), BackColor = RetroColors.BadgeYellow, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
                var btnBlock = new RetroButton { Text = "Block", Location = new Point(385, 8), Size = new Size(125, 36), BackColor = Color.FromArgb(255, 204, 204), Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
                var btnClose = new RetroButton { Text = "Cancel", Location = new Point(522, 8), Size = new Size(100, 36) };

                btnApprove.Click += (s, e) =>
                {
                    if (entry.TrafficLight == McpTrafficLight.Red)
                    {
                        var confirm = MessageBox.Show(
                            "WARNING: This server has RED high-risk findings in its pre-flight scan or provenance.\r\n\r\n" +
                            "Approving it allows it to run with internet access.\r\nAre you sure you want to 'Approve anyway'?",
                            "High-Risk MCP Server — Second Confirmation",
                            MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                        if (confirm != DialogResult.Yes) return;
                    }
                    _mcpGate.Approve(entry, false, "Approved via review dialog");
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };
                btnOffline.Click += (s, e) =>
                {
                    if (entry.TrafficLight == McpTrafficLight.Red)
                    {
                        var confirm = MessageBox.Show(
                            "This server has RED high-risk findings. Even offline, a malicious local server can read local files.\r\nApprove offline only anyway?",
                            "High-Risk MCP Server — Second Confirmation",
                            MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                        if (confirm != DialogResult.Yes) return;
                    }
                    _mcpGate.Approve(entry, true, "Approved offline-only via review dialog");
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };
                btnBlock.Click += (s, e) =>
                {
                    _mcpGate.Block(entry, "Blocked via review dialog");
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };
                btnClose.Click += (s, e) => dlg.Close();

                pnlBtns.Controls.Add(btnApprove);
                pnlBtns.Controls.Add(btnOffline);
                pnlBtns.Controls.Add(btnBlock);
                pnlBtns.Controls.Add(btnClose);
                dlg.Controls.Add(pnlBtns);

                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    PopulateMcpGateGrid();
                    RefreshNeedsReviewBadgeOnly();
                }
            }
        }

        private void MaybeShowMcpFirstRunWizard()
        {
            if (_mcpGate == null || _policy == null || _policy.Settings == null) return;
            if (_policy.Settings.McpGateWizardShown) return;
            var pending = _mcpGate.GetEntries().Where(e => e.Status == McpApprovalStatus.Pending && !e.IsTrustedAndClean).ToList();
            if (pending.Count == 0) return;

            _policy.Settings.McpGateWizardShown = true;
            try { _policy.Save(); } catch { }

            using (var dlg = new Form())
            {
                dlg.Text = "MCP Gate — Review Your MCP Servers";
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.MinimizeBox = false;
                dlg.MaximizeBox = false;
                dlg.BackColor = RetroColors.Bg;
                dlg.ClientSize = new Size(640, 400);

                dlg.Controls.Add(new Label
                {
                    Text = "We found " + pending.Count + " MCP server(s). Here's what each is and where it comes from:",
                    Location = new Point(16, 14),
                    AutoSize = true,
                    Font = new Font("Segoe UI", 10f, FontStyle.Bold)
                });
                dlg.Controls.Add(new Label
                {
                    Text = "Unapproved servers are blocked from the internet by default until you review them. Stars and forks on GitHub prove nothing.",
                    Location = new Point(16, 38),
                    AutoSize = true,
                    ForeColor = RetroColors.TextMuted,
                    Font = new Font("Segoe UI", 8.5f)
                });

                var grid = CreateRetroGrid();
                grid.Location = new Point(16, 66);
                grid.Size = new Size(608, 256);
                grid.Dock = DockStyle.None;
                grid.Columns.Add("Light", "Scan");
                grid.Columns.Add("Client", "Client");
                grid.Columns.Add("Server", "Server");
                grid.Columns.Add("Origin", "Where it comes from");
                foreach (var p in pending)
                {
                    int idx = grid.Rows.Add(p.TrafficLight.ToUpperInvariant(), p.ClientName, p.ServerName, p.Provenance != null ? p.Provenance.Summary : "Unknown");
                    grid.Rows[idx].Tag = p;
                }
                dlg.Controls.Add(grid);

                var btnApproveSafe = new RetroButton { Text = "Approve safe ones", Location = new Point(16, 338), Size = new Size(165, 36), BackColor = RetroColors.BadgeMint, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
                btnApproveSafe.Click += (s, e) =>
                {
                    int n = _mcpGate.ApproveSafeOnes();
                    MessageBox.Show("Approved " + n + " green MCP server(s).", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    PopulateMcpGateGrid();
                    RefreshNeedsReviewBadgeOnly();
                    dlg.Close();
                };

                var btnReviewOne = new RetroButton { Text = "Review selected", Location = new Point(193, 338), Size = new Size(150, 36), BackColor = RetroColors.BadgeYellow };
                btnReviewOne.Click += (s, e) =>
                {
                    if (grid.SelectedRows.Count == 0) return;
                    var entry = grid.SelectedRows[0].Tag as McpServerEntry;
                    if (entry != null) ShowMcpReviewDialog(entry);
                };

                var btnLater = new RetroButton { Text = "Review later", Location = new Point(494, 338), Size = new Size(130, 36) };
                btnLater.Click += (s, e) => dlg.Close();

                dlg.Controls.Add(btnApproveSafe);
                dlg.Controls.Add(btnReviewOne);
                dlg.Controls.Add(btnLater);
                dlg.ShowDialog(this);
            }
        }

        private void RunMiouIocCheckDialog()
        {
            var checker = new MiouIocChecker
            {
                GetProcesses = () => _lastReport != null && _lastReport.Processes != null ? _lastReport.Processes : new List<ProcessFinding>(),
                GetNetwork = () => _lastReport != null && _lastReport.Network != null ? _lastReport.Network : new List<NetworkFinding>()
            };
            var report = checker.RunCheck();

            using (var dlg = new Form())
            {
                dlg.Text = "MIOU / Beretta Post-Compromise Check — " + AppMeta.Name;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.MinimizeBox = false;
                dlg.MaximizeBox = false;
                dlg.BackColor = RetroColors.Bg;
                dlg.ClientSize = new Size(640, 440);

                var sb = new StringBuilder();
                sb.AppendLine(report.Guidance);
                sb.AppendLine();
                sb.AppendLine("CHECKS PERFORMED:");
                foreach (var c in report.ChecksPerformed) sb.AppendLine("  • " + c);
                sb.AppendLine();
                if (report.Findings.Count > 0)
                {
                    sb.AppendLine("FINDINGS (" + report.Findings.Count + "):");
                    foreach (var f in report.Findings)
                        sb.AppendLine("  [" + f.Severity + "][" + f.Category + "] " + f.Indicator + " -> " + f.TargetPath + " (" + f.Details + ")");
                }

                var txt = new TextBox
                {
                    Multiline = true,
                    ReadOnly = true,
                    ScrollBars = ScrollBars.Vertical,
                    Location = new Point(16, 16),
                    Size = new Size(608, 355),
                    BackColor = report.IsCompromisedSuspected ? Color.FromArgb(255, 236, 236) : Color.White,
                    Font = new Font("Segoe UI", 9f),
                    Text = sb.ToString()
                };
                dlg.Controls.Add(txt);

                string qDir = Path.Combine(_baseDir, "quarantine", "miou");
                var btnDryRun = new RetroButton { Text = "Quarantine (Dry Run)", Location = new Point(16, 384), Size = new Size(165, 36), BackColor = RetroColors.BadgeYellow, Enabled = report.Findings.Any(f => f.QuarantinableFile) };
                btnDryRun.Click += (s, e) =>
                {
                    MessageBox.Show(MiouIocChecker.QuarantineFiles(report, qDir, true, _audit), "Quarantine Dry Run", MessageBoxButtons.OK, MessageBoxIcon.Information);
                };

                var btnQuarantine = new RetroButton { Text = "Quarantine files", Location = new Point(193, 384), Size = new Size(150, 36), BackColor = Color.FromArgb(255, 204, 204), Enabled = report.Findings.Any(f => f.QuarantinableFile) };
                btnQuarantine.Click += (s, e) =>
                {
                    if (MessageBox.Show("Move suspected MIOU file(s) to " + qDir + "? Nothing is deleted.", AppMeta.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                    MessageBox.Show(MiouIocChecker.QuarantineFiles(report, qDir, false, _audit), "Quarantine Result", MessageBoxButtons.OK, MessageBoxIcon.Information);
                };

                var btnClose = new RetroButton { Text = "Close", Location = new Point(514, 384), Size = new Size(110, 36) };
                btnClose.Click += (s, e) => dlg.Close();

                dlg.Controls.Add(btnDryRun);
                dlg.Controls.Add(btnQuarantine);
                dlg.Controls.Add(btnClose);
                dlg.ShowDialog(this);
            }
        }

        private void RefreshNeedsReviewBadgeOnly()
        {
            if (_lastReport != null && _mcpGate != null)
            {
                _lastReport.McpGateEntries = _mcpGate.GetEntries();
                var nrSummary = DashboardFilters.ComputeNeedsReview(_lastReport);
                bool needsLook = nrSummary.NeedsReview;
                if (_lblFackBadge != null)
                {
                    _lblFackBadge.Text = needsLook ? ("Needs review (" + nrSummary.TotalCount + ")") : "All clear";
                    _lblFackBadge.BackColor = needsLook ? RetroColors.BadgeYellow : RetroColors.BadgeMint;
                }
            }
        }
    }
}
