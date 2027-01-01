# Changelog

Matches the changelog built into the app (`src/ChangelogData.cs`). Older entries describe the state at that version. Versions before 3.2.0 were developed privately and had a Swedish interface.

## Unreleased

- Nothing yet.

## v3.2.3 (2027-01-01)

- **MCP Gate (Pre-Approval Protection):** Tailored protection against trojanized MCP servers that run code on launch before tool approval prompts (CSA MIOU research note). Inventories and fingerprints servers across Claude Desktop, Claude Code, Cursor, VS Code, Cline/Roo, Windsurf, Kimi, Gemini CLI, and `.mcp.json` (env key names only, never values), watches configs with `FileSystemWatcher`, and monitors process trees via WMI `Win32_ProcessStartTrace` (with 250 ms polling fallback).
- **Egress deny by default for unknown servers:** Blocks outbound internet access for unapproved, blocked, and offline-only MCP servers via Windows Firewall (including venv/repo-local interpreters) and runtime process-tree connection blocking that catches hard-coded IP DNS bypasses.
- **Trusted source tier:** Verified official vendor packages and repos (`@modelcontextprotocol/*`, `@stripe/*`, Anthropic, GitHub, Microsoft, Cloudflare, Notion, etc. in editable `trusted-mcp-sources.json`) run normally without egress blocking or suspension unless a concrete compromise signal appears (IOC hit, RED pre-flight scan, runtime behavior rule, changed hash/code, or typosquat/lookalike). Identity is verified by npm scope, git remote owner, or exact package — never by server name alone.
- **Pre-flight static scanner & provenance:** Statically scans Python/Node startup code and local imports without running anything; shows Green/Yellow/Red traffic lights, local `.git/config` provenance, unpinned `npx`/`uvx`/`docker` install-script warnings, and a plain-English review dialog with **Approve**, **Approve offline only**, and **Block**, plus a first-run review wizard and tray notifications.
- **One-click MIOU/Beretta post-compromise check:** Checks `%LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll`, HKCU `CLSID\*\InprocServer32` COM hijacks, `rundll32` ordinal `#3`, `python -> python` stdin chains, and IOC domains/IP in connections and DNS cache, with Dry-Run Quarantine (never auto-deletes). Added Sigma rules `SIGMA-MCP-001..003`, MIOU IOC blocklist entries, MITRE ATLAS/OWASP tags, and 12 new self-tests (165 total).
- **Honest limits:** Runs in user mode; static scans can miss obfuscated code and process suspension can lose a race with instant startup payloads — egress blocking is the strongest control.

## v3.2.2 (2027-01-01)

- **System Monitor labels:** Renamed **Internal AI** to **Local AI** and **External AI** to **Cloud AI** in the HUD, self-tests and documentation.
- **Full Cleaner port:** Added user & admin CrashDumps/WER cleanup, opt-in Recycle Bin emptying (size preview + confirmation), editable background app closer (hard-coded protected list + windowed-app confirmation), memory working-set trim & admin standby purge, admin drive optimization (`defrag C: /O`), undoable High/Ultimate performance power plan, before/after RAM & C: space stats, Preview-only dry run mode, timestamped run logs, and a **Restart as administrator** button.
- **CPU Optimizer:** New sub-tab under Cleaner to sample top CPU processes (~2 s), lower chosen non-essential background apps to Below Normal, and restore all original priorities with one click. No registry tweaks, no services disabled, nothing automatic.
- **Allowlisted processes & integrity:** Allowlisted processes no longer count toward **High risk** / **Unsafe** or **Needs review** (while staying visible as **Allowed by you** with their original score and reasons), and their routine exposed-port alerts are suppressed. Reverse tunnels, masquerading system processes, and SHA-256 binary changes since allowlisting are never silenced. Added Moonshot AI's EV certificate publisher name to trusted publishers.
- **Clickable Needs review:** Clicking the **Needs review** badge jumps straight to the items requiring action (or opens a cause chooser when multiple causes exist). The KPI Filter list now auto-selects the first item and provides immediate **Allow**, **Block**, **Pause**, and **Open tab** buttons.
- **Self-tests:** 153 built-in self-tests (#144–#153 new).

## v3.2.1 (developer preview) · 2026-12-30 · Rules 2026.12.29-r3 — New photo and updated credit
- **Photo:** The About page shows a new, cleanly cut-out photo of Hashago on the panel background.
- **Credit:** The credit now reads "A tribute to my shiba inu Hashago /shibdog".
- **Installer:** The installer shows the same new photo.

## v3.2.0 (developer preview) · 2026-12-29 · Rules 2026.12.29-r3 — Developer preview: English UI and built-in Cleaner
- **Developer preview:** HashaGO is shared as a ground-zero codebase and UI framework for the community to build on. It is free to fork and open source under the MIT license. It is a starting point, not a finished security product.
- **English:** The user interface, alerts, rules, exported guides and self-tests are now in English. Internal IDs, JSON keys and file names are unchanged.
- **Compatibility:** Baselines, seen threats, countermeasure rules and risk values saved by earlier Swedish versions are still recognized.
- **Cleaner:** A new Cleaner tab brings hashagocleaner into the program. A preview shows what can be removed before anything is deleted. Only fixed temporary and cache locations are touched (user and Windows temp, browser cache, thumbnails, shader cache, update caches, DNS cache). Locked files, links and personal folders are skipped. Every run asks for confirmation, respects the Admin PIN and is written to the audit log.
- **About:** The About page now shows the project credits and a photo of Hasha Go, the shiba inu who inspired the design.
- **Installer:** The installation scripts, README.txt (formerly LASAMIG.txt) and this changelog are in English. uninstall.ps1 now also removes the Startup shortcut.
- **Polish:** The About credits wrap to fit, button labels are no longer clipped, and the hardened install script generated by the app copies README.txt.
- **Docs:** README, contributing guide, security policy, templates and project site are in English.
- **Self-tests:** 143 built-in self-tests (#132–#143 new).

## v3.1.1 (2026-12-29) · Rules 2026.12.29-r2 — Baseline, tunnel rules and linked file integrity
- **Baseline:** An older baseline.json is migrated to baseline-v2.json without changing the original. If no baseline exists, one is created on the first full scan. New Run keys, startup files and services are flagged regardless of name.
- **Startup scoring:** New startup entries get at least 45 points and are weighted by behavior: location, script host, signature, model and tunnel indicators. The assessment column shows the reasons.
- **Catalog signatures:** Windows components signed through a security catalog are now shown as signed.
- **Tunnel rules:** New behavior rules SIGMA-TUN-001 and SIGMA-TUN-002, more known tunnel tools and 52 log rules (six new for tunnels, T1572/T1090). Running tunnel tools appear in SIEM as HG-6001 even without Sysmon.
- **Linked file integrity:** File changes become alerts HG-5001 to HG-5006. Severe changes are logged as THREAT_FIM, counted as High risk and passed to countermeasures. Executable startup files are proposed for quarantine, in dry run by default. The number of dry-run actions is shown.
- **Fewer false alerts:** Windows' own McpManagementService is exempt when path and Microsoft signature match. HG-3001 ignores a known harmless environment-variable expression. The program's own writes and verified upgrades are logged as information.
- **List editors:** The file integrity ignore list and the countermeasure allowlist can be edited under SIEM & Compliance, Settings.
- **Self-tests:** 131 built-in self-tests (#114–#131 new).

## v3.1.0 (2026-12-29) · Rules 2026.12.29-r1 — Safer detection, hardening and SIEM
- **Threat logging:** Detected threats are written once per finding to the hash-chained log and the SIEM stream. A combined notification is shown. Known findings are remembered for seven days and are not repeated after a restart. Scan errors are logged too.
- **Signatures and processes:** Older keys in signatures.toml are read. Python, node and PowerShell count as AI only when the command line suggests it. AI commands in shells are classified as AI scripts.
- **Tunnels:** Tunnel tools and reverse SSH tunnels (ssh -R) in command lines raise alerts.
- **Safer lockdown:** Only confirmed windowless AI processes can be terminated. Helper processes have working timeouts, and firewall and hosts input is validated.
- **Model scanner:** Downloads are scanned first, each folder has its own limit, and an unreadable file no longer stops the scan. More dangerous pickle imports and formats are covered and the namespace( false alert in GGUF is fixed.
- **MCP and persistence:** Support for .claude.json, sturdier command parsing, a fixed baseline for PowerShell profiles and a timeout for schtasks.
- **Scanning:** Deep scans run regularly according to slow_every. Manual scans are queued, and an error in one step does not stop the rest.
- **Admin PIN for critical actions:** Unlocking, rules, settings, quarantine, cluster, SIEM and exit require the Admin PIN or four-eyes lock when enabled, with protection against guessing. PIN protection is stored separately and still applies if the settings file is damaged or deleted. Damaged rule and settings files are not overwritten.
- **Cluster:** The signature covers every message field and weak secrets are rejected. The cluster key is hidden, is shown only after the PIN, and the agent node ID persists.
- **Hardened deployment:** install-hardened-service.ps1 uses language-independent SIDs, works on Swedish Windows and schedules elevated startup only from %ProgramFiles%.
- **New SIEM & compliance tab:** Monitoring modules functionally inspired by Wazuh, with an independent HashaGO implementation. No Wazuh code or rule files are included. The overview has clickable cards that open the matching list.
- **File integrity:** SHA-256 baseline for hosts, startup folders, PowerShell profiles, HashaGO's own files and custom folders, with real-time monitoring and scheduled scans.
- **Configuration assessment:** 34 read-only checks of Windows settings with a score, rationale and suggested remediation.
- **Inventory and vulnerabilities:** Inventory of programs, services, ports and accounts with change alerts. Local vulnerability checks with a 20-CVE starter feed and CISA KEV import.
- **Log rules:** 46 Windows Event Log rules with levels 0–15, correlation and custom rules. Severe alerts are also written as threats.
- **Automatic countermeasures:** Notify, block IP, suspend process, quarantine and total AI lockdown. Dry run is on by default and active actions can be reverted.
- **Compliance and MITRE:** Findings grouped by MITRE ATT&CK and ATLAS tactic and technique and by framework (CIS Controls v8, NIST 800-53, ISO 27001, NIS2, GDPR). HTML or CSV export. The mappings are indicative.
- **Tags:** MITRE ATLAS tags follow 2026.12 and OWASP LLM follows the 2026 numbering.
- **Self-tests:** 113 built-in self-tests (#63–#113 new).

## v3.0.1 (2026-12-24 · Rules 2026.12.24-v3.1) — Grok Bot detection and anti-spoofing
- **Grok Bot detected as external AI:** Grok Bot was removed from the self-protection list and given its own AI signature (`grok bot.exe`, `grokbot.exe`, `grok.exe`). **External AI** lights up **GREEN (ACTIVE)** while Grok Bot runs and **RED (BLOCKED)** when **Block all AI** is active.
- **Anti-spoofing for self-protection:** Self-protection is never granted on process name alone. `hashago-ai-manager.exe` is protected only as its own process (PID) or from the program folder; `hashagoui`/`hashagosysmon` only from `\AppData\Local\HashaGoExpl\` or the program folder; Windows core processes (`svchost`, `lsass`, `csrss`, `explorer` and others) only from `C:\Windows\` (or when the path of a SYSTEM process cannot be read).
- **Shell processes:** `powershell`, `pwsh` and `cmd` were removed from self-protection. AI commands run through PowerShell/cmd are detected; ordinary shell use is not flagged. Folder protection for `\grok bot\` was removed.
- **GUI-safe lockdown:** Grok Bot is never frozen during **Block all AI**; it is isolated on the network instead.
- **Self-tests:** 62 built-in self-tests (#59–#62 new).

## v3.0.0 "NetShield" (2026-12-24 · Rules 2026.12.24-v3)
- **LAN AI scanner (/24):** Scans private RFC1918 networks (ARP + MAC + TCP probes + HTTP fingerprinting) for hidden AI servers and remote ports.
- **Central Controller and client Agent (network kill switch):** Standalone (default, 0 listening ports), Controller or Agent with HMAC-SHA256 signed commands and ±60 s/nonce replay protection.
- **Router / DNS / AD GPO / air-gap export:** OPNsense, pfSense, AdGuard Home, Pi-hole, Windows Server DNS/GPO/WDAC, a hardened deployment script and signed offline air-gap packages.
- **Hardening (Admin PIN / four-eyes lock and SIEM/Syslog):** PBKDF2-SHA256 (100,000 iterations) for the Admin PIN plus the four-eyes principle, and real-time RFC 5424 Syslog/SIEM streaming.
- **New "Network Shield" tab:** Brings together the LAN scanner, cluster and kill switch, network export and hardening.

## v2.2.0 (2026-12-24 · Rules 2026.12.24-r3) — Built-in system monitor (HUD)

### 1. Built-in system monitor (HUD) — a single program
- `hashagosysmon` is now fully built into `hashago-ai-manager.exe` as an integrated floating HUD in moon-black style (`#1C1C1C`, `#33FF66`, `#FF8C24`, `#FF3B30`).
- All real-time gauges are kept: **CPU %**, **GPU %**, **RAM**, **VRAM**, **network speed (↓/↑)** and LEDs for **Internal AI**, **External AI**, **Camera**, **Mic**, **Wi-Fi**, **Ethernet** and **Bluetooth**.
- Clicking the AI rows or double-clicking the HUD brings up the main window. Right-click opens a menu for **Block all AI**, locking the position, moving to the corner and hiding the HUD.
- Controlled with the **HUD: ON/OFF** button in the main window, the tray menu and **Settings**.

### 2. Directly linked AI LEDs — RED (BLOCKED) during total AI lockdown
- When **Block all AI** is enabled, both **Internal AI** and **External AI** switch immediately to **RED (`BLOCKED`)** (no 5-second delay), even if network-isolated windowed apps such as Copilot or Grok Bot remain in memory.
- Normal mode: **GREEN (`ACTIVE`)** for active, unblocked AI; **RED (`BLOCKED`)** when detected AI is suspended or blocked; **GRAY (`OFF`)** when no AI is running. `hashago-ai-manager.exe` is never counted as local AI.

### 3. Autostart and self-tests
- `install.ps1` stops the legacy standalone `hashagosysmon.exe`, removes `hashagosysmon.lnk` from Startup and adds a Startup shortcut for `HashaGO-AI Manager`.
- 44 self-tests (`hashago-ai-manager.exe --self-test`), including 6 new tests for AI LED logic and the integrated HUD.

## v2.1.1 (2026-12-24 · Rules 2026.12.24-r2) — Fast, GUI-safe total AI lockdown and clickable status cards

### 1. "Block all AI" no longer freezes Windows
- **Cause of the stutter in v2.1.0:** Total AI lockdown suspended windowed processes (including 9 Microsoft Copilot processes and the Copilot host) with NtSuspendProcess. Frozen windows stop responding to the Windows window manager, so the whole desktop stuttered. In addition, 35+ firewall commands and 12 DNS lookups ran one after another on the UI thread.
- **GUI-safe lockdown:** Windowed processes (Copilot, WebView2, browsers, Electron/Claude/Kimi, Windows shell processes and others) and any process that owns a window are **never frozen**. They are **isolated on the network** instead (per-program firewall rule + AI ports + DoT 853 + resolved AI IPs + hosts). Only windowless background engines (e.g. ollama/llama-server) are suspended.
- **Windows Defender is protected:** Defender components (e.g. DefenderAiPlatformHost) are never suspended or terminated.
- **Fast and asynchronous:** Enabling and restoring run in the background and the UI stays responsive. All firewall rules are added or removed in **one** PowerShell call (fallback: one netsh script) instead of 35+ separate netsh processes. DNS lookups run in parallel with a 1.5 s cap.
- **Clear summary**, e.g. "3 network-isolated (GUI-safe), 1 suspended (background engines)".
- **Single instance:** A second launch restores and focuses the window that is already open instead of starting a duplicate (also for older versions already running).
- **Fixed hosts path:** Hosts blocking pointed to an incorrect relative path and wrote a stray file in the program folder. It now uses `C:\Windows\System32\drivers\etc\hosts`. (The old stray file is left untouched.)
- Per-program rules for AI programs are now also included when the firewall is updated through UAC.

### 2. Clickable status cards on the Overview
- The status cards (items, trusted, unknown, uncertain, high risk and remote/tunnel) are now clickable, with a hand cursor, a Win95-style hover effect and a tooltip.
- Clicking opens a filtered list of exactly the items the card counts, with a filter banner and a button to show all.
  - Items: all processes + network connections.
  - Trusted / Unknown: processes with that classification.
  - Uncertain: uncertain processes + uncertain model files.
  - High risk: processes with a risk score ≥ 70 + HIGH/CRITICAL alerts.
  - Remote/Tunnel: remote-control processes + tunnel connections.
- The card count and the number of rows come from the same filter logic and always match.

### 3. Self-tests
- 14 new self-tests (GUI-safe suspension, batched firewall scripts, status card filter logic, single instance).

## v2.1.0 (2026-12-24 · Rules 2026.12.24-r1) — Defense in depth against malicious AI

Inspired by established open source frameworks (**MITRE ATLAS 2026.12**, **OWASP Top 10 for LLM / Agentic 2026 / MCP**, **ProtectAI modelscan**, **Trail of Bits fickling**, **JFrog GGUF-SSTI**, **Sysmon/Sigma**, **AdGuard Home / Pi-hole / RethinkDNS / NetGuard**), independently developed in C# / .NET Framework 4.8 x64 with **0 external dependencies** and **100% local operation**.

### 1. Static AI model scanner and quarantine (`ModelScanner.cs`)
- **Pickle / PyTorch (`.pkl`, `.pt`, `.pth`, `.bin`, `.ckpt`, ZIP archives):** A static opcode parser (protocols 0–5) for `GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `INST`, `NEWOBJ` and `BUILD` checked against a strict allowlist. Raises critical alerts for dangerous imports (`os`, `posix`, `nt`, `subprocess`, `eval`, `exec`, `socket`, `ctypes`, `marshal`, `webbrowser` and others) without ever executing the file.
- **GGUF (`.gguf`):** Binary header and KV metadata parser that checks `tokenizer.chat_template` for **Jinja2 SSTI / CVE-2024-34359**.
- **Safetensors, ONNX and Keras (`.h5`/`.keras`):** Validates JSON header size and detects custom operators and dangerous Keras `Lambda` layers.
- **Safe one-click quarantine:** Moves a flagged model file to `quarantine\` with a `.quarantined` extension, a SHA-256 manifest and restore support.

### 2. Local MCP and agent auditor with rug-pull protection (`McpAuditor.cs`)
- Parses MCP configurations (Claude, Cursor, VS Code, Windsurf, Kimi) and agent rule files **100% locally without starting MCP commands**.
- Detects hidden Unicode (zero-width, Trojan Source bidi, Unicode tag block), prompt injection, shell commands and excessive file/network arguments.
- **SHA-256 rug-pull pinning (`mcp-pins.json`):** Raises an immediate critical rug-pull alert (`AML.T0109` / `MCP-03`) if an approved MCP server is changed later.

### 3. Encrypted-DNS-aware blocking (DoH / DoT) (`LockdownEnforcer.cs`)
- Extended total AI lockdown with per-program firewall rules for detected AI binaries, blocking of outbound **port 853 (DNS-over-TLS)**, optional blocking of public **DoH resolvers (TCP/UDP 443)** and firewall rules for resolved IP addresses of major AI domains.
- All rules use the `HashaGO-AI-Lockdown-*` prefix and are fully reverted when lockdown ends.

### 4. LAN, IPv6, UDP and tunnel detector (`NetworkGuard.cs`)
- Extended `GetExtendedTcpTable` + `GetExtendedUdpTable` for both **IPv4 and IPv6 TCP and UDP**.
- Detects AI services bound to `0.0.0.0` / `::` and active reverse tunnels (`ngrok`, `cloudflared`, `frpc`, `bore`, `tailscaled`, `localtunnel`, `ssh -R`).

### 5. Sigma-inspired behavior rules and renamed binaries (`BehaviorRules.cs`)
- Catches AI processes that start `powershell.exe`, `cmd.exe`, `wscript`, `mshta`, `curl` or `certutil`, encoded PowerShell commands (`-enc`) and download cradles.
- Detects renamed system binaries through a PE `OriginalFilename`/`InternalName` mismatch (`SIGMA-AI-003`).
- Optional correlation with Windows Security (`4688`) / Sysmon (`Event ID 1`), with graceful degradation as a standard user.

### 6. Deep persistence and browser extension auditor (`PersistenceAuditor.cs`)
- Audits `Run`/`RunOnce`, Startup folders, scheduled tasks, Windows services, WMI subscriptions and PowerShell profiles (`$PROFILE`).
- Audits browser extensions in **ALL** Chrome/Edge/Brave profiles (`Default`, `Profile *`) for AI links and high-risk permissions (`<all_urls>`, `webRequest`, `clipboardRead`, `nativeMessaging`, `cookies`, `tabs`, `scripting`).

### 7. Export for other devices (`MultiDeviceExporter.cs`)
- New **Other devices** tab with one-click export of ready-made blocklists, firewall scripts, `CHECKSUMS.sha256` and a guide for **Android (RethinkDNS / NetGuard)**, **router/DNS (AdGuard Home, Pi-hole, dnsmasq, Unbound, RPZ, Technitium)**, **Linux (nftables)** and **Windows Firewall (`-Undo`)**.

### 8. Self-hardening, MITRE ATLAS / OWASP tags and program integrity
- Every security alert is tagged with **MITRE ATLAS** and **OWASP** codes.
- A new program integrity check verifies the SHA-256 of `hashago-ai-manager.exe`, `policy.sha256`, `mcp-pins.json` and `audit-chain.jsonl`.
- Extended self-test suite (`--self-test`) with **24 automated security tests**.

---

## v2.0.0 (2026-12-24)
- Temporary total AI lockdown ("Block all AI") that temporarily blocks ALL AI, including allowlisted AI, with automatic restoration of `overrides.json`.
- Real-time process, network, shadow AI and Windows AI protection + a SHA-256-chained SIEM log.
- Classic HashaGO Win95 retro design with a Shiba Inu emblem and 0% telemetry.

## v0.2.0 (2026-12-20)
- Added `signatures.toml`, `overrides.json`, a baseline and tabs for Windows AI, Remote access and Persistence.

## v0.1.1 (2026-12-17)
- First version with basic local AI monitoring and an activity log.
