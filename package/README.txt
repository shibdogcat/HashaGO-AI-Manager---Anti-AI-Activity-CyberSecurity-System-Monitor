HASHAGO AI-MANAGER v3.2.0 — INSTALLATION PACKAGE (DEVELOPER PREVIEW)
Free Anti-AI CyberSecurity System Monitor
"HashaGO AI-Manager" — Free to fork and completely open source!
================================================================================

HashaGO is a ground-zero codebase and UI framework for the community to build
on. Fork it and add your own tools and features. It is a starting point, not a
finished security product, and it is not security certified. MIT license.

Design inspired by my shiba inu Hasha Go <3 thx bbb
/shibdog

INSTALLATION / UPGRADE:
1. Extract the zip file to any folder.
2. Right-click install.ps1 and choose "Run with PowerShell" (or run in a terminal):
     powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
3. The program is installed to:
     %LOCALAPPDATA%\HashaGO-AI Manager\
   Existing rules (overrides.json), signatures (signatures.toml), MCP pins
   (mcp-pins.json), quarantine and SIEM logs are kept automatically on upgrade.

HARDENED DEPLOYMENT (OPTIONAL, REQUIRES ADMINISTRATOR):
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install-hardened-service.ps1
   Copies the program to %ProgramFiles%\HashaGO-AI Manager and schedules
   elevated startup at logon from there. Remove with -RemoveHardening.
   Run the script again after an upgrade.

UNINSTALL:
   powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
   Add -KeepData to remove only the program file and keep rules and logs.

VERIFICATION (CHECKSUMS):
   Check file integrity against CHECKSUMS.sha256 before deploying.
   You can also run 143 built-in security tests directly:
     hashago-ai-manager.exe --self-test

NEW IN v3.2.0:
- Developer preview: HashaGO is shared as a ground-zero codebase and UI framework for the community to build on. It is free to fork and open source under the MIT license. It is a starting point, not a finished security product.
- English: The user interface, alerts, rules, exported guides and self-tests are now in English. Internal IDs, JSON keys and file names are unchanged.
- Compatibility: Baselines, seen threats, countermeasure rules and risk values saved by earlier Swedish versions are still recognized.
- Cleaner: A new Cleaner tab brings hashagocleaner into the program. A preview shows what can be removed before anything is deleted. Only fixed temporary and cache locations are touched (user and Windows temp, browser cache, thumbnails, shader cache, update caches, DNS cache). Locked files, links and personal folders are skipped. Every run asks for confirmation, respects the Admin PIN and is written to the audit log.
- About: The About page now shows the project credits and a photo of Hasha Go, the shiba inu who inspired the design.
- Installer: The installation scripts, README.txt (formerly LASAMIG.txt) and this changelog are in English. uninstall.ps1 now also removes the Startup shortcut.
- Self-tests: 143 built-in self-tests (#132–#143 new).

NEW IN v3.1.1:
- Baseline: An older baseline.json is migrated to baseline-v2.json without changing the original. If no baseline exists, one is created on the first full scan. New Run keys, startup files and services are flagged regardless of name.
- Startup scoring: New startup entries get at least 45 points and are weighted by behavior: location, script host, signature, model and tunnel indicators. The assessment column shows the reasons.
- Catalog signatures: Windows components signed through a security catalog are now shown as signed.
- Tunnel rules: New behavior rules SIGMA-TUN-001 and SIGMA-TUN-002, more known tunnel tools and 52 log rules (six new for tunnels, T1572/T1090). Running tunnel tools appear in SIEM as HG-6001 even without Sysmon.
- Linked file integrity: File changes become alerts HG-5001 to HG-5006. Severe changes are logged as THREAT_FIM, counted as High risk and passed to countermeasures. Executable startup files are proposed for quarantine, in dry run by default. The number of dry-run actions is shown.
- Fewer false alerts: Windows' own McpManagementService is exempt when path and Microsoft signature match. HG-3001 ignores a known harmless environment-variable expression. The program's own writes and verified upgrades are logged as information.
- List editors: The file integrity ignore list and the countermeasure allowlist can be edited under SIEM & Compliance, Settings.
- Self-tests: 131 built-in self-tests (#114–#131 new).

NEW IN v3.1.0:
- Threat logging: Detected threats are written once per finding to the hash-chained log and the SIEM stream. A combined notification is shown. Known findings are remembered for seven days and are not repeated after a restart. Scan errors are logged too.
- Signatures and processes: Older keys in signatures.toml are read. Python, node and PowerShell count as AI only when the command line suggests it. AI commands in shells are classified as AI scripts.
- Tunnels: Tunnel tools and reverse SSH tunnels (ssh -R) in command lines raise alerts.
- Safer lockdown: Only confirmed windowless AI processes can be terminated. Helper processes have working timeouts, and firewall and hosts input is validated.
- Model scanner: Downloads are scanned first, each folder has its own limit, and an unreadable file no longer stops the scan. More dangerous pickle imports and formats are covered and the namespace( false alert in GGUF is fixed.
- MCP and persistence: Support for .claude.json, sturdier command parsing, a fixed baseline for PowerShell profiles and a timeout for schtasks.
- Scanning: Deep scans run regularly according to slow_every. Manual scans are queued, and an error in one step does not stop the rest.
- Admin PIN for critical actions: Unlocking, rules, settings, quarantine, cluster, SIEM and exit require the Admin PIN or four-eyes lock when enabled, with protection against guessing. PIN protection is stored separately and still applies if the settings file is damaged or deleted. Damaged rule and settings files are not overwritten.
- Cluster: The signature covers every message field and weak secrets are rejected. The cluster key is hidden, is shown only after the PIN, and the agent node ID persists.
- Hardened deployment: install-hardened-service.ps1 uses language-independent SIDs, works on Swedish Windows and schedules elevated startup only from %ProgramFiles%.
- New SIEM & compliance tab: Monitoring modules functionally inspired by Wazuh, with an independent HashaGO implementation. No Wazuh code or rule files are included. The overview has clickable cards that open the matching list.
- File integrity: SHA-256 baseline for hosts, startup folders, PowerShell profiles, HashaGO's own files and custom folders, with real-time monitoring and scheduled scans.
- Configuration assessment: 34 read-only checks of Windows settings with a score, rationale and suggested remediation.
- Inventory and vulnerabilities: Inventory of programs, services, ports and accounts with change alerts. Local vulnerability checks with a 20-CVE starter feed and CISA KEV import.
- Log rules: 46 Windows Event Log rules with levels 0–15, correlation and custom rules. Severe alerts are also written as threats.
- Automatic countermeasures: Notify, block IP, suspend process, quarantine and total AI lockdown. Dry run is on by default and active actions can be reverted.
- Compliance and MITRE: Findings grouped by MITRE ATT&CK and ATLAS tactic and technique and by framework (CIS Controls v8, NIST 800-53, ISO 27001, NIS2, GDPR). HTML or CSV export. The mappings are indicative.
- Tags: MITRE ATLAS tags follow 2026.12 and OWASP LLM follows the 2026 numbering.
- Self-tests: 113 built-in self-tests (#63–#113 new).

NEW IN v3.0.1:
- Grok Bot is now detected as external AI: the External AI LED is GREEN (ACTIVE)
  while Grok Bot runs and RED (BLOCKED) during "Block all AI".
- Anti-spoofing: self-protection requires a verified path (C:\Windows\ for Windows
  core processes, the program folder for HashaGO). Renamed AI processes in
  Temp/AppData are detected.
- powershell/pwsh/cmd are no longer self-protected; AI commands through shells are detected.
- Grok Bot is never frozen during lockdown (network-isolated). 62 self-tests.

NEW IN v3.0.0:
- The system monitor (hashagosysmon) is fully built into HashaGO AI-Manager: one
  program instead of two, with all gauges (CPU, GPU, RAM, VRAM, Net,
  Camera, Mic, Wi-Fi, Ethernet, Bluetooth, Internal AI, External AI).
- The AI LEDs (Internal AI & External AI) are directly linked to total AI lockdown
  and immediately turn RED (BLOCKED) when "Block all AI" is active.
- install.ps1 cleans up the legacy standalone hashagosysmon.exe and its old
  Startup shortcut and adds a clean Startup entry for HashaGO AI-Manager.

NEW IN v2.1.1:
- "Block all AI" never freezes windowed programs (Copilot and others). They are
  isolated on the network instead, and lockdown runs in the background.
- The status cards on the Overview are clickable and open exactly the list they count.
- Only one instance can run at a time.

NEW IN v2.1.0:
- Static AI model scanner (Pickle/PyTorch opcodes, GGUF CVE-2024-34359,
  Safetensors, ONNX, Keras Lambda) + safe one-click quarantine.
- Local MCP & agent auditor (hidden Unicode, prompt injection) + SHA-256
  rug-pull pinning (mcp-pins.json).
- Encrypted-DNS-aware blocking (DoT port 853, optional DoH IP blocking,
  per-program rules and resolved AI domain IPs).
- IPv4 + IPv6 TCP/UDP, LAN exposure (0.0.0.0 / ::) & reverse tunnels.
- Sigma behavior rules (AI->PowerShell, -enc, renamed system binaries).
- Deep persistence (Run, scheduled tasks, services, WMI, PowerShell) +
  browser extensions in ALL Chrome/Edge/Brave profiles.
- Export for other devices (Android RethinkDNS/NetGuard, AdGuard Home,
  Pi-hole, dnsmasq, Unbound, RPZ, Technitium, Linux nftables, Windows -Undo).
- MITRE ATLAS & OWASP tags + program integrity verification (SHA-256).

OPERATION AND SECURITY:
- 0% telemetry, 100% local operation on Windows 10/11 (x64).
- 'Block all AI' temporarily blocks ALL AI, including allowlisted AI,
  and restores saved rules automatically when lockdown ends.
