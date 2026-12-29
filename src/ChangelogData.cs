using System;

namespace HashaGoAiManager
{
    public static class ChangelogData
    {
        public static string GetFullChangelog()
        {
            return
@"HASHAGO AI-MANAGER — CHANGELOG
====================================================================

VERSION 3.2.0 (2026-12-29) · Rules 2026.12.29-r3 — Developer preview: English UI and built-in Cleaner
--------------------------------------------------------------------
[1] DEVELOPER PREVIEW: HashaGO is shared as a ground-zero codebase and UI framework for the community to build on. It is free to fork and open source under the MIT license. It is a starting point, not a finished security product.
[2] ENGLISH: The user interface, alerts, rules, exported guides and self-tests are now in English. Internal IDs, JSON keys and file names are unchanged.
[3] COMPATIBILITY: Baselines, seen threats, countermeasure rules and risk values saved by earlier Swedish versions are still recognized.
[4] CLEANER: A new Cleaner tab brings hashagocleaner into the program. A preview shows what can be removed before anything is deleted. Only fixed temporary and cache locations are touched (user and Windows temp, browser cache, thumbnails, shader cache, update caches, DNS cache). Locked files, links and personal folders are skipped. Every run asks for confirmation, respects the Admin PIN and is written to the audit log.
[5] ABOUT: The About page now shows the project credits and a photo of Hasha Go, the shiba inu who inspired the design.
[6] SELF-TESTS: 143 built-in self-tests (#132–#143 new).

VERSION 3.1.1 (2026-12-29) · Rules 2026.12.29-r2 — Baseline, tunnel rules and linked file integrity
--------------------------------------------------------------------
[1] BASELINE: An older baseline.json is migrated to baseline-v2.json without changing the original. If no baseline exists, one is created on the first full scan. New Run keys, startup files and services are flagged regardless of name.
[2] STARTUP SCORING: New startup entries get at least 45 points and are weighted by behavior: location, script host, signature, model and tunnel indicators.
[3] CATALOG SIGNATURES: Windows components signed through a security catalog are now shown as signed.
[4] TUNNEL RULES: New behavior rules SIGMA-TUN-001 and SIGMA-TUN-002, more known tunnel tools and 52 log rules (six new for tunnels, T1572/T1090). Running tunnel tools appear in SIEM as HG-6001 even without Sysmon.
[5] LINKED FILE INTEGRITY: File changes become alerts HG-5001 to HG-5006. Severe changes are logged as THREAT_FIM, counted as High risk and passed to countermeasures. Executable startup files are proposed for quarantine, in dry run by default.
[6] FEWER FALSE ALERTS: Windows' own McpManagementService is exempt when path and Microsoft signature match. HG-3001 ignores a known harmless environment-variable expression. The program's own writes and verified upgrades are logged as information.
[7] LIST EDITORS: The file integrity ignore list and the countermeasure allowlist can be edited under SIEM & Compliance, Settings.
[8] SELF-TESTS: 131 built-in self-tests (#114–#131 new).

VERSION 3.1.0 (2026-12-29) · Rules 2026.12.29-r1 — Safer detection, hardening and SIEM
--------------------------------------------------------------------
[1] THREAT LOGGING: Detected threats are written once per finding to the hash-chained log and the SIEM stream. Known findings are remembered for seven days. Scan errors are logged too.
[2] SIGNATURES AND PROCESSES: Older keys in signatures.toml are read. Python, node and PowerShell count as AI only when the command line suggests it.
[3] TUNNELS: Tunnel tools and reverse SSH tunnels (ssh -R) in command lines raise alerts.
[4] SAFER LOCKDOWN: Only confirmed windowless AI processes can be terminated. Helper processes have working timeouts, and firewall and hosts input is validated.
[5] MODEL SCANNER: Downloads are scanned first, each folder has its own limit, and an unreadable file no longer stops the scan. More dangerous pickle imports are covered and the namespace( false alert in GGUF is fixed.
[6] MCP AND PERSISTENCE: Support for .claude.json, sturdier command parsing, a fixed baseline for PowerShell profiles and a timeout for schtasks.
[7] SCANNING: Deep scans run regularly according to slow_every. Manual scans are queued, and an error in one step does not stop the rest.
[8] ADMIN PIN FOR CRITICAL ACTIONS: Unlocking, rules, settings, quarantine, cluster, SIEM and exit require the Admin PIN or four-eyes lock when enabled, with protection against guessing. PIN protection is stored separately. Damaged rule and settings files are not overwritten.
[9] CLUSTER: The signature covers every message field and weak secrets are rejected. The cluster key is hidden and the agent node ID persists.
[10] HARDENED DEPLOYMENT: install-hardened-service.ps1 uses language-independent SIDs and schedules elevated startup only from %ProgramFiles%.
[11] NEW SIEM & COMPLIANCE TAB: Monitoring modules functionally inspired by Wazuh, with an independent HashaGO implementation. No Wazuh code or rule files are included.
[12] FILE INTEGRITY: SHA-256 baseline for hosts, startup folders, PowerShell profiles, HashaGO's own files and custom folders, with real-time monitoring and scheduled scans.
[13] CONFIGURATION ASSESSMENT: 34 read-only checks of Windows settings with a score, rationale and suggested remediation.
[14] INVENTORY AND VULNERABILITIES: Inventory of programs, services, ports and accounts with change alerts. Local vulnerability checks with a 20-CVE starter feed and CISA KEV import.
[15] LOG RULES: 46 Windows Event Log rules with levels 0–15, correlation and custom rules.
[16] AUTOMATIC COUNTERMEASURES: Notify, block IP, suspend process, quarantine and total AI lockdown. Dry run is on by default and active actions can be reverted.
[17] COMPLIANCE AND MITRE: Findings grouped by MITRE ATT&CK and ATLAS tactic and technique and by framework (CIS Controls v8, NIST 800-53, ISO 27001, NIS2, GDPR). HTML or CSV export. The mappings are indicative.
[18] TAGS: MITRE ATLAS tags follow 2026.12 and OWASP LLM follows the 2026 numbering.
[19] SELF-TESTS: 113 built-in self-tests (#63–#113 new).

VERSION 3.0.1 (2026-12-24) · Rules 2026.12.24-v3.1 — Grok Bot detection and anti-spoofing
--------------------------------------------------------------------
[1] Grok Bot is detected as external AI and is no longer on the self-protection list.
[2] Self-protection is never granted on process name alone. HashaGO processes are protected only from their own folders, and Windows core processes only from C:\Windows\.
[3] powershell, pwsh and cmd were removed from self-protection. AI commands run through a shell are detected; ordinary shell use is not flagged.
[4] Grok Bot is never suspended during lockdown; it is isolated on the network instead.
[5] 62 built-in self-tests.

VERSION 3.0.0 ""NetShield"" (2026-12-24) · Rules 2026.12.24-v3 — Network protection, cluster and hardening
--------------------------------------------------------------------
[1] LAN AI SCANNER (/24): Scans private RFC1918 networks only for AI servers and remote ports.
[2] CONTROLLER AND AGENT: Standalone by default (no listening ports), or Controller/Agent with HMAC-SHA256 signed commands and replay protection.
[3] EXPORT: OPNsense/pfSense, AdGuard Home, Pi-hole, Windows Server DNS RPZ / AD GPO / WDAC, a hardened deployment script and signed air-gap packages.
[4] HARDENING: PBKDF2-SHA256 Admin PIN and four-eyes lock, plus real-time RFC 5424 Syslog/SIEM streaming.
[5] New Network Shield tab.

VERSION 2.2.0 (2026-12-24) · Rules 2026.12.24-r3 — Built-in system monitor (HUD)
--------------------------------------------------------------------
[1] The hashagosysmon HUD (CPU, GPU, RAM, VRAM, network speed, AI, camera and microphone LEDs) now runs inside hashago-ai-manager.exe.
[2] Both AI LEDs turn red (BLOCKED) during total AI lockdown, green (ACTIVE) for active AI and gray (OFF) when idle.
[3] 44 built-in self-tests.

VERSION 2.1.1 (2026-12-24) · Rules 2026.12.24-r2 — Fast, GUI-safe lockdown and clickable status cards
--------------------------------------------------------------------
[1] Windowed processes are never frozen; they are isolated on the network. Only windowless background engines are suspended. Windows Defender components are left alone.
[2] Lockdown runs in the background and firewall rules are applied in a single call.
[3] A second launch focuses the existing window. The hosts file path was fixed.
[4] Status cards on the Overview open a filtered list of exactly the items they count.
[5] 14 new self-tests.

VERSION 2.1.0 (2026-12-24) · Rules 2026.12.24-r1 — Defense in depth against malicious AI
Inspired by MITRE ATLAS, OWASP LLM/Agentic/MCP Top 10, ProtectAI modelscan, Trail of Bits fickling, Sysmon/Sigma and RethinkDNS/AdGuard.
--------------------------------------------------------------------
[1] Static AI model scanner and quarantine for Pickle/PyTorch, GGUF, Safetensors, ONNX and Keras, without executing the file.
[2] Local MCP and agent auditor with SHA-256 pinning in mcp-pins.json to catch later changes (rug pulls).
[3] DoH/DoT-aware blocking. All rules use the HashaGO-AI-Lockdown-* prefix and are removed when lockdown ends.
[4] LAN, IPv6, UDP and reverse tunnel detection.
[5] Sigma-style behavior rules and detection of renamed system binaries.
[6] Deep persistence and browser extension auditing.
[7] Export of blocklists and scripts for Android, routers/DNS, Linux and Windows.
[8] MITRE ATLAS and OWASP tags on alerts, and application integrity verification.

VERSION 2.0.0 (2026-12-24)
--------------------------------------------------------------------
• Temporary total AI lockdown (""Block all AI""), including previously allowed AI. Saved rules are restored afterwards.
• Process, network, shadow AI, Windows AI, remote access and baseline scanning.
• Tamper-evident audit log with a SHA-256 hash chain.
• 0% telemetry, retro Win95 HashaGO design and a Shiba Inu emblem.

VERSION 0.2.0 (2026-12-20)
--------------------------------------------------------------------
• Added signatures.toml, overrides.json, baseline, Windows AI, remote access and persistence.

VERSION 0.1.1 (2026-12-17)
--------------------------------------------------------------------
• First version with basic local AI monitoring and logging.
".Replace("\r\n", "\n").Replace("\n", "\r\n");
        }
    }
}
