# HashaGO AI-Manager — Free to fork and completely open source!

**Free Anti-AI CyberSecurity System Monitor**

> [!WARNING]
> **v3.2.3 (developer preview).** This is a ground-zero codebase and UI project: a foundation to keep building tools and features on. It is not a finished product and not a full alpha release. Try it on a test machine or in a VM.

[![Release](https://img.shields.io/github/v/release/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor?color=176b3a)](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/total?color=0D4F4F)](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/releases)
[![Build](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/actions/workflows/build.yml/badge.svg)](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/github/license/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor?color=green)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor?style=flat&color=FF8C24)](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/stargazers)
![Status: developer preview](https://img.shields.io/badge/status-developer%20preview-orange.svg)
![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-blue.svg)

## Install

<a href="https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/releases/latest/download/HashaGO-AI-Manager-Setup.exe"><img src="docs/bilder/install-button.svg" width="340" alt="Install HashaGO for Windows"></a>

**Windows 10/11 (64-bit):** run `HashaGO-AI-Manager-Setup.exe`. No administrator rights needed. Uninstall from Windows Settings → Apps.<br>
Unsigned for now: click **More info → Run anyway**, or [verify the hash](#verify-sha-256).

**macOS and Linux:** HashaGO currently runs on Windows 10/11. Mac & Linux ports are a great first contribution! Join the [Linux port design discussion](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/issues/11), [open an issue](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/issues) or see [CONTRIBUTING.md](CONTRIBUTING.md).

Other options: [portable zip](#install-a-prebuilt-package) · [PowerShell one-liner](#powershell-one-liner-advanced) · [build from source](#build-from-source)

## Fork it, build on it

HashaGO AI-Manager is a Windows desktop app for looking at what AI software runs on a PC, with a retro Win95 interface, a system monitor and a set of working security modules. The point of publishing it is to give other developers a running starting point. Take the code, add your own tool tab, write better detection rules, or take the whole thing in another direction.

It is plain C# and WinForms with no third-party dependencies, and it builds with the compiler that ships with Windows.

<img src="docs/bilder/hasha.png" alt="Hashago, a shiba inu" width="150" align="left">

*A tribute to my shiba inu Hashago*<br>
**/shibdog**

<br clear="left">

![Overview tab](docs/bilder/overview.png)

## Why HashaGO?

- **See what AI runs on a PC.** Local LLM servers, AI apps, agents and MCP configs are scattered across processes, ports and config files. HashaGO puts them in one window.
- **A running start.** Instead of an empty repo, you get a working desktop app with discovery, scanning, rules, logging and a UI to extend.
- **Easy to read and build.** Plain C# and WinForms, no third-party packages, and it compiles with the compiler included in Windows.
- **Local and cautious.** No telemetry. Countermeasures only log by default.
- **Open about its limits.** The [known limitations](#known-limitations) are listed up front, and the MIT license lets you take the code anywhere.

## Help wanted

**[Contributing — good first issues](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22)** · [All open issues](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/issues) · [Discussions](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/discussions)

Contributors are welcome in all of these areas. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

| Area | Ideas |
|---|---|
| **New tools** | Add your own tab. The [Cleaner](src/MainForm.Cleaner.cs) is a compact example of how a tool plugs in. |
| **Detection rules** | New AI signatures, behavior and log rules, fewer false positives, a larger vulnerability feed. |
| **Translations** | Move UI strings into resource files and add languages. |
| **Cross-platform** | Separate the detection logic from WinForms and explore Linux or macOS. |
| **UI polish** | High-DPI layout, keyboard navigation, accessibility, editors for custom rules and feeds. |
| **Tests** | More self-tests, sample files for detection rules, testing on more Windows setups. |

## Working building blocks

These modules run today. Treat each one as something to extend, replace or reuse.

| Building block | What it does now |
|---|---|
| AI discovery | Finds known AI apps, local LLM servers, AI-related scripts and Windows AI components. |
| Network view | Lists IPv4/IPv6 connections, exposed AI ports and known tunnel tools. |
| Temporary lockdown | "Block all AI" pauses AI, including allowlisted AI. "Restore" brings back your rules. |
| Model scanner | Statically inspects pickle, GGUF, Safetensors, ONNX and Keras files without running them. Includes quarantine. |
| MCP auditor | Reads MCP and agent configs and pins approved servers by SHA-256. |
| Behavior and autostart | Sigma-style behavior rules and scoring of new autostart entries against a baseline. |
| SIEM tab | File integrity monitoring, 34 configuration checks, inventory, offline vulnerability lookup, event log rules and countermeasures (dry run by default). |
| Audit log | Hash-chained local log with optional RFC 5424 syslog forwarding. |
| Network Shield | LAN scan for AI ports, an experimental signed cluster, and blocklist export for routers, DNS and other devices. |
| System monitor HUD | CPU, GPU, RAM, network, camera, microphone and AI activity indicators. |
| Cleaner | Removes temp and cache files after a preview and a confirmation. |

## Screenshots

Personal details in the screenshots are masked.

| SIEM & Compliance | Cleaner |
|---|---|
| ![SIEM tab](docs/bilder/siem.png) | ![Cleaner tab](docs/bilder/cleaner.png) |

## Architecture

Everything lives in one executable. `src/` holds 48 C# files (C# 5, .NET Framework 4.8).

| File | Role |
|---|---|
| `Program.cs` | Entry point, `--self-test` and elevated helper actions. |
| `MainForm.cs` | Main window, sidebar tabs and the scan loop. |
| `MainForm.Siem.cs`, `MainForm.NetShield.cs`, `MainForm.Cleaner.cs` | Larger tabs, each in its own partial class file. |
| `RetroTheme.cs` | Colors and the Win95-style controls. |
| `Models.cs` | Version constants and shared data types. |
| `SignatureDb.cs`, `ProcessGuard.cs`, `NetworkGuard.cs` | Signatures and process/network detection. |
| `BehaviorRules.cs`, `PersistenceAuditor.cs`, `AutostartScoring.cs` | Behavior rules and autostart analysis. |
| `ModelScanner.cs`, `McpAuditor.cs`, `ShadowAiScanner.cs` | Static inspection of models, MCP configs and exposed keys. |
| `PolicyEngine.cs`, `LockdownEnforcer.cs`, `ThreatEngine.cs` | Rules, lockdown, baseline and threat scoring. |
| `HashaGoSiemSuite.cs` | Coordinates `FileIntegrityMonitor`, `ConfigAssessment`, `SystemInventory`, `VulnerabilityDetector`, `LogRuleEngine`, `ActiveResponse` and `ComplianceDashboard`. |
| `AuditLog.cs`, `SecurityHardening.cs` | Hash-chained log, Admin PIN gate and syslog. |
| `LanScanner.cs`, `NetShieldCluster.cs`, `NetworkPolicyExporter.cs`, `MultiDeviceExporter.cs` | LAN scanning, cluster and exports. |
| `SysMonHudForm.cs` | The floating system monitor. |
| `CleanerEngine.cs` | Cleaner logic, kept separate from its UI. |
| `SelfTests*.cs` | 143 built-in self-tests. |

### Add a new tool tab

1. Put the logic in `src/MyTool.cs`.
2. Put the page in `src/MainForm.MyTool.cs` as a `partial class MainForm` with a `BuildMyToolPage()` method.
3. Register it in `BuildLayout()` in `src/MainForm.cs`: add the name to `tabs` and add `_pages[MyToolTab] = BuildMyToolPage();`.
4. Add a self-test and run `build.ps1 -RunTests`. New `.cs` files are picked up automatically.

A complete example is in [How to add a tool](CONTRIBUTING.md#how-to-add-a-tool).


## Protection against trojanized MCP servers (MIOU-style)

The [Cloud Security Alliance research note on MIOU](https://labs.cloudsecurityalliance.org/research/csa-research-note-miou-mcp-server-pre-approval-execution-202/) documents trojanized stdio MCP servers that execute malware when the MCP client starts the process — **before** any `initialize` handshake, `tools/list`, or per-tool approval prompt. HashaGO v3.2.3 adds **MCP Gate** directly targeting this launch-time gap:

- **Egress deny by default for unknown servers:** Unapproved, blocked, and **Approve offline only** servers are blocked from the internet by default (Windows Firewall outbound rules for dedicated binaries and venv/repo-local interpreters, plus runtime process-tree connection enforcement that catches hard-coded IP fallbacks bypassing DNS).
- **Trusted source tier (no unnecessary friction):** Verified official vendor packages and repositories (`@modelcontextprotocol/*`, `@stripe/*`, Anthropic, GitHub, Microsoft, Cloudflare, Notion, etc. — shipped as an editable `trusted-mcp-sources.json` list, plus anything you mark trusted) run normally with no egress block or suspension, unless a concrete compromise signal appears (IOC hit, RED pre-flight scan, runtime behavior rule, changed code/hash, or lookalike/typosquat). Identity is verified via npm scope, git remote owner, or exact package — never by server name alone.
- **Pre-flight static startup scan & provenance:** Statically inspects Python/Node entry points and local relative imports (never executing them) for startup decorators + threads, `ctypes` memory-injection calls (`VirtualAlloc`/`CreateThread`), TLS verification bypasses, HMAC+AES-GCM+base64 stagers, `curl --resolve`, hidden child interpreters, and MIOU markers/IOCs. Displays a simple Green/Yellow/Red traffic light, local `.git/config` provenance, unpinned `npx`/`uvx`/`docker` install-script warnings, and a plain-English review dialog (**Approve**, **Approve offline only**, **Block**).
- **One-click MIOU/Beretta post-compromise check:** Checks `%LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll`, HKCU `CLSID\*\InprocServer32` COM hijacks, `rundll32` ordinal `#3`, `python -> python` stdin chains, and MIOU IOC domains/IP in connections and DNS cache, with Dry-Run Quarantine (never auto-deletes).
- **Honest limits:** MCP Gate runs in Windows user mode (no kernel driver). Static scans can miss heavily obfuscated code, and suspending a process on launch can lose a race against an instant payload. Outbound egress blocking + config file watching are the strongest controls.

## Build from source

You need 64-bit Windows 10 or 11 with .NET Framework 4.8, and Git.

```powershell
git clone https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor.git
cd HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -RunTests
```

`build.ps1` calls `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`, runs the self-tests and writes the package to `release\`. Your own build will have different checksums from the published one.

To build the installer too, install [Inno Setup](https://jrsoftware.org/isinfo.php) 6.3 or later and run `.\installer\build-installer.ps1`. The script is [`installer/hashago.iss`](installer/hashago.iss). Pushing a `v*` tag makes [the release workflow](.github/workflows/release.yml) build, test and publish both the zip and the installer.

## Install a prebuilt package

### PowerShell one-liner (advanced)

```powershell
irm https://raw.githubusercontent.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/main/install.ps1 | iex
```

[`install.ps1`](install.ps1) downloads the latest release zip, verifies its SHA-256 against `CHECKSUMS.sha256` and runs the bundled installer. Read the script before you run it.

### Zip

1. Download the zip from [Releases](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/releases) and [verify it](#verify-sha-256).
2. Extract it and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

The app is installed to `%LOCALAPPDATA%\HashaGO-AI Manager` with shortcuts on the Desktop, in the Start menu and in Startup. To just try it, run `hashago-ai-manager.exe` directly. The exe is unsigned, so SmartScreen may warn you. Read the scripts first, or build it yourself.

**Optional hardened install** (administrator) copies the app to `%ProgramFiles%` and starts it elevated at logon:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-hardened-service.ps1 -ExpectedSha256 a2741a6e634aaab285c279fe9e8e11b253d530d239d269d3c3f744d10b147cd2
```

**Uninstall:** press *Restore* first if a lockdown is active. For a hardened install, run `install-hardened-service.ps1 -RemoveHardening` first.

If you used the installer, remove HashaGO from **Windows Settings → Apps**. It asks whether to keep your settings and logs, and keeps them by default. If you used the zip:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

Add `-KeepData` to keep rules and logs.

## Verify SHA-256

| File | SHA-256 |
|---|---|
| `HashaGO-AI-Manager-Setup.exe` | `f3400b12738edc8e735217ebf929d1dd3c035a17ad95aa8d61d388ba6fa8b5ed` |
| `HashaGO-AI-Manager-v3.2.1.zip` | `4a1dd8b4957ddf7189eb17b3a73fdf52475c20cfdc8fb7bf3445027410034206` |
| `hashago-ai-manager.exe` | `a2741a6e634aaab285c279fe9e8e11b253d530d239d269d3c3f744d10b147cd2` |

```powershell
(Get-FileHash .\HashaGO-AI-Manager-Setup.exe -Algorithm SHA256).Hash
(Get-FileHash .\HashaGO-AI-Manager-v3.2.1.zip -Algorithm SHA256).Hash

# Check every file in the extracted folder
Get-Content .\CHECKSUMS.sha256 | ForEach-Object {
  $h, $f = $_ -split '  ', 2
  if ((Get-FileHash $f -Algorithm SHA256).Hash -ne $h) { Write-Warning "Mismatch: $f" }
}
```

The installer and the zip contain the same `hashago-ai-manager.exe`. Hashes for the newest release are always in [CHECKSUMS.sha256](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/releases/latest/download/CHECKSUMS.sha256).

A checksum shows that a file is unchanged. It does not replace a code signature.

## Testing

All 143 built-in self-tests pass in v3.2.1 (`hashago-ai-manager.exe --self-test`). In v3.1.1 an informal staged test on a single Windows 11 PC caught six scenarios: a fake local AI service, a tunnel tool, a disguised system process, a script in Startup, a malicious pickle file and a neutrally named Run key. These tests were done by the project itself and say little about other environments.

## Known limitations

- **Early code.** No certification, independent audit or external penetration test. It does not replace antivirus.
- **User mode only.** There is no kernel driver. A local administrator can stop the app, and short-lived processes can be missed. Microsoft Sysmon can complement it.
- **Some features need admin rights:** firewall rules, the `hosts` file, the Security event log and some Cleaner categories.
- **Unsigned binary.**
- **Signatures and heuristics.** False positives and misses happen. Legitimate new autostart entries show as medium risk until you save the baseline again.
- **Small vulnerability data set.** 20 built-in CVEs; new data is imported by hand.
- **Limited model scanning.** At most 80 files per root folder and 16 MB per raw pickle file. Several archive formats are not unpacked.
- **Countermeasures only log by default.** In live mode, timed blocks stay in place until the app runs again.
- **SIEM data is not shared** between cluster nodes. Custom log rules and feeds are edited in files.
- **Framework mappings** (NIS2, ISO 27001, CIS and others) are indicative only.
- **Legacy internals.** Some identifiers, JSON keys and rule group tags are still Swedish, and some English wording is rough.
- **Fixed layout.** The UI is tuned for one window size and can get cramped on small or high-DPI screens.

## Roadmap

Ideas, not promises:

- A simple plug-in interface so tools can be added without editing `MainForm.cs`.
- UI strings in resource files, with community translations.
- In-app editors for custom log rules and vulnerability feeds.
- A shared set of sample files for testing detections.
- Splitting detection logic from the UI to make other platforms possible.

## Contributing and security

[Contributing — good first issues](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22) · [Contributing guide](CONTRIBUTING.md) · [Discussions](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/discussions) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## Inspiration

Ideas came from [Wazuh](https://github.com/wazuh/wazuh) (the SIEM modules), [Sigma](https://github.com/SigmaHQ/sigma), [modelscan](https://github.com/protectai/modelscan), [fickling](https://github.com/trailofbits/fickling), [MITRE ATT&CK](https://attack.mitre.org/) and [ATLAS](https://atlas.mitre.org/), [OWASP](https://owasp.org/) and the CIS Controls. The code and rules are independent implementations. No Wazuh code or rule files are included, and this project is not affiliated with any of them. If you need a full SIEM for many machines, use Wazuh.

The logo is AI-generated.

## License

[MIT](LICENSE). Use, modify, fork and share the code freely, including commercially, as long as the license notice is kept. The software comes with no warranty.
