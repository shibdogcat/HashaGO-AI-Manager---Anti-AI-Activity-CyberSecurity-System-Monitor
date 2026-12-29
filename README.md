<p align="center"><img src="docs/bilder/logo.jpg" width="160" alt="HashaGO-AI Manager-logotyp"></p>

<h1 align="center">HashaGO-AI Manager</h1>

<p align="center">Se vilken AI som körs på din Windows-dator, granska modellfiler och stäng av AI tillfälligt med en knapp.<br>Gratis, lokalt och öppen källkod.</p>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/licens-MIT-33AA55?style=flat-square" alt="Licens: MIT"></a>
<a href="https://github.com/GITHUB_OWNER/hashago-ai-manager/releases"><img src="https://img.shields.io/badge/version-3.1.1-0D4F4F?style=flat-square" alt="Version 3.1.1"></a>
<img src="https://img.shields.io/badge/plattform-Windows%2010%2F11%20x64-1C1C1C?style=flat-square" alt="Windows 10/11 x64">
<img src="https://img.shields.io/badge/.NET%20Framework-4.8-555555?style=flat-square" alt=".NET Framework 4.8">
<a href="https://github.com/GITHUB_OWNER/hashago-ai-manager/actions/workflows/build.yml"><img src="https://github.com/GITHUB_OWNER/hashago-ai-manager/actions/workflows/build.yml/badge.svg" alt="Byggstatus"></a>
<a href="https://ko-fi.com/KOFI_USERNAME"><img src="https://img.shields.io/badge/st%C3%B6d-Ko--fi-FF5E5B?style=flat-square" alt="Stöd på Ko-fi"></a>
<a href="https://liberapay.com/LIBERAPAY_USERNAME"><img src="https://img.shields.io/badge/st%C3%B6d-Liberapay-F6C915?style=flat-square" alt="Stöd på Liberapay"></a>
</p>

<p align="center"><b>Svenska</b> · <a href="#english">English</a></p>

![Översikten under ett iscensatt test](docs/bilder/test-oversikt.png)

HashaGO-AI Manager är ett Windows-program som visar AI-verktyg, lokala språkmodeller och AI-agenter på datorn. Det granskar modellfiler och MCP-konfigurationer utan att köra dem, bevakar autostart och tunnlar och har en inbyggd, enkel SIEM-vy. Allt ryms i en enda programfil på drygt 1 MB, utan externa bibliotek, utan konto och utan telemetri.

> **Observera:** Programmet är **inte säkerhetscertifierat** och har inte granskats av någon oberoende part. Det är ett komplement och ersätter inte antivirus eller EDR. Läs [begränsningarna](#kända-begränsningar) innan du förlitar dig på det.

## Funktioner

- **Hitta AI på datorn.** Känner igen AI-appar, lokala LLM-servrar, AI-skript i PowerShell och Python, webbläsartillägg och Windows egna AI-funktioner.
- **Blockera all AI.** En knapp stänger tillfälligt av AI, även sådan du har tillåtit. Fönsterprogram isoleras från nätverket i stället för att frysas. *Återställ* tar tillbaka dina regler. Full blockering kräver administratörsbehörighet.
- **Granska modellfiler.** Statisk kontroll av Pickle/PyTorch, GGUF, Safetensors, ONNX och Keras utan att filerna körs. Misstänkta filer kan sättas i karantän.
- **Granska MCP-konfigurationer.** Läser konfigurationer för bland annat Claude, Cursor och VS Code och larmar om en godkänd server ändras i efterhand.
- **Tunnlar och exponerade portar.** Upptäcker verktyg som ngrok, frp och cloudflared, omvända SSH-tunnlar och AI-tjänster som lyssnar mot nätverket.
- **Autostart och baslinje.** Nya Run-nycklar, autostartfiler och tjänster bedöms efter beteende, och skälen visas.
- **SIEM & Efterlevnad.** Filintegritet, 34 konfigurationskontroller, inventering, offlinekontroll av sårbarheter med import av CISA KEV, 52 loggregler och automatiska motåtgärder som är i testläge från början.
- **Loggning.** Hashkedjad logg (SHA-256) som kan skickas vidare med Syslog (RFC 5424). Valfri Admin-PIN.
- **Nätverk (valfritt).** Sökning efter AI-tjänster i det egna privata nätverket, ett lokalt kluster med signerade order och export av blocklistor för bland annat Pi-hole, AdGuard Home, OPNsense och pfSense.
- **Systemmonitor.** En liten ruta med CPU, GPU, minne, nätverk och lampor för AI, kamera och mikrofon.

## Skärmbilder

| SIEM & Efterlevnad | Motåtgärder i testläge |
|---|---|
| ![SIEM-översikt](docs/bilder/siem.png) | ![Motåtgärder](docs/bilder/motatgarder.png) |

<img src="docs/bilder/hud.png" width="280" alt="Systemmonitorn">

*Datornamn och användarnamn i bilderna har ersatts.*

## Installation

Kräver Windows 10 eller 11 (64-bitar) med .NET Framework 4.8, som ingår i aktuella Windows-versioner.

1. Hämta zip-filen från [Releases](https://github.com/GITHUB_OWNER/hashago-ai-manager/releases).
2. [Kontrollera SHA-256](#kontrollera-sha-256).
3. Packa upp filen och kör i den uppackade mappen:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Programmet installeras i `%LOCALAPPDATA%\HashaGO-AI Manager` och får genvägar på skrivbordet, i Start-menyn och i Autostart. Vill du bara prova kan du starta `hashago-ai-manager.exe` direkt.

Programfilen är inte kodsignerad, så Windows SmartScreen kan varna. Läs gärna skripten först, eller bygg själv.

**Härdad drift (valfritt, som administratör)** installerar i `%ProgramFiles%` och startar programmet med förhöjd behörighet:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-hardened-service.ps1 -ExpectedSha256 <exe-hash>
```

**Avinstallera:** tryck först *Återställ* om en blockering är aktiv, och kör sedan:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

Lägg till `-KeepData` för att spara regler och loggar. Ta därefter bort genvägen i Autostart-mappen (`shell:startup`) för hand. Vid härdad drift kör du först `install-hardened-service.ps1 -RemoveHardening`.

## Kontrollera SHA-256

| Fil | SHA-256 |
|---|---|
| `HashaGO-AI-Manager-v3.1.1.zip` | `SHA256_RELEASE_ZIP` |
| `hashago-ai-manager.exe` | `SHA256_RELEASE_EXE` |

```powershell
(Get-FileHash .\HashaGO-AI-Manager-v3.1.1.zip -Algorithm SHA256).Hash

# Kontrollera alla filer i den uppackade mappen
Get-Content .\CHECKSUMS.sha256 | ForEach-Object {
  $h, $f = $_ -split '  ', 2
  if ((Get-FileHash $f -Algorithm SHA256).Hash -ne $h) { Write-Warning "Avviker: $f" }
}
```

En kontrollsumma visar att filen är oförändrad. Den ersätter inte en kodsignatur.

## Bygg från källkod

Du behöver bara Git och den C#-kompilator som följer med Windows.

```powershell
git clone https://github.com/GITHUB_OWNER/hashago-ai-manager.git
cd hashago-ai-manager
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -RunTests
```

`build.ps1` anropar `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`, kör de 131 självtesterna (`--self-test`) och lägger paketet i `release\`. Ett eget bygge får en annan kontrollsumma än den publicerade filen.

| Mapp | Innehåll |
|---|---|
| `src/` | 44 C#-filer (C# 5, WinForms) inklusive självtester |
| `package/` | Installationsskript, ikon och läsanvisning |
| `docs/` | Webbplats och bilder |

## Tester

De 131 inbyggda självtesterna gick igenom i v3.1.1. I ett internt, iscensatt test på en enda Windows 11-dator fångades sex scenarier: en falsk lokal AI-tjänst, ett tunnelverktyg, en förklädd systemprocess, ett skript i Autostart, en skadlig pickle-fil och en Run-nyckel med neutralt namn. Testerna är gjorda av projektet självt och säger inget säkert om hur väl programmet fungerar i andra miljöer.

## Kända begränsningar

- **Ingen certifiering eller oberoende granskning.** Inget externt penetrationstest har gjorts.
- **Körs i användarläge.** Det finns ingen kärndrivrutin. Någon med administratörsbehörighet kan stoppa programmet, och kortlivade processer kan missas. Microsoft Sysmon kan användas som komplement.
- **Vissa funktioner kräver administratör:** brandväggsregler, `hosts`-filen och Windows säkerhetslogg.
- **Osignerad programfil.**
- **Igenkänning bygger på signaturer och heuristik.** Både falsklarm och missar förekommer. Nya legitima autostartposter visas som medelrisk tills du sparar baslinjen igen.
- **Begränsad sårbarhetsdata.** 20 inbyggda CVE:er. Nya data importeras manuellt.
- **Begränsad modellskanning.** Högst 80 filer per rotmapp och 16 MB per rå pickle-fil. Flera arkivformat packas inte upp.
- **Motåtgärder loggar bara som standard.** I skarpt läge ligger tidsbegränsade blockeringar kvar tills programmet körs igen.
- **SIEM-data delas inte** mellan datorer i klustret. Egna loggregler och flöden redigeras i filer.
- **Kopplingar till ramverk** som NIS2, ISO 27001 och CIS är vägledande och innebär inte efterlevnad.
- **Gränssnittet finns bara på svenska.**

## Stöd projektet

HashaGO-AI Manager är gratis och förblir gratis. Om du har nytta av det får du gärna bidra frivilligt. Bidragen ger tid till underhåll, tester och nya regler. De ger inga extra funktioner och är inte avdragsgilla.

- **[Ko-fi](https://ko-fi.com/KOFI_USERNAME)** för ett engångsbidrag
- **[Liberapay](https://liberapay.com/LIBERAPAY_USERNAME)** för ett återkommande bidrag

Du hjälper också genom att rapportera fel, bidra med kod eller ge projektet en stjärna.

## Bidra

Se [CONTRIBUTING.md](CONTRIBUTING.md), [uppförandekoden](CODE_OF_CONDUCT.md), [säkerhetspolicyn](SECURITY.md) och [ändringsloggen](CHANGELOG.md).

## Inspiration och tack

Projektet har hämtat idéer från [Wazuh](https://github.com/wazuh/wazuh) (SIEM-funktionerna), [Sigma](https://github.com/SigmaHQ/sigma), [modelscan](https://github.com/protectai/modelscan), [fickling](https://github.com/trailofbits/fickling), [MITRE ATT&CK](https://attack.mitre.org/) och [ATLAS](https://atlas.mitre.org/), [OWASP](https://owasp.org/) och CIS Controls. Koden och reglerna är egna implementationer. Ingen kod eller regelfil från Wazuh ingår, och projektet är inte knutet till något av dessa projekt. Behöver du en fullskalig SIEM för många datorer är Wazuh ett bättre val.

Logotypen är AI-genererad.

## Licens

[MIT](LICENSE). Du får använda, ändra, forka och sprida koden fritt, även kommersiellt, så länge licenstexten följer med. Programmet levereras utan garantier.

---

<a id="english"></a>

# English

**HashaGO-AI Manager** is a free, open-source Windows tool that shows which AI apps, local LLM servers and AI agents are running on your PC, inspects model files and MCP configs without running them, and can temporarily block AI with one button. It is a single ~1.2 MB executable with no third-party libraries, no account and no telemetry. **The user interface is currently Swedish only.**

> Not security certified and not independently audited. It complements, and does not replace, antivirus or EDR.

### Features

- Discovery of AI apps, local LLM servers, AI scripts, browser extensions and built-in Windows AI features.
- One-click temporary AI lockdown, including allowed AI. Windowed apps are network-isolated rather than suspended. Full blocking needs admin rights.
- Static scanning of Pickle/PyTorch, GGUF, Safetensors, ONNX and Keras model files, with quarantine.
- MCP config auditing with SHA-256 pinning to catch later changes.
- Detection of tunnels (ngrok, frp, cloudflared, `ssh -R`) and exposed AI ports.
- Behaviour-based scoring of new autostart entries.
- A lightweight local SIEM view: file integrity monitoring, 34 configuration checks, inventory, offline vulnerability checks with CISA KEV import, 52 event log rules, and active response in dry-run mode by default.
- SHA-256 hash-chained audit log with optional Syslog forwarding, optional admin PIN, optional LAN cluster and blocklist export.

### Install and build

Requires 64-bit Windows 10/11 with .NET Framework 4.8. Download from [Releases](https://github.com/GITHUB_OWNER/hashago-ai-manager/releases), verify the SHA-256 listed [above](#kontrollera-sha-256) with `Get-FileHash`, extract and run `install.ps1`. The binary is unsigned, so SmartScreen may warn. The installer adds a Startup shortcut; remove it manually after running `uninstall.ps1`.

```powershell
git clone https://github.com/GITHUB_OWNER/hashago-ai-manager.git
cd hashago-ai-manager
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -RunTests
```

This uses the `csc.exe` included with Windows and runs 131 built-in self-tests. Output goes to `release\`.

### Limitations

User-mode only, so an administrator can stop it and short-lived processes can be missed. Detection relies on signatures and heuristics, so expect false positives and misses. The built-in vulnerability list has 20 CVEs. Model scanning is capped at 80 files per root folder. Testing so far is internal, on a single machine. Compliance mappings are indicative only.

### Support

The project is free. Voluntary donations are welcome on [Ko-fi](https://ko-fi.com/KOFI_USERNAME) or [Liberapay](https://liberapay.com/LIBERAPAY_USERNAME). Donations come with no perks and are not tax-deductible.

### Credits and license

Inspired by ideas from Wazuh, Sigma, modelscan, fickling, MITRE ATT&CK/ATLAS and OWASP. The implementation is independent and contains no Wazuh code or rules. Licensed under [MIT](LICENSE). Contributions in English are welcome, and an English UI translation would be a great one.
