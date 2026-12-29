# HashaGO-AI Manager v3.1.1 — Ändringslogg

## v3.1.1 (2026-12-29 · Regler 2026.12.29-r2) — Baslinje, tunnelregler och kopplad filintegritet
- **Baslinje:** En äldre baseline.json migreras till baseline-v2.json utan att originalet ändras. Saknas baslinje skapas en automatiskt vid första fullskanningen. Nya Run-nycklar, autostartfiler och tjänster flaggas oavsett namn.
- **Autostartbedömning:** Nya autostartposter får minst 45 poäng och vägs på beteende: plats, skriptvärd, signatur, modell- och tunnelindikatorer. Kolumnen Bedömning visar skälen.
- **Katalogsignaturer:** Windows-komponenter som är signerade via en säkerhetskatalog visas nu som signerade.
- **Tunnelregler:** Nya beteenderegler SIGMA-TUN-001 och SIGMA-TUN-002, fler kända tunnelverktyg och 52 loggregler (sex nya för tunnlar, T1572/T1090). Körda tunnelverktyg syns i SIEM som HG-6001 även utan Sysmon.
- **Filintegritet kopplad:** Filändringar blir larm HG-5001 till HG-5006. Allvarliga ändringar loggas som THREAT_FIM, räknas i Högrisk och går till motåtgärderna. Körbara autostartfiler föreslås för karantän, i testläge som standard. Antalet åtgärder i testläge visas.
- **Färre falsklarm:** Windows egen McpManagementService undantas när sökväg och Microsoft-signatur stämmer. HG-3001 bortser från ett känt ofarligt uttryck för miljövariabler. Programmets egna skrivningar och verifierade uppgraderingar loggas som information.
- **Listredigerare:** Ignoreringslistan för filintegritet och skyddslistan för motåtgärder kan redigeras under SIEM & Efterlevnad, Inställningar.
- **Självtester:** 131 inbyggda självtester (#114–#131 nya).

## v3.1.0 (2026-12-29 · Regler 2026.12.29-r1) — Säkrare detektering, härdning och SIEM
- **Hotloggning:** Upptäckta hot skrivs automatiskt till den hash-kedjade loggen och SIEM-strömmen, en gång per fynd, och ger en samlad notis. Redan kända fynd sparas i sju dagar och upprepas inte vid omstart. Skanningsfel loggas också.
- **Signaturer och processer:** Äldre nycklar i signatures.toml läses. Python, node och PowerShell räknas bara som AI när kommandoraden tyder på det. AI-kommandon i skal klassas som AI-skript.
- **Tunnlar:** Tunnelverktyg och omvända SSH-tunnlar (ssh -R) i kommandorader upptäcks och ger larm.
- **Säkrare låsning:** Endast bekräftade AI-processer utan fönster kan avslutas. Hjälpprocesser har fungerande tidsgräns och indata till brandvägg och hosts valideras.
- **Modellskanner:** Hämtade filer skannas först och varje mapp har en egen gräns. En oläsbar fil stoppar inte skanningen. Fler farliga pickle-importer och format täcks, och falsklarmet för namespace( i GGUF är borta.
- **MCP och persistens:** Stöd för .claude.json, tåligare tolkning av kommandon, rättad baslinje för PowerShell-profiler och tidsgräns för schtasks.
- **Skanning:** Djupskanningen körs regelbundet enligt slow_every. En manuell skanning köas i stället för att hoppas över, och ett fel i ett steg stoppar inte resten.
- **Admin-PIN för kritiska åtgärder:** Upplåsning, regler, inställningar, karantän, kluster, SIEM och avslut kräver Admin-PIN eller tvåmanslås när det är påslaget, med spärr mot gissning. PIN-skyddet sparas separat och gäller även om inställningsfilen skadas eller raderas. Skadade regel- och inställningsfiler skrivs inte över.
- **Kluster:** Signaturen täcker alla fält i meddelandet och svaga hemligheter avvisas. Klusternyckeln är dold och visas bara efter PIN. Agentens nod-ID är beständigt.
- **Härdad drift:** install-hardened-service.ps1 använder språkoberoende SID:er, fungerar på svensk Windows och schemalägger upphöjd start endast från %ProgramFiles%.
- **Ny flik SIEM & Efterlevnad:** Nya övervakningsmoduler, funktionellt inspirerade av Wazuh men med egen HashaGO-implementation. Ingen kod eller regelfil från Wazuh ingår. Översikten har klickbara rutor som öppnar respektive lista.
- **Filintegritet:** SHA-256-baslinje för hosts, autostart, PowerShell-profiler, HashaGO:s egna filer och valfria mappar, med realtidsbevakning och schemalagd skanning.
- **Konfigurationsgranskning:** 34 skrivskyddade kontroller av Windows-inställningar med poäng, motivering och åtgärdsförslag.
- **Inventering och sårbarheter:** Inventering av program, tjänster, portar och konton med larm vid ändringar. Lokal sårbarhetskontroll med ett startflöde på 20 CVE:er och import av CISA:s KEV-katalog.
- **Loggregler:** 46 regler för Windows händelselogg med nivå 0–15, korrelation och stöd för egna regler. Allvarliga larm skrivs även som hot.
- **Automatiska motåtgärder:** Notis, IP-blockering, pausad process, karantän och total AI-låsning. Testläge är påslaget som standard, och aktiva åtgärder kan återställas.
- **Efterlevnad och MITRE:** Fynd grupperas per MITRE ATT&CK- och ATLAS-taktik och teknik samt per regelverk (CIS Controls v8, NIST 800-53, ISO 27001, NIS2, GDPR). Rapporten kan exporteras som HTML eller CSV. Kopplingarna är vägledande.
- **Taggar och texter:** MITRE ATLAS-taggarna följer 2026.12 och OWASP LLM följer 2026 års numrering. Produktbeskrivningen är nu: Utvecklad för myndighets- och företagsmiljöer.
- **Självtester:** 113 inbyggda självtester (#63–#113 nya).

## v3.0.1 (2026-12-24 · Regler 2026.12.24-v3.1) — Grok Bot-detektering & anti-spoofing
- **Grok Bot upptäcks som extern AI:** `Grok Bot` är borttaget ur självskyddslistan och har fått en egen AI-signatur (`grok bot.exe`, `grokbot.exe`, `grok.exe`). **External AI** lyser nu **GRÖNT (AKTIV)** när Grok Bot körs och **RÖTT (BLOCKERAD)** när **Blockera all AI** är aktiv.
- **Anti-spoofing för självskydd:** Självskydd ges aldrig bara på processnamn. `hashago-ai-manager.exe` skyddas bara som egen process (PID) eller från programmappen; `hashagoui`/`hashagosysmon` bara från `\AppData\Local\HashaGoExpl\` eller programmappen; Windows kärnprocesser (`svchost`, `lsass`, `csrss`, `explorer` m.fl.) bara från `C:\Windows\` (eller när sökvägen inte kan läsas för SYSTEM-processer).
- **Skalprocesser:** `powershell`, `pwsh` och `cmd` är borttagna ur självskyddet. AI-kommandon via PowerShell/cmd upptäcks, vanlig skalanvändning flaggas inte. Mappskyddet för `\grok bot\` är borttaget.
- **GUI-säker låsning:** Grok Bot fryses aldrig vid **Blockera all AI** — den nätverksisoleras i stället.
- **Självtester:** 62 inbyggda självtester (#59–#62 nya).

## v3.0.0 "NetShield" (2026-12-24 · Regler 2026.12.24-v3)
- **LAN AI-skanner (/24):** Skannar privata RFC1918-nätverk (ARP + MAC + TCP-prober + HTTP-fingeravtryckning) efter dolda AI-servrar och fjärrportar.
- **Central Controller & Klientagent (Nätverks-Kill-Switch):** Fristående (standard, 0 lyssnande portar), Controller eller Agent med HMAC-SHA256-signerade order och ±60s/nonce replay-skydd.
- **Router / DNS / AD GPO / Air-Gap-export:** OPNsense, pfSense, AdGuard Home, Pi-hole, Windows Server DNS/GPO/WDAC, skript för härdad drift och signerade Air-Gap offline-paket.
- **Härdning (Admin-PIN / Tvåmanslås & SIEM/Syslog):** PBKDF2-SHA256 (100 000 varv) för Admin-PIN + 4-ögonprincipen samt realtids-RFC 5424 Syslog/SIEM-strömning.
- **Ny flik "Nätverksskydd":** Samlar LAN-skanner, Kluster & Kill-Switch, Nätverksexport och Härdning.

## Version 2.2.0 (2026-12-24) · Regeldatabas `2026.12.24-r3`

### 1. Inbyggd Systemmonitor (HUD) — ett enda program
- `hashagosysmon` är nu helt inbyggd i `hashago-ai-manager.exe` som en integrerad flytande HUD i månsvart stil (`#1C1C1C`, `#33FF66`, `#FF8C24`, `#FF3B30`).
- Alla realtidsmätare bevaras: **CPU %**, **GPU %**, **RAM**, **VRAM**, **Nätverkshastighet (↓/↑)** samt lampor för **Internal AI**, **External AI**, **Kamera**, **Mikrofon**, **Wi-Fi**, **Ethernet** och **Bluetooth**.
- Klick på AI-raderna eller dubbelklick på HUD:en tar fram HashaGO-AI Manager. Högerklick ger snabbmeny för **Blockera all AI**, **Lås position**, **Flytta till hörnet** och **Dölj HUD**.
- Styrs via knappen **HUD: PÅ/AV** i huvudfönstret, systemfältsmenyn och **Inställningar**.

### 2. Direktkopplade AI-lampor — RÖTT (BLOCKERAD) vid Total AI-låsning
- När **Blockera all AI** aktiveras slår både **Internal AI** och **External AI** omedelbart om till **RÖTT (`BLOCKERAD`)** (ingen 5-sekundersfördröjning), även om nätverksisolerade fönsterappar som Copilot eller Grok Bot finns kvar i minnet.
- I normalläge: **GRÖNT (`AKTIV`)** vid aktiv, ej blockerad AI; **RÖTT (`BLOCKERAD`)** när upptäckt AI är pausad/blockerad; **GRÅTT (`AV`)** när ingen AI körs. `hashago-ai-manager.exe` räknas aldrig som lokal AI.

### 3. Autostart & självtester
- `install.ps1` avslutar gammal fristående `hashagosysmon.exe`, rensar `hashagosysmon.lnk` ur Autostart och lägger in Autostart-genväg för `HashaGO-AI Manager`.
- 44 självtester (`hashago-ai-manager.exe --self-test`), inklusive 6 nya tester för AI-lamplogik och integrerad HUD.

## v2.1.1 (2026-12-24) · Regeldatabas 2026.12.24-r2 — Snabb och GUI-säker Total AI-låsning + klickbara statusrutor

### 1. "Blockera all AI" fryser inte längre Windows
- **Orsak till hacket i v2.1.0:** Total AI-låsning pausade fönsterprocesser (bl.a. 9× Microsoft Copilot/Copilot-appens processer och Copilot-värden) med NtSuspendProcess. Frysta fönster slutar svara på Windows fönsterhanterare, så hela skrivbordet hackade och kändes "styrt". Dessutom kördes 35+ brandväggskommandon och 12 DNS-uppslag i tur och ordning på gränssnittstråden.
- **GUI-säker låsning:** Fönsterprocesser (Copilot, WebView2, webbläsare, Electron/Claude/Kimi, Windows skal-processer m.fl.) och alla processer som äger ett fönster **fryses aldrig**. De **nätverksisoleras** i stället (programregel i brandväggen + AI-portar + DoT 853 + upplösta AI-IP + hosts). Bara rena bakgrundsmotorer utan fönster (t.ex. ollama/llama-server) pausas.
- **Windows Defender skyddas:** Defender-komponenter (t.ex. DefenderAiPlatformHost) pausas eller avslutas aldrig.
- **Snabb och asynkron:** Aktivering och återställning körs i bakgrunden; knappen visar "Aktiverar..." / "Avslutar..." och gränssnittet svarar hela tiden. Alla brandväggsregler läggs till eller tas bort med **ett** PowerShell-anrop (reserv: ett netsh-skript) i stället för 35+ separata netsh-processer. DNS-uppslag körs parallellt med 1,5 s tak.
- **Tydlig sammanfattning:** t.ex. "3 nätverksisolerade (GUI-säkert), 1 pausade (bakgrundsmotorer)".
- **En instans:** En andra start återställer och fokuserar det redan öppna fönstret i stället för att starta en dubblett (även mot äldre versioner som redan körs).
- **Rättad hosts-sökväg:** hosts-blockeringen pekade på en felaktig relativ sökväg och skrev en skräpfil i programmappen i stället för Windows hosts-fil. Nu används C:\Windows\System32\drivers\etc\hosts. (Den gamla skräpfilen lämnas orörd.)
- Programreglerna för AI-program skickas nu även med när brandväggen uppdateras via UAC.

### 2. Klickbara statusrutor på Översikt
- **Poster**, **Trovärdiga**, **Okända**, **Osäkra**, **Högrisk** och **Fjärr/Tunnel** går nu att klicka på (handpekare, hover-effekt i Win95-stil och tooltip "Klicka för att öppna listan").
- Klick öppnar en filtrerad lista med exakt de objekt som rutan räknar, med banner "Filter aktivt: … (N objekt)" och knappen **Visa alla**.
  - Poster: alla processer + nätverksanslutningar.
  - Trovärdiga / Okända: processer med den klassningen.
  - Osäkra: osäkra processer + osäkra modellfiler.
  - Högrisk: processer med riskpoäng ≥ 70 + larm med nivån HÖG/KRITISK.
  - Fjärr/Tunnel: fjärrstyrningsprocesser + tunnelanslutningar.
- Antalet på rutan och antalet rader i listan kommer från samma filterlogik och stämmer alltid överens.

### 3. Självtest
- 14 nya självtester (GUI-säker paus, batchade brandväggsskript, filterlogik för statusrutorna, enkelinstans).

## v2.1.0 (2026-12-24) · Regeldatabas `2026.12.24-r1` — Djupförsvar mot skadlig AI

Inspirerat av etablerade open source-ramverk (**MITRE ATLAS 2026.12**, **OWASP Top 10 för LLM / Agentic 2026 / MCP**, **ProtectAI modelscan**, **Trail of Bits fickling**, **JFrog GGUF-SSTI**, **Sysmon/Sigma**, **AdGuard Home / Pi-hole / RethinkDNS / NetGuard**), helt egenutvecklat i C# / .NET Framework 4.8 x64 med **0 externa beroenden** och **100% lokal drift**.

### 1. Statisk AI-modellskanner & Karantän (`ModelScanner.cs`)
- **Pickle / PyTorch (`.pkl`, `.pt`, `.pth`, `.bin`, `.ckpt`, ZIP-arkiv):** Riktig statisk opkod-parser (protokoll 0–5) för `GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `INST`, `NEWOBJ` och `BUILD` mot strikt vitlista — larmar kritiskt för farliga importer (`os`, `posix`, `nt`, `subprocess`, `eval`, `exec`, `socket`, `ctypes`, `marshal`, `webbrowser` m.fl.) utan att någonsin köra filen.
- **GGUF (`.gguf`):** Binär header- och KV-metadata-parser som granskar `tokenizer.chat_template` mot **Jinja2 SSTI / CVE-2024-34359**.
- **Safetensors, ONNX & Keras (`.h5`/`.keras`):** Validerar JSON-headerstorlek, upptäcker custom-operatorer och farliga Keras `Lambda`-lager.
- **Säker 1-klicks Karantän:** Flyttar flaggad modellfil till `quarantine\` med `.quarantined`-ändelse, SHA-256-manifest och återställningsstöd.

### 2. Lokal MCP- & Agentgranskare med Rug-Pull-skydd (`McpAuditor.cs`)
- Parsar MCP-konfigurationer (Claude, Cursor, VS Code, Windsurf, Kimi) och agentregelfiler **100% lokalt utan att starta MCP-kommandon**.
- Upptäcker dold Unicode (zero-width, Trojan Source bidi, Unicode Tag-block), prompt-injektion, skalkommandon och överdrivna fil-/nätverksargument.
- **SHA-256 Rug-Pull-pinning (`mcp-pins.json`):** Larmar omedelbart (**KRITISK RUG-PULL**, `AML.T0109` / `MCP-03`) om en godkänd MCP-server ändras i efterhand.

### 3. Krypterad DNS-tålig blockering (DoH / DoT) (`LockdownEnforcer.cs`)
- Utbyggd Total AI-låsning med programspecifika brandväggsregler för upptäckta AI-binärer, blockering av utgående **port 853 (DNS-over-TLS)**, valfri spärr av publika **DoH-resolvers (TCP/UDP 443)** samt brandväggsregler på upplösta IP-adresser för stora AI-domäner.
- Alla regler har prefixet `HashaGO-AI-Lockdown-*` och återställs 100% automatiskt vid **Återställ**.

### 4. LAN-, IPv6-, UDP- & Tunneldetektor (`NetworkGuard.cs`)
- Utökad `GetExtendedTcpTable` + `GetExtendedUdpTable` för både **IPv4 och IPv6 TCP & UDP**.
- Upptäcker AI-tjänster bundna till `0.0.0.0` / `::` samt aktiva omvända tunnlar (`ngrok`, `cloudflared`, `frpc`, `bore`, `tailscaled`, `localtunnel`, `ssh -R`).

### 5. Sigma-inspirerade beteenderegler & omdöpta binärer (`BehaviorRules.cs`)
- Fångar AI-processer som startar `powershell.exe`, `cmd.exe`, `wscript`, `mshta`, `curl`, `certutil`, kodade PowerShell-kommandon (`-enc`) och nedladdningsvaggor.
- Upptäcker omdöpta systembinärer via PE `OriginalFilename`/`InternalName`-mismatch (`SIGMA-AI-003`).
- Valfri korrelation mot Windows Security (`4688`) / Sysmon (`Event ID 1`) med mjuk degradering som standardanvändare.

### 6. Djup Persistens- & Webbläsartilläggsgranskare (`PersistenceAuditor.cs`)
- Granskar `Run`/`RunOnce`, Autostart-mappar, Schemalagda aktiviteter, Windows-tjänster, WMI-prenumerationer och PowerShell-profiler (`$PROFILE`).
- Granskar webbläsartillägg i **ALLA** Chrome/Edge/Brave-profiler (`Default`, `Profile *`) efter AI-koppling och högriskbehörigheter (`<all_urls>`, `webRequest`, `clipboardRead`, `nativeMessaging`, `cookies`, `tabs`, `scripting`).

### 7. Export för andra enheter (`MultiDeviceExporter.cs`)
- Ny flik **Andra enheter** med 1-klicks export av färdiga blocklistor, brandväggsskript, `CHECKSUMS.sha256` och svensk guide för **Android (RethinkDNS / NetGuard)**, **Router/DNS (AdGuard Home, Pi-hole, dnsmasq, Unbound, RPZ, Technitium)**, **Linux (nftables)** och **Windows Firewall (`-Undo`)**.

### 8. Självhärdning, MITRE ATLAS / OWASP-taggar & Programintegritet
- Varje säkerhetslarm taggas med **MITRE ATLAS**- och **OWASP**-koder.
- Ny funktion **Verifiera programintegritet** kontrollerar SHA-256 på `hashago-ai-manager.exe`, `policy.sha256`, `mcp-pins.json` och `audit-chain.jsonl`.
- Utökad självtestsvit (`--self-test`) med **24 automatiserade säkerhetstester**.

---

## v2.0.0 (2026-12-24) — Utvecklad för myndighets- och företagsmiljöer
- Total tillfällig AI-låsning ("Blockera all AI") som tillfälligt blockerar ALL AI inklusive vitlistad AI, med automatisk återställning av `overrides.json`.
- Realtids process-, nätverks-, Shadow-AI- och Windows-AI-skydd + SHA-256-kedjad SIEM-logg.
- Klassisk HashaGO Win95-retrodesign med Shiba Inu-emblem och 0% telemetri.

## v0.2.0 (2026-12-20)
- Lade till `signatures.toml`, `overrides.json`, baslinje och flikar för Windows-AI, Fjärråtkomst och Persistens.

## v0.1.1 (2026-12-17)
- Första versionen med grundläggande lokal AI-övervakning och aktivitetslogg.
