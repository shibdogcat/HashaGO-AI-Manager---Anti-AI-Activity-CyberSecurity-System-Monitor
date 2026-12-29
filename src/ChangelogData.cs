using System;

namespace HashaGoAiManager
{
    public static class ChangelogData
    {
        public static string GetFullSwedishChangelog()
        {
            return
@"HASHAGO-AI MANAGER — UPPDATERINGSLOGG (CHANGELOG)
====================================================================

VERSION 3.1.1 (2026-12-29) · Regeldatabas 2026.12.29-r2 — Baslinje, tunnelregler och kopplad filintegritet
--------------------------------------------------------------------
[1] BASLINJE: En äldre baseline.json migreras till baseline-v2.json utan att originalet ändras. Saknas baslinje skapas en automatiskt vid första fullskanningen. Nya Run-nycklar, autostartfiler och tjänster flaggas oavsett namn.
[2] AUTOSTARTBEDÖMNING: Nya autostartposter får minst 45 poäng och vägs på beteende: plats, skriptvärd, signatur, modell- och tunnelindikatorer. Kolumnen Bedömning visar skälen.
[3] KATALOGSIGNATURER: Windows-komponenter som är signerade via en säkerhetskatalog visas nu som signerade.
[4] TUNNELREGLER: Nya beteenderegler SIGMA-TUN-001 och SIGMA-TUN-002, fler kända tunnelverktyg och 52 loggregler (sex nya för tunnlar, T1572/T1090). Körda tunnelverktyg syns i SIEM som HG-6001 även utan Sysmon.
[5] FILINTEGRITET KOPPLAD: Filändringar blir larm HG-5001 till HG-5006. Allvarliga ändringar loggas som THREAT_FIM, räknas i Högrisk och går till motåtgärderna. Körbara autostartfiler föreslås för karantän, i testläge som standard. Antalet åtgärder i testläge visas.
[6] FÄRRE FALSKLARM: Windows egen McpManagementService undantas när sökväg och Microsoft-signatur stämmer. HG-3001 bortser från ett känt ofarligt uttryck för miljövariabler. Programmets egna skrivningar och verifierade uppgraderingar loggas som information.
[7] LISTREDIGERARE: Ignoreringslistan för filintegritet och skyddslistan för motåtgärder kan redigeras under SIEM & Efterlevnad, Inställningar.
[8] SJÄLVTESTER: 131 inbyggda självtester (#114–#131 nya).

VERSION 3.1.0 (2026-12-29) · Regeldatabas 2026.12.29-r1 — Säkrare detektering, härdning och SIEM
--------------------------------------------------------------------
[1] HOTLOGGNING: Upptäckta hot skrivs automatiskt till den hash-kedjade loggen och SIEM-strömmen, en gång per fynd, och ger en samlad notis. Redan kända fynd sparas i sju dagar och upprepas inte vid omstart. Skanningsfel loggas också.
[2] SIGNATURER OCH PROCESSER: Äldre nycklar i signatures.toml läses. Python, node och PowerShell räknas bara som AI när kommandoraden tyder på det. AI-kommandon i skal klassas som AI-skript.
[3] TUNNLAR: Tunnelverktyg och omvända SSH-tunnlar (ssh -R) i kommandorader upptäcks och ger larm.
[4] SÄKRARE LÅSNING: Endast bekräftade AI-processer utan fönster kan avslutas. Hjälpprocesser har fungerande tidsgräns och indata till brandvägg och hosts valideras.
[5] MODELLSKANNER: Hämtade filer skannas först och varje mapp har en egen gräns. En oläsbar fil stoppar inte skanningen. Fler farliga pickle-importer och format täcks, och falsklarmet för namespace( i GGUF är borta.
[6] MCP OCH PERSISTENS: Stöd för .claude.json, tåligare tolkning av kommandon, rättad baslinje för PowerShell-profiler och tidsgräns för schtasks.
[7] SKANNING: Djupskanningen körs regelbundet enligt slow_every. En manuell skanning köas i stället för att hoppas över, och ett fel i ett steg stoppar inte resten.
[8] ADMIN-PIN FÖR KRITISKA ÅTGÄRDER: Upplåsning, regler, inställningar, karantän, kluster, SIEM och avslut kräver Admin-PIN eller tvåmanslås när det är påslaget, med spärr mot gissning. PIN-skyddet sparas separat och gäller även om inställningsfilen skadas eller raderas. Skadade regel- och inställningsfiler skrivs inte över.
[9] KLUSTER: Signaturen täcker alla fält i meddelandet och svaga hemligheter avvisas. Klusternyckeln är dold och visas bara efter PIN. Agentens nod-ID är beständigt.
[10] HÄRDAD DRIFT: install-hardened-service.ps1 använder språkoberoende SID:er, fungerar på svensk Windows och schemalägger upphöjd start endast från %ProgramFiles%.
[11] NY FLIK SIEM & EFTERLEVNAD: Nya övervakningsmoduler, funktionellt inspirerade av Wazuh men med egen HashaGO-implementation. Ingen kod eller regelfil från Wazuh ingår. Översikten har klickbara rutor som öppnar respektive lista.
[12] FILINTEGRITET: SHA-256-baslinje för hosts, autostart, PowerShell-profiler, HashaGO:s egna filer och valfria mappar, med realtidsbevakning och schemalagd skanning.
[13] KONFIGURATIONSGRANSKNING: 34 skrivskyddade kontroller av Windows-inställningar med poäng, motivering och åtgärdsförslag.
[14] INVENTERING OCH SÅRBARHETER: Inventering av program, tjänster, portar och konton med larm vid ändringar. Lokal sårbarhetskontroll med ett startflöde på 20 CVE:er och import av CISA:s KEV-katalog.
[15] LOGGREGLER: 46 regler för Windows händelselogg med nivå 0–15, korrelation och stöd för egna regler. Allvarliga larm skrivs även som hot.
[16] AUTOMATISKA MOTÅTGÄRDER: Notis, IP-blockering, pausad process, karantän och total AI-låsning. Testläge är påslaget som standard, och aktiva åtgärder kan återställas.
[17] EFTERLEVNAD OCH MITRE: Fynd grupperas per MITRE ATT&CK- och ATLAS-taktik och teknik samt per regelverk (CIS Controls v8, NIST 800-53, ISO 27001, NIS2, GDPR). Rapporten kan exporteras som HTML eller CSV. Kopplingarna är vägledande.
[18] TAGGAR OCH TEXTER: MITRE ATLAS-taggarna följer 2026.12 och OWASP LLM följer 2026 års numrering. Produktbeskrivningen är nu: Utvecklad för myndighets- och företagsmiljöer.
[19] SJÄLVTESTER: 113 inbyggda självtester (#63–#113 nya).

VERSION 3.0.1 (2026-12-24) · Regeldatabas 2026.12.24-v3.1 — Grok Bot-detektering & anti-spoofing av självskydd
--------------------------------------------------------------------
[1] GROK BOT UPPTÄCKS SOM EXTERN AI: ""Grok Bot"" är borttaget ur självskyddslistan och har fått en egen
    AI-signatur (grok bot.exe, grokbot.exe, grok.exe). External AI-lampan lyser nu GRÖNT (AKTIV) när Grok Bot
    körs, och RÖTT (BLOCKERAD) när ""Blockera all AI"" är aktiv. Ingen AI kan längre gömma sig bakom det undantaget.
[2] ANTI-SPOOFING FÖR SJÄLVSKYDD: Självskydd ges aldrig längre bara på processnamn. hashago-ai-manager.exe skyddas
    bara om det är den egna processen (PID) eller körs från programmappen. hashagoui/hashagosysmon skyddas bara
    från \AppData\Local\HashaGoExpl\ eller programmappen. Windows kärnprocesser (svchost, lsass, csrss,
    explorer m.fl.) skyddas bara från C:\Windows\ (eller om sökvägen inte kan läsas för SYSTEM-processer).
    En skadlig AI som döper om sig till svchost.exe i Temp/AppData upptäcks alltså.
[3] SKALPROCESSER: powershell, pwsh och cmd är borttagna ur självskyddet. AI-kommandon som körs via PowerShell/cmd
    upptäcks, medan vanlig användning av skalen inte flaggas. Mappskyddet för ""\grok bot\"" är borttaget.
[4] GUI-SÄKER LÅSNING: Grok Bot fryses aldrig med NtSuspendProcess vid ""Blockera all AI"" — den nätverksisoleras
    (brandvägg/hosts) så Windows inte hackar.
[5] SJÄLVTESTER: 62 inbyggda självtester (#59-#62 för Grok Bot-detektering, anti-spoofing och GUI-säker låsning).

VERSION 3.0.0 ""NetShield"" (2026-12-24) · Regeldatabas 2026.12.24-v3 — Nätverksskydd, Kluster & Härdning
--------------------------------------------------------------------
[1] LAN AI-SKANNER (/24): Skannar lokalt privat RFC1918-nätverk (vägrar publika IP) efter dolda AI-servrar (Ollama, LM Studio, vLLM, llama.cpp, ComfyUI, Gradio, Open-WebUI, KoboldCpp, GPT4All) och fjärrportar med ARP + MAC + säker HTTP-fingeravtryckning.
[2] CENTRAL CONTROLLER & AGENT (NÄTVERKS-KILL-SWITCH): Fristående (standard, 0 lyssnande portar), Controller eller Agent med HMAC-SHA256-signerade order och ±60s/nonce replay-skydd. Ett klick låser all AI på hela nätverket.
[3] ROUTER / DNS / AD GPO / AIR-GAP-EXPORT: OPNsense/pfSense (Aliases XML + Unbound DNS), AdGuard Home, Pi-hole (Gravity + Regex), Windows Server DNS RPZ / AD GPO / WDAC, skript för härdad drift och kryptografiskt signerade offline-paket (Air-Gap) med verifiering.
[4] HÄRDNING (ADMIN-PIN / TVÅMANSLÅS & SIEM/SYSLOG): PBKDF2-SHA256 (100 000 iterationer) för Admin-PIN och 4-ögonprincipen samt realtids-RFC 5424 Syslog/SIEM-strömning (UDP/TCP) direkt från den hash-kedjade loggen.
[5] NY FLIK ""NÄTVERKSSKYDD"": Samlar alla NetShield-verktyg i klassisk Win95/HashaGO-stil. Alla v2.2.0-funktioner är helt bevarade.

VERSION 2.2.0 (2026-12-24) · Regeldatabas 2026.12.24-r3 — Inbyggd Systemmonitor (HUD) & direktkopplade AI-lampor
--------------------------------------------------------------------
[1] HASHAGOSYSMON INBYGGD I HASHAGO-AI MANAGER (ETT ENDA PROGRAM)
  • Systemmonitorn (CPU, GPU, RAM, VRAM, Nätverkshastighet samt lampor för
    Internal AI, External AI, Kamera, Mikrofon, Wi-Fi, Ethernet och Bluetooth)
    körs nu direkt inuti hashago-ai-manager.exe — inget separat hashagosysmon.exe
    behövs längre.
  • Bevarad månsvart design (#1C1C1C, grönt #33FF66, orange #FF8C24, rött #FF3B30),
    flyttbar med vänsterklick och sparar position i sysmon-hud.ini (migrerar gamla
    positionen automatiskt).
  • Klick på AI-raderna (eller dubbelklick på HUD:en) öppnar HashaGO-AI Manager.
    Högerklick ger snabbmeny för ""Blockera all AI"", ""Lås position"", ""Flytta till
    hörnet"" och ""Dölj Systemmonitor (HUD)"".
  • Kan visas/döljas via knappen ""HUD: PÅ/AV"" i sidhuvudet, i systemfältets meny
    eller under Inställningar.

[2] RÄTTADE AI-AKTIVITETSLAMPOR — RÖTT (BLOCKERAD) VID TOTAL AI-LÅSNING
  • Tidigare visade fristående hashagosysmon grönt även när ""Blockera all AI"" var
    aktivt, bl.a. för att hashago-ai-manager.exe självt och nätverksisolerade
    fönsterappar (Copilot, Grok Bot) räknades som aktiv AI.
  • Nu delar HUD:en realtidstillstånd direkt med HashaGO-AI Manager:
    - När ""Blockera all AI"" är aktiv lyser BÅDE Internal AI och External AI
      omedelbart RÖTT (BLOCKERAD) utan fördröjning.
    - I normalläge visar lamporna GRÖNT (AKTIV) endast vid aktiv, ej blockerad AI,
      RÖTT (BLOCKERAD) om upptäckt AI är blockerad/pausad, och GRÅTT (AV) när ingen
      AI är aktiv. HashaGO-AI Manager triggar aldrig Internal AI.

[3] STÄDNING & AUTOSTART
  • install.ps1 avslutar eventuell gammal fristående hashagosysmon.exe, tar bort
    dess gamla Autostart-genväg (hashagosysmon.lnk) och lägger in en ren
    Autostart-genväg för det samlade HashaGO-AI Manager.
  • 44 inbyggda självtester (6 nya tester för AI-lampornas låsningslogik och HUD).

VERSION 2.1.1 (2026-12-24) · Regeldatabas 2026.12.24-r2 — Snabb och GUI-säker Total AI-låsning + klickbara statusrutor
--------------------------------------------------------------------
[1] ""BLOCKERA ALL AI"" FRYSER INTE LÄNGRE WINDOWS
  • Orsak i v2.1.0: fönsterprocesser (bl.a. Microsoft Copilot-appen) pausades med
    NtSuspendProcess. Frysta fönster slutar svara på Windows fönsterhanterare, så hela
    skrivbordet hackade. Dessutom kördes 35+ brandväggskommandon och 12 DNS-uppslag
    i tur och ordning på gränssnittstråden.
  • Fönsterprocesser (Copilot, WebView2, webbläsare, Electron-appar, Windows-skalet)
    och alla processer som äger ett fönster fryses ALDRIG. De nätverksisoleras i
    stället (programregel + AI-portar + DoT 853 + AI-IP + hosts). Bara rena
    bakgrundsmotorer utan fönster pausas.
  • Windows Defender-komponenter pausas eller avslutas aldrig.
  • Aktivering/återställning körs i bakgrunden (""Aktiverar..."" / ""Avslutar..."").
    Alla brandväggsregler läggs till/tas bort med ETT PowerShell-anrop (reserv: ett
    netsh-skript). DNS-uppslag körs parallellt med 1,5 s tak.
  • Sammanfattningen visar t.ex. ""3 nätverksisolerade (GUI-säkert), 1 pausade
    (bakgrundsmotorer)"".
  • En andra start återställer och fokuserar det redan öppna fönstret (ingen dubblett).
  • Rättad sökväg till Windows hosts-fil.

[2] KLICKBARA STATUSRUTOR PÅ ÖVERSIKT
  • Poster, Trovärdiga, Okända, Osäkra, Högrisk och Fjärr/Tunnel går att klicka på
    (handpekare, hover-effekt, tooltip).
  • Klick öppnar en filtrerad lista med exakt de objekt rutan räknar, med banner
    ""Filter aktivt: ... (N objekt)"" och knappen ""Visa alla"".

[3] SJÄLVTEST: 14 nya självtester.

VERSION 2.1.0 (2026-12-24) · Regeldatabas 2026.12.24-r1
Djupförsvar mot skadlig AI — inspirerat av pålitliga open source-ramverk
(MITRE ATLAS 2026.12, OWASP LLM/Agentic/MCP Top 10, ProtectAI modelscan,
Trail of Bits fickling, JFrog GGUF-SSTI, Sysmon/Sigma, RethinkDNS/AdGuard)
--------------------------------------------------------------------
[1] STATISK AI-MODELLSKANNER & KARANTÄN (utan att någonsin köra filen)
  • Pickle / PyTorch (.pkl, .pt, .pth, .bin, .ckpt, ZIP-arkiv):
    Inbyggd opkod-parser (protokoll 0–5) som kontrollerar GLOBAL,
    STACK_GLOBAL, REDUCE, INST, NEWOBJ och BUILD mot en strikt vitlista
    och larmar för farliga importer (os, posix, nt, subprocess, eval,
    exec, socket, ctypes, marshal, webbrowser m.fl.).
  • GGUF (.gguf): Binär header- och KV-metadata-parser som granskar
    tokenizer.chat_template mot Jinja2 SSTI / CVE-2024-34359.
  • Safetensors, ONNX & Keras (.h5/.keras): Validerar JSON-headerstorlek,
    custom-operatorer och farliga Keras Lambda-lager.
  • Säker 1-klicks Karantän med SHA-256-manifest och återställningsstöd.

[2] LOKAL MCP- & AGENTGRANSKARE MED RUG-PULL-SKYDD (mcp-pins.json)
  • Parsar lokala MCP-konfigurationer (Claude, Cursor, VS Code, Windsurf,
    Kimi) och agentregler 100% lokalt utan att starta MCP-kommandon.
  • Upptäcker dold Unicode (zero-width, Trojan Source bidi, Tag-block),
    prompt-injektion, skalkommandon och överdrivna fil/nätverksargument.
  • SHA-256-pinning i mcp-pins.json: larmar direkt (KRITISK RUG-PULL,
    AML.T0109 / MCP-03) om en godkänd MCP-server ändras i efterhand.

[3] KRYPTERAD DNS-TÅLIG BLOCKERING (DoH / DoT)
  • Utbyggd Total AI-låsning med programspecifika brandväggsregler för
    upptäckta AI-binärer, blockering av utgående port 853 (DNS-over-TLS),
    valfri spärr av kända publika DoH-resolvers (TCP/UDP 443) samt
    brandväggsblockering på upplösta IP-adresser för stora AI-domäner.
  • Alla regler har prefixet HashaGO-AI-Lockdown-* och återställs helt
    automatiskt när låsningen avslutas.

[4] LAN-, IPv6-, UDP- & TUNNELDETEKTOR
  • Utökad GetExtendedTcpTable + GetExtendedUdpTable för både IPv4 & IPv6.
  • Upptäcker AI-tjänster exponerade på 0.0.0.0 / :: samt aktiva
    omvända tunnlar (ngrok, cloudflared, frpc, bore, tailscaled, ssh -R).

[5] BETEENDEREGLER I SIGMA-STIL & OMDÖPTA BINÄRER
  • Realtidskorrelation av processträd + valfri Windows Security (4688) /
    Sysmon (Event ID 1) för AI-processer som startar PowerShell/cmd/mshta/
    curl/certutil, kodade PowerShell-kommandon (-enc) och nedladdningar.
  • Upptäcker omdöpta systembinärer via PE OriginalFilename-mismatch.

[6] DJUP PERSISTENS- & WEBBLÄSARTILLÄGGSGRANSKARE
  • Granskar Run/RunOnce, Autostart, Schemalagda aktiviteter, Tjänster,
    WMI-prenumerationer och PowerShell-profiler ($PROFILE).
  • Granskar webbläsartillägg i ALLA Chrome/Edge/Brave-profiler efter
    AI-koppling och högriskbehörigheter (<all_urls>, webRequest,
    nativeMessaging, clipboardRead, cookies, scripting).

[7] EXPORT FÖR ANDRA ENHETER (Android, Router/DNS, Linux, Windows)
  • Ny flik 'Andra enheter' med 1-klicks export av färdiga blocklistor
    och skript (hosts, AdGuard Home, Pi-hole, dnsmasq, Unbound, RPZ,
    Technitium, Linux nftables, Windows Firewall -Undo) + svensk guide
    för Android (RethinkDNS / NetGuard) + CHECKSUMS.sha256.

[8] SJÄLVHÄRDNING, MITRE ATLAS & OWASP-TAGGAR
  • Varje säkerhetslarm märks med MITRE ATLAS- och OWASP-ID (t.ex.
    AML.T0010, AML.T0051, AML.T0142, LLM04, ASI02, MCP-03).
  • Ny funktion 'Verifiera programintegritet' kontrollerar SHA-256 på
    hashago-ai-manager.exe, policy.sha256, mcp-pins.json och SIEM-loggen.


VERSION 2.0.0 (2026-12-24) — Utvecklad för myndighets- och företagsmiljöer
--------------------------------------------------------------------
• TOTAL TILLFÄLLIG AI-LÅSNING ('Blockera all AI'):
  Blockerar tillfälligt ALL AI — inklusive tidigare tillåten/vitlistad AI.
  Sparade regler i overrides.json bevaras och återställs vid 'Återställ'.
• Realtids Process- & Körtidsskydd (Authenticode, SHA-256, Suspend/Resume).
• Nätverks-, Port- & Moln-AI-skydd (GetExtendedTcpTable, Brandvägg, Hosts).
• Shadow-AI-, Windows-AI-, Fjärråtkomst- & Baslinjeskanning.
• Manipulationssäker SIEM-granskningslogg med obruten SHA-256-haschkedja.
• 0% Telemetri, retro Win95 HashaGO-design & Shiba Inu-emblem.


VERSION 0.2.0 (2026-12-20)
--------------------------------------------------------------------
• Lade till signatures.toml, overrides.json, baslinje, Windows-AI,
  Fjärråtkomst och Persistens.


VERSION 0.1.1 (2026-12-17)
--------------------------------------------------------------------
• Första versionen med grundläggande lokal AI-övervakning och logg.
";
        }
    }
}
