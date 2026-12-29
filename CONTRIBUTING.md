# Bidra till HashaGO-AI Manager

Tack för att du vill hjälpa till. Felrapporter, förbättrade detekteringsregler, dokumentation, översättningar och kod är alla välkomna. Du får skriva på svenska eller engelska.

Alla som deltar följer [uppförandekoden](CODE_OF_CONDUCT.md). Säkerhetsbrister rapporteras privat enligt [SECURITY.md](SECURITY.md).

## Kom igång

1. Leta efter befintliga ärenden innan du skapar ett nytt.
2. Öppna ett ärende och beskriv idén innan du gör en större ändring.
3. Forka arkivet och skapa en gren för ändringen.
4. Bygg och kör självtesterna (se nedan).
5. Öppna en pull request och fyll i mallen.

## Skydda personuppgifter

Loggar, skärmbilder och exporter från programmet innehåller ofta användarnamn, datornamn, IP-adresser och installerade program. Ta bort sådant innan du bifogar något. Skicka aldrig in `settings.v2.json`, `pin.json` eller klusternycklar.

## Bygga och testa

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -RunTests
```

Resultatet hamnar i `release\`. Självtesterna kan också köras direkt med `hashago-ai-manager.exe --self-test`.

## Riktlinjer för kod

- **C# 5.** Projektet byggs med kompilatorn som följer med .NET Framework 4.x. Undvik nyare syntax som stränginterpolering (`$"..."`), `?.`, `nameof` och uttryckskroppar.
- **Inga externa beroenden.** Använd bara .NET Framework 4.8 och Windows inbyggda API:er.
- **Ingen telemetri.** Lägg inte till nätverksanrop som sker utan att användaren bett om det.
- **Säkra standardlägen.** Åtgärder som ändrar systemet ska vara avstängda eller i testläge från början och gå att ångra där det är möjligt.
- **Tester.** Lägg till ett självtest i `src/SelfTests*.cs` för ny detekteringslogik och för rättade fel. Använd påhittade sökvägar som `C:\Users\x`.
- **Gränssnitt.** Behåll Win95-stilen i `src/RetroTheme.cs`.
- **Ändringslogg.** Beskriv synliga ändringar i `CHANGELOG.md` under "Ej utgiven".

## Egen kod

Skicka bara in kod och regler som du själv har skrivit eller har rätt att licensiera under MIT. Kopiera inte kod, regler eller policyfiler från projekt med andra licenser, till exempel GPL- eller AGPL-licensierade projekt. Idéer och inspiration är välkomna; ange gärna källan.

## Bra ställen att börja

- Engelsk översättning av gränssnittet.
- Redigerare i gränssnittet för egna loggregler och sårbarhetsflöden.
- Färre falsklarm.
- `uninstall.ps1` lämnar kvar genvägen i Autostart-mappen.

## Licens

Genom att bidra godkänner du att ditt bidrag publiceras under [MIT-licensen](LICENSE).

---

## English summary

Contributions in English or Swedish are welcome. Open an issue before larger changes, then fork, branch and send a pull request. Build and test with `build.ps1 -RunTests`. Keep to C# 5 syntax and add no external dependencies or telemetry. Strip usernames, hostnames and IP addresses from logs and screenshots. Only submit code you have the right to license under MIT; do not copy code or rules from incompatibly licensed projects. Contributions are licensed under MIT.
