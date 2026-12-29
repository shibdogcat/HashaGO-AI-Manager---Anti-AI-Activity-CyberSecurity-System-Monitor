# Säkerhetspolicy / Security policy

## Rapportera en sårbarhet

**Öppna inte ett publikt ärende (issue) för säkerhetsbrister.**

Använd GitHubs privata sårbarhetsrapportering:

1. Gå till fliken **Security** i det här arkivet.
2. Välj **Report a vulnerability** ([direktlänk](https://github.com/GITHUB_OWNER/hashago-ai-manager/security/advisories/new)).
3. Beskriv problemet, vilken version det gäller, hur det återskapas och vilken påverkan det har.

Rapporten syns bara för dig och projektets ansvariga. Projektet har ingen e-postadress för rapportering. Om knappen saknas: öppna ett vanligt ärende med enbart texten "Jag vill rapportera en sårbarhet privat", utan några detaljer.

## Vad du kan förvänta dig

Projektet drivs ideellt. Vi försöker bekräfta mottagandet så snart vi kan, men kan inte lova någon fast svarstid. Vi stämmer av tidpunkten för publicering med dig och krediterar dig om du vill.

## Versioner som stöds

| Version | Stöds |
|---|---|
| 3.1.x (senaste utgåvan) | Ja |
| Äldre än 3.1 | Nej |

## Omfattning

Exempel på sådant vi vill veta: kodkörning via en modellfil eller konfigurationsfil som programmet läser, behörighetshöjning via installations- eller härdningsskripten, förfalskade klusterorder och sätt att kringgå Admin-PIN.

Kända begränsningar i [README](README.md#kända-begränsningar), till exempel att en lokal administratör kan stoppa ett program i användarläge, räknas normalt inte som nya sårbarheter. Förbättringsförslag kring dem är ändå välkomna.

## Status

HashaGO-AI Manager är **inte säkerhetscertifierat**. Inget oberoende penetrationstest har gjorts. Programfilen är inte kodsignerad.

---

## English

**Do not open a public issue for security vulnerabilities.** Use GitHub private vulnerability reporting: the **Security** tab → **Report a vulnerability** ([direct link](https://github.com/GITHUB_OWNER/hashago-ai-manager/security/advisories/new)). Include the affected version, steps to reproduce and impact. There is no reporting email address. If the button is unavailable, open an issue saying only that you want to report a vulnerability privately, with no details.

This is a volunteer project. We will try to acknowledge reports promptly but cannot promise a fixed response time. Only the latest 3.1.x release is supported. The software is not security certified, has had no independent penetration test, and its binary is not code-signed.
