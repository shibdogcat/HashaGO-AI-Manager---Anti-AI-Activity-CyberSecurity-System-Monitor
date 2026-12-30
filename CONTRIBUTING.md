# Contributing to HashaGO AI-Manager

Thanks for stopping by. HashaGO is a ground-zero codebase and UI project, so the whole idea is that other people build on it. New tools, detection rules, translations, cross-platform experiments, UI polish, tests, docs and bug reports are all welcome. You are also free to fork it and go your own way.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Getting started

Looking for something small? Browse the [good first issues](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22). For questions and ideas, use [Discussions](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/discussions).

1. Search existing issues before opening a new one.
2. Open an issue and describe the idea before starting a larger change.
3. Fork the repository and create a branch.
4. Build and run the self-tests.
5. Open a pull request and fill in the template.

## Build and test

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -RunTests
```

Output goes to `release\`. You can also run `hashago-ai-manager.exe --self-test` directly.

## Protect personal data

Logs, screenshots and exports often contain usernames, hostnames, IP addresses and installed software. Remove them before attaching anything. Never submit `settings.v2.json`, `pin.json` or cluster keys.

## Code guidelines

- **C# 5.** The project builds with the compiler bundled with .NET Framework 4.x. Avoid newer syntax such as string interpolation (`$"..."`), `?.`, `nameof` and expression-bodied members.
- **No external dependencies.** Use only .NET Framework 4.8 and built-in Windows APIs.
- **No telemetry.** Don't add network calls the user didn't ask for.
- **Safe defaults.** Actions that change the system should be off or in dry run by default, and reversible where possible.
- **Tests.** Add a self-test in `src/SelfTests*.cs` for new logic and fixed bugs. Use made-up paths like `C:\Users\x`.
- **UI.** Keep the Win95 style from `src/RetroTheme.cs`. Leave room for text at 125% scaling.
- **Compatibility.** Keep existing JSON keys and IDs, even the Swedish ones, or migrate them.
- **Changelog.** Describe visible changes under "Unreleased" in `CHANGELOG.md`.

## How to add a tool

Each sidebar tab is a `Control` built by a method on the partial class `MainForm`. Keep logic and UI in separate files so the logic can be tested. `src/CleanerEngine.cs` and `src/MainForm.Cleaner.cs` are a real example.

### 1. Write the logic: `src/MyTool.cs`

```csharp
using System.IO;
using System.Linq;

namespace HashaGoAiManager
{
    public static class MyTool
    {
        public static long FreeBytes(string drive)
        {
            return DriveInfo.GetDrives().Where(d => d.IsReady && d.Name == drive).Sum(d => d.AvailableFreeSpace);
        }
    }
}
```

### 2. Write the page: `src/MainForm.MyTool.cs`

```csharp
using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public partial class MainForm
    {
        private const string MyToolTab = "My tool";

        private Control BuildMyToolPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var output = new Label { Location = new Point(12, 56), AutoSize = true, Text = "Ready." };
            var run = new RetroButton { Text = "Check free space", Location = new Point(12, 12), Size = new Size(180, 30), BackColor = RetroColors.BadgeMint };
            run.Click += (s, e) =>
            {
                string drive = Path.GetPathRoot(Environment.SystemDirectory);
                output.Text = CleanerEngine.FormatSize(MyTool.FreeBytes(drive)) + " free on " + drive;
            };
            root.Controls.Add(run);
            root.Controls.Add(output);
            return root;
        }
    }
}
```

### 3. Register the tab

In `BuildLayout()` in `src/MainForm.cs`, add `MyToolTab` to the `tabs` array:

```csharp
"Log (SIEM)", "Other devices", CleanerTab, MyToolTab, "Settings", "Changelog", "About"
```

Then add the page next to the others:

```csharp
_pages[MyToolTab] = BuildMyToolPage();
```

### 4. Add a self-test: `src/SelfTests.MyTool.cs`

```csharp
using System;

namespace HashaGoAiManager
{
    public static partial class SelfTests
    {
        private static void RunMyToolTests(string tmpDir, Action<bool, string> A)
        {
            Check(A, "144. MyTool returns 0 for an unknown drive", () => MyTool.FreeBytes("?:\\") == 0);
        }
    }
}
```

Call `RunMyToolTests(tmpDir, Assert);` right after `RunV320Tests(tmpDir, Assert);` in `src/SelfTests.cs`. Use the next free test number.

### 5. Build

Run `build.ps1 -RunTests`. Every `.cs` file in `src/` is compiled automatically.

### Useful hooks inside MainForm

| Need | Use |
|---|---|
| App data folder | `_baseDir` |
| A styled table | `CreateRetroGrid()` |
| Switch tabs | `SwitchTab("Overview")` |
| Write to the audit log | `SiemUtil.Log(_audit, "mytool", "MYTOOL_RUN", "target", "details")` |
| Require the Admin PIN, if enabled | `if (!RequireAdminAuthIfEnabled("Run my tool", AdminGate.Other)) return;` |

Run slow work on a background thread and marshal results back with `BeginInvoke`, as `CleanerBackground` in `MainForm.Cleaner.cs` does. If an action deletes or changes anything, show a preview and ask for confirmation first.

## Adding detection rules

| Kind | Where |
|---|---|
| AI app and process signatures | `src/SignatureDb.cs` (or a local `signatures.toml` to experiment) |
| Behavior rules | `src/BehaviorRules.cs` |
| Event log rules | `src/LogRuleEngine.cs` (or a local `rules.local.json`) |
| Configuration checks | `src/ConfigAssessment.cs` |
| Vulnerability entries | `src/VulnerabilityDetector.cs` (or a local `vuln-feed.json`) |

Include one test case that should match and one that should not.

## Original work

Only submit code and rules you wrote yourself or have the right to license under MIT. Don't copy code, rules or policy files from projects with other licenses, such as GPL or AGPL projects. Ideas and inspiration are welcome; please credit the source.

## License

By contributing, you agree that your contribution is published under the [MIT license](LICENSE).
