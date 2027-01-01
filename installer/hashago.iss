; Inno Setup script for HashaGO AI-Manager (Inno Setup 6.3 or later).
; Build with: powershell -File .\installer\build-installer.ps1
; Mirrors package\install.ps1: per-user install, same shortcuts, app.sha256 and upgrade marker.

#ifndef AppVersion
  #define AppVersion "3.2.3"
#endif
#ifndef SourceDir
  #define SourceDir "..\release\package"
#endif
#ifndef OutDir
  #define OutDir "..\release"
#endif

#define AppName "HashaGO AI-Manager"
#define AppExe "hashago-ai-manager.exe"
#define AppIco "hashago-ai-manager.ico"
#define LinkName "HashaGO-AI Manager.lnk"
#define LinkComment "HashaGO AI-Manager v" + AppVersion + " - Free Anti-AI CyberSecurity System Monitor"
#define RepoUrl "https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor"

[Setup]
AppId={{99E6E04A-032B-48CE-A993-5331616AC101}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} v{#AppVersion} (developer preview)
AppPublisher=HashaGO
AppPublisherURL={#RepoUrl}
AppSupportURL={#RepoUrl}/issues
AppUpdatesURL={#RepoUrl}/releases
AppCopyright=MIT License
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Setup
VersionInfoCompany=HashaGO
DefaultDirName={localappdata}\HashaGO-AI Manager
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DisableWelcomePage=no
UsePreviousTasks=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; The uninstaller lives in a subfolder: file integrity monitoring watches *.exe in the install folder itself.
UninstallFilesDir={app}\uninstaller
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#AppIco}
SetupIconFile={#SourceDir}\{#AppIco}
WizardStyle=modern
WizardImageFile=wizard-202.bmp,wizard-336.bmp
WizardSmallImageFile=wizard-small-58.bmp,wizard-small-124.bmp
OutputDir={#OutDir}
OutputBaseFilename=HashaGO-AI-Manager-Setup
Compression=lzma2
SolidCompression=yes
CloseApplications=no
RestartApplications=no
ShowLanguageDialog=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
WelcomeLabel1=Welcome to [name/ver] Setup
WelcomeLabel2=This installs [name] for your Windows account. No administrator rights are needed.%n%nExisting settings, rules and logs are kept.%n%nThis is an early developer preview under the MIT license. Try it on a test machine or in a VM.%n%nClick Next to continue.

[Tasks]
; Each option has two variants so that an existing installation keeps its current choices.
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked; Check: not KeepDesktop
Name: "desktopicon_keep"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"; Check: KeepDesktop
Name: "startup"; Description: "&Start HashaGO with Windows"; GroupDescription: "Startup:"; Check: not NoStartup
Name: "startup_off"; Description: "&Start HashaGO with Windows"; GroupDescription: "Startup:"; Flags: unchecked; Check: NoStartup

[Dirs]
Name: "{app}\logs"; Flags: uninsneveruninstall
Name: "{app}\quarantine"; Flags: uninsneveruninstall

[Files]
Source: "{#SourceDir}\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\{#AppIco}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\hashago-ai-manager-logo.jpg"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\HashaGO-AI Manager"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppIco}"; Comment: "{#LinkComment}"
Name: "{userdesktop}\HashaGO-AI Manager"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppIco}"; Comment: "{#LinkComment}"; Check: WantDesktop

[Run]
Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Description: "Launch {#AppName} now"; Flags: nowait postinstall skipifsilent

[Code]
const
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  RunValue = 'HashaGO-AI Manager';

type
  TSysTime = record
    Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds: Word;
  end;

var
  OldExeSha: String;
  RemoveData, ChoicesRead, ExistingDesktop, ExistingNoStartup: Boolean;

procedure GetSystemTime(var T: TSysTime); external 'GetSystemTime@kernel32.dll stdcall';
function CreateFileW(FileName: String; Access, Share: Cardinal; Security: Longint; Disposition, Flags: Cardinal; Template: Longint): Longint;
  external 'CreateFileW@kernel32.dll stdcall';
function CloseHandle(Handle: Longint): Boolean; external 'CloseHandle@kernel32.dll stdcall';

function AppDir: String;
begin
  Result := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
end;

function ExePath: String;
begin
  Result := AppDir + '\{#AppExe}';
end;

function LinkIn(const Folder: String): String;
begin
  Result := ExpandConstant(Folder) + '\{#LinkName}';
end;

function Sha(const F: String): String;
begin
  Result := '';
  if FileExists(F) then
  try
    Result := Lowercase(GetSHA256OfFile(F));
  except
    Result := '';
  end;
end;

function IsLocked(const F: String): Boolean;
var
  H: Longint;
begin
  Result := False;
  if not FileExists(F) then Exit;
  { GENERIC_WRITE, no sharing, OPEN_EXISTING }
  H := CreateFileW(F, $40000000, 0, 0, 3, $80, 0);
  if H = -1 then Result := True else CloseHandle(H);
end;

procedure KillImage(const Image: String);
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ' + Image, '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ The app hides to the tray when closed, so stop it the way install.ps1 does. }
function StopApp: Boolean;
var
  I: Integer;
begin
  if IsLocked(ExePath) then
  begin
    KillImage('{#AppExe}');
    for I := 1 to 20 do
    begin
      if not IsLocked(ExePath) then Break;
      Sleep(250);
    end;
  end;
  Result := not IsLocked(ExePath);
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  if not IsDotNetInstalled(net48, 0) then
  begin
    SuppressibleMsgBox('HashaGO AI-Manager needs Microsoft .NET Framework 4.8, which was not found on this PC.' + #13#10#13#10 +
      'Please run Windows Update, or get .NET Framework 4.8 from https://dotnet.microsoft.com/download/dotnet-framework/net48, and then start Setup again.',
      mbInformation, MB_OK, IDOK);
    Result := False;
  end;
end;

procedure ReadChoices;
begin
  if ChoicesRead then Exit;
  ChoicesRead := True;
  if FileExists(ExpandConstant('{localappdata}\HashaGO-AI Manager\{#AppExe}')) then
  begin
    ExistingDesktop := FileExists(LinkIn('{userdesktop}'));
    ExistingNoStartup := not FileExists(LinkIn('{userstartup}'));
  end;
end;

function KeepDesktop: Boolean;
begin
  ReadChoices;