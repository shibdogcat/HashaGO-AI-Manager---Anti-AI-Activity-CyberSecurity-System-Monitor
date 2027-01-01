; Inno Setup script for HashaGO AI-Manager (Inno Setup 6.3 or later).
; Build with: powershell -File .\installer\build-installer.ps1
; Mirrors package\install.ps1: per-user install, same shortcuts, app.sha256 and upgrade marker.

#ifndef AppVersion
  #define AppVersion "3.2.2"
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
  Result := ExistingDesktop;
end;

function NoStartup: Boolean;
begin
  ReadChoices;
  Result := ExistingNoStartup;
end;

function WantDesktop: Boolean;
begin
  if KeepDesktop then Result := WizardIsTaskSelected('desktopicon_keep') else Result := WizardIsTaskSelected('desktopicon');
end;

function WantStartup: Boolean;
begin
  if NoStartup then Result := WizardIsTaskSelected('startup_off') else Result := WizardIsTaskSelected('startup');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Legacy: String;
begin
  Result := '';
  Legacy := ExpandConstant('{userstartup}\hashagosysmon.lnk');
  if FileExists(Legacy) then
  begin
    KillImage('hashagosysmon.exe');
    DeleteFile(Legacy);
  end;
  OldExeSha := Sha(ExePath);
  if not StopApp then
  begin
    { An elevated instance may hold the file: move it aside, like install.ps1. }
    if not RenameFile(ExePath, ExePath + '.old-' + GetDateTimeString('yyyymmdd-hhnnss', '-', '-')) then
      Result := 'HashaGO AI-Manager is still running and could not be closed. Exit it from the system tray and try again.';
  end;
end;

function JsonStr(S: String): String;
begin
  StringChangeEx(S, '\', '\\', True);
  StringChangeEx(S, '"', '\"', True);
  Result := '"' + S + '"';
end;

function Pad(N, Len: Integer): String;
begin
  Result := IntToStr(N);
  while Length(Result) < Len do Result := '0' + Result;
end;

function UtcNow: String;
var
  T: TSysTime;
begin
  GetSystemTime(T);
  Result := Pad(T.Year, 4) + '-' + Pad(T.Month, 2) + '-' + Pad(T.Day, 2) + 'T' + Pad(T.Hour, 2) + ':' + Pad(T.Minute, 2) + ':' +
    Pad(T.Second, 2) + '.' + Pad(T.Milliseconds, 3) + 'Z';
end;

procedure AddEntry(var List: String; const F: String);
var
  H: String;
begin
  H := Sha(F);
  if H = '' then Exit;
  if List <> '' then List := List + ',' + #13#10;
  List := List + '    ' + JsonStr(F) + ': ' + JsonStr(H);
end;

procedure WriteBaseline(const NewSha: String);
var
  F: String;
  Cur: TArrayOfString;
begin
  F := AppDir + '\app.sha256';
  if FileExists(F) and LoadStringsFromFile(F, Cur) then
    if GetArrayLength(Cur) > 0 then
      if Pos(NewSha, Lowercase(Trim(Cur[0]))) = 1 then Exit;
  SetArrayLength(Cur, 1);
  Cur[0] := NewSha + '  {#AppExe}';
  SaveStringsToUTF8File(F, Cur, False);
end;

procedure WriteMarker(const NewSha: String);
var
  List, Json, D: String;
  Lines: TArrayOfString;
begin
  D := AppDir;
  List := '';
  AddEntry(List, ExePath);
  AddEntry(List, D + '\{#AppIco}');
  AddEntry(List, D + '\hashago-ai-manager-logo.jpg');
  AddEntry(List, D + '\CHANGELOG.md');
  AddEntry(List, D + '\README.txt');
  AddEntry(List, D + '\LICENSE.txt');
  AddEntry(List, D + '\app.sha256');
  AddEntry(List, LinkIn('{userdesktop}'));
  AddEntry(List, LinkIn('{userprograms}'));
  AddEntry(List, LinkIn('{userstartup}'));
  Json := '{' + #13#10 +
    '  "Version": "{#AppVersion}",' + #13#10 +
    '  "CreatedUtc": ' + JsonStr(UtcNow) + ',' + #13#10 +
    '  "OldExeSha256": ' + JsonStr(OldExeSha) + ',' + #13#10 +
    '  "NewExeSha256": ' + JsonStr(NewSha) + ',' + #13#10 +
    '  "Files": {' + #13#10 + List + #13#10 + '  }' + #13#10 + '}';
  SetArrayLength(Lines, 1);
  Lines[0] := Json;
  if not SaveStringsToUTF8FileWithoutBOM(D + '\siem\upgrade-marker.json', Lines, False) then
    Log('Could not write the upgrade marker');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  NewSha, Lnk: String;
  Upgraded: Boolean;
begin
  if CurStep <> ssPostInstall then Exit;
  NewSha := Sha(ExePath);
  Upgraded := (OldExeSha <> '') and (NewSha <> '') and (OldExeSha <> NewSha);
  if NewSha <> '' then WriteBaseline(NewSha);

  if not WantDesktop then DeleteFile(LinkIn('{userdesktop}'));

  Lnk := LinkIn('{userstartup}');
  if WantStartup then
  begin
    { Leave an unchanged startup shortcut alone so file integrity monitoring stays quiet. }
    if Upgraded or not FileExists(Lnk) then
    try
      CreateShellLink(Lnk, '{#LinkComment}', ExePath, '', AppDir, AppDir + '\{#AppIco}', 0, SW_SHOWNORMAL);
    except
      Log('Could not create the startup shortcut: ' + GetExceptionMessage);
    end;
  end
  else
    DeleteFile(Lnk);

  if Upgraded and DirExists(AppDir + '\siem') then WriteMarker(NewSha);
end;

function InitializeUninstall: Boolean;
begin
  RemoveData := False;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  D: String;
begin
  D := AppDir;
  if CurUninstallStep = usUninstall then
  begin
    RemoveData := False;
    if not UninstallSilent then
      RemoveData := SuppressibleMsgBox('Do you want to keep your HashaGO settings, rules and logs?' + #13#10#13#10 +
        'Yes (recommended): keep them in ' + D + #13#10 +
        'No: delete them permanently, including quarantined files.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON1, IDYES) = IDNO;
    StopApp;
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteValue(HKCU, RunKey, RunValue);
    DeleteFile(LinkIn('{userdesktop}'));
    DeleteFile(LinkIn('{userprograms}'));
    DeleteFile(LinkIn('{userstartup}'));
    DeleteFile(D + '\app.sha256');
    DeleteFile(D + '\uninstall.ps1');
    DeleteFile(D + '\LASAMIG.txt');
    DelTree(D + '\{#AppExe}.old-*', False, True, False);
    if RemoveData and (CompareText(D, ExpandConstant('{localappdata}\HashaGO-AI Manager')) = 0) then
      DelTree(D, True, True, True)
    else
    begin
      RemoveDir(D + '\logs');
      RemoveDir(D + '\quarantine');
      RemoveDir(D);
    end;
  end;
end;
