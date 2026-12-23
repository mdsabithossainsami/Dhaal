; Installs for the current user. Only adding the certificate asks for an administrator.
; The version comes from the built program, so it is written down in one place only (Cargo.toml).
#define Program "..\target\release\dhaal.exe"
#define Version GetStringFileInfo(Program, "ProductVersion")
[Setup]
AppId={{6B1E3A52-8C1B-4B52-9E0E-3D2F5B7C9A41}
AppName=Dhaal
AppVersion={#Version}
AppVerName=Dhaal {#Version}
AppPublisher=mdsabithossainsami
AppPublisherURL=https://github.com/mdsabithossainsami/Dhaal
AppSupportURL=https://github.com/mdsabithossainsami/Dhaal/issues
VersionInfoVersion={#Version}
DefaultDirName={localappdata}\Programs\Dhaal
DisableWelcomePage=yes
DisableDirPage=no
DisableProgramGroupPage=yes
DisableReadyPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir=.
OutputBaseFilename=Dhaal-Setup
SetupIconFile=..\icons\icon.ico
WizardImageFile=side.png
WizardSmallImageFile=small.png
UninstallDisplayIcon={app}\dhaal.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern dynamic
CloseApplications=no
; Tells Explorer to read the icons again. Otherwise shortcuts and the taskbar can keep an old one from its cache.
ChangesAssociations=yes

[Files]
Source: "{#Program}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE.md"; DestDir: "{app}\licences"
Source: "..\CREDITS.md"; DestDir: "{app}\licences"
Source: "..\ui\AnekBangla-OFL.txt"; DestDir: "{app}\licences"

[InstallDelete]
Type: files; Name: "{app}\licences\uBlock-LICENSE.txt"
Type: files; Name: "{app}\README.md"

[Tasks]
Name: desktop; Description: "Desktop shortcut"

[Icons]
Name: "{autoprograms}\Dhaal"; Filename: "{app}\dhaal.exe"
Name: "{autodesktop}\Dhaal"; Filename: "{app}\dhaal.exe"; Tasks: desktop

[Run]
Filename: "{app}\dhaal.exe"; Description: "Open Dhaal"; Flags: postinstall nowait skipifsilent
; An update runs without questions and brings the shield back by itself.
Filename: "{app}\dhaal.exe"; Parameters: "--hidden"; Flags: nowait; Check: Updating('0')
Filename: "{app}\dhaal.exe"; Flags: nowait; Check: Updating('1')

[UninstallRun]
; Stops the shield, then puts Windows' proxy setting back and removes the certificate (Windows asks first).
Filename: "{app}\dhaal.exe"; Parameters: "--quit"; RunOnceId: quit
Filename: "{sys}\timeout.exe"; Parameters: "/t 2 /nobreak"; Flags: runhidden; RunOnceId: wait
Filename: "{app}\dhaal.exe"; Parameters: "--cleanup"; RunOnceId: cleanup

[UninstallDelete]
; Settings, counts and the certificate's key.
Type: filesandordirs; Name: "{localappdata}\Dhaal"

[Code]
var Permission: TInputOptionWizardPage;

function Updating(Show: String): Boolean;
begin
  Result := WizardSilent and (ExpandConstant('{param:SHOW|0}') = Show);
end;

procedure InitializeWizard;
begin
  Permission := CreateInputOptionPage(wpWelcome, 'Block YouTube ads', 'A CA certificate needs your permission.',
    'It lets Dhaal open encrypted pages on this PC and take the ads out. The key never leaves this PC, and known bank and payment sites are never opened.', True, False);
  Permission.Add('Accept (recommended)');
  Permission.Add('Don''t accept. YouTube ads will not be blocked, and Dhaal works at low power');
  Permission.SelectedValueIndex := 0;
end;

{ Installing needs no administrator, so the folder has to be one this user may write to. }
function NextButtonClick(Page: Integer): Boolean;
var Dir, Probe: String; Made: Boolean;
begin
  Result := True;
  if Page <> wpSelectDir then exit;
  Dir := WizardDirValue;
  Made := not DirExists(Dir);
  Probe := AddBackslash(Dir) + 'dhaal-write-test.tmp';
  Result := ForceDirectories(Dir) and SaveStringToFile(Probe, 'test', False);
  DeleteFile(Probe);
  if Made then RemoveDir(Dir);
  if not Result then SuppressibleMsgBox('Windows does not let Dhaal write to this folder. Please choose another one, for example on drive D: or in your own user folder.', mbError, MB_OK, IDOK);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var Code: Integer;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\dhaal.exe')) then begin
    Exec(ExpandConstant('{app}\dhaal.exe'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
    Sleep(2000);
  end;
end;

{ The certificate comes first, and only after a yes on the first page. A silent install asks nothing, so it adds none. }
procedure CurStepChanged(CurStep: TSetupStep);
var Code: Integer;
begin
  if (CurStep <> ssInstall) or WizardSilent or (Permission.SelectedValueIndex <> 0) then exit;
  WizardForm.StatusLabel.Caption := 'Adding the certificate...';
  ExtractTemporaryFile('dhaal.exe');
  if Exec(ExpandConstant('{tmp}\dhaal.exe'), '--prepare', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
    if not ShellExec('runas', ExpandConstant('{sys}\certutil.exe'), '-f -addstore Root "' + ExpandConstant('{localappdata}\Dhaal\ca.cer') + '"', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      { Declined or failed: the app offers the certificate again when it opens. }
      Log('The certificate was not added.');
end;
