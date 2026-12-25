; Installs for the current user. Only adding the certificate asks for an administrator.
; The version comes from the built program, so it is not written down here again.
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
; "D:\Apps" becomes "D:\Apps\Dhaal", so Dhaal always has a folder of its own.
AppendDefaultDirName=yes
DirExistsWarning=no
DisableWelcomePage=yes
DisableDirPage=no
DisableProgramGroupPage=yes
DisableReadyPage=yes
; Dhaal opens by itself and is already on, so there is nothing left to press.
DisableFinishedPage=yes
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

[Messages]
DownloadingLabel2=Connecting to Microsoft...
WizardSelectDir=Choose a folder
SelectDirDesc=Where should Dhaal be installed?
SelectDirLabel3=Dhaal will be installed into this folder.
SelectDirBrowseLabel=To use another folder or drive, press Browse. Otherwise press Next.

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
Name: startup; Description: "Start Dhaal with Windows"; Check: FirstTime

[Icons]
Name: "{autoprograms}\Dhaal"; Filename: "{app}\dhaal.exe"
Name: "{autodesktop}\Dhaal"; Filename: "{app}\dhaal.exe"; Tasks: desktop

[Run]
Filename: "{app}\dhaal.exe"; Flags: nowait skipifsilent runasoriginaluser; Check: HasWebView
; Without WebView2 there is no window, but the shield works.
Filename: "{app}\dhaal.exe"; Parameters: "--hidden"; Flags: nowait skipifsilent runasoriginaluser; Check: not HasWebView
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
const
  WebViewKey = 'Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  { Microsoft's full installers (almost 300 MB). The small one fetches the same, but nobody would see how far it is. }
  WebViewUrl = 'https://go.microsoft.com/fwlink/p/?LinkId=2124701';
  WebViewUrlArm = 'https://go.microsoft.com/fwlink/p/?LinkId=2099616';

var Permission: TInputOptionWizardPage; WebViewPage: TDownloadWizardPage; OldDir: String; New: Boolean;
  Tick: DWORD; Got: Int64; Speed: Extended;

function GetTickCount: DWORD; external 'GetTickCount@kernel32.dll stdcall';

function WebViewIn(Root: Integer; Key: String): Boolean;
var Version: String;
begin
  Result := RegQueryStringValue(Root, Key, 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0');
end;

{ Dhaal's window is drawn by Microsoft's WebView2. Most PCs have it, but not Windows Sandbox and some with Windows 10. }
function HasWebView: Boolean;
begin
  Result := WebViewIn(HKLM32, 'SOFTWARE\' + WebViewKey) or WebViewIn(HKCU, 'Software\' + WebViewKey);
end;

{ Where the copy that is installed now lives; empty if there is none. }
function InstalledIn: String;
begin
  if not RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6B1E3A52-8C1B-4B52-9E0E-3D2F5B7C9A41}_is1', 'InstallLocation', Result) then Result := '';
  Result := RemoveBackslashUnlessRoot(Result);
end;

{ Stops the copy in this folder and waits until its file is free. }
function Stopped(Dir: String): Boolean;
var Code, Tries: Integer; Exe: String; F: TFileStream;
begin
  Exe := AddBackslash(Dir) + 'dhaal.exe';
  Result := (Dir = '') or not FileExists(Exe);
  if Result then exit;
  Exec(Exe, '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
  for Tries := 1 to 60 do begin
    Sleep(250);
    try
      F := TFileStream.Create(Exe, fmOpenReadWrite or fmShareExclusive);
      F.Free;
      Result := True;
      exit;
    except
    end;
  end;
end;

function Updating(Show: String): Boolean;
begin
  Result := WizardSilent and (ExpandConstant('{param:SHOW|0}') = Show);
end;

function SettingsFile: String;
begin
  Result := ExpandConstant('{localappdata}\Dhaal\settings.json');
end;

function InitializeSetup: Boolean;
begin
  New := not FileExists(SettingsFile);
  Result := True;
end;

{ No settings of an earlier Dhaal on this PC. }
function FirstTime: Boolean;
begin
  Result := New;
end;

{ The first start finds the shield already on. The pages of this setup have asked everything there is to ask. }
procedure SwitchOn;
var Text: String;
begin
  Text := '{"onboarded":true';
  if Permission.SelectedValueIndex = 0 then Text := Text + ',"https":true';
  if WizardIsTaskSelected('startup') then Text := Text + ',"autostart":true';
  if ForceDirectories(ExtractFileDir(SettingsFile)) then SaveStringToFile(SettingsFile, Text + '}', False);
end;

{ "4.2 MB", "310 KB" }
function Amount(Bytes: Extended): String;
begin
  if Bytes < 1048576 then Result := IntToStr(Round(Bytes / 1024)) + ' KB'
  else Result := Format('%.1f MB', [Bytes / 1048576]);
end;

{ How much is here, how fast it comes and how long it will still take. Written once a second. }
function Downloading(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
var Passed: DWORD; Text: String; Left: Extended;
begin
  Result := True;
  if (Tick = 0) or (Progress < Got) then begin
    Tick := GetTickCount; Got := Progress; Speed := 0;
    exit;
  end;
  Passed := GetTickCount - Tick;
  if (Passed < 1000) and (Progress <> ProgressMax) then exit;
  if Passed = 0 then Passed := 1;
  { A moving average, so that the numbers do not jump. }
  if Speed = 0 then Speed := (Progress - Got) * 1000.0 / Passed
  else Speed := Speed * 0.8 + (Progress - Got) * 1000.0 / Passed * 0.2;
  Tick := GetTickCount; Got := Progress;
  Text := Amount(Progress);
  if ProgressMax > 0 then Text := Text + ' of ' + Amount(ProgressMax);
  Text := Text + '     ' + Amount(Speed) + ' per second';
  if (ProgressMax > 0) and (Speed > 0) then begin
    Left := (ProgressMax - Progress) / Speed;
    if Left > 90 then Text := Text + '     about ' + IntToStr(Round(Left / 60)) + ' minutes left'
    else Text := Text + '     about ' + IntToStr(Round(Left) + 1) + ' seconds left';
  end;
  { The page writes the name of the file into the other label all the time. }
  WebViewPage.Msg1Label.Caption := Text;
end;

procedure InitializeWizard;
begin
  Permission := CreateInputOptionPage(wpWelcome, 'Block YouTube ads', 'A CA certificate needs your permission.',
    'It lets Dhaal open encrypted pages on this PC and take the ads out. The key never leaves this PC.', True, False);
  Permission.Add('Accept (recommended)');
  Permission.Add('Don''t accept. YouTube ads will not be blocked, and Dhaal works at low power');
  Permission.SelectedValueIndex := 0;
  WebViewPage := CreateDownloadPage('Getting WebView2', 'Dhaal needs this from Microsoft to show its window. The setup goes on by itself afterwards.', @Downloading);
  WebViewPage.ShowBaseNameInsteadOfUrl := True;
end;

{ Fetches WebView2 and installs it. True if it is there afterwards. }
function WebViewAdded: Boolean;
var Code: Integer; Url: String;
begin
  if IsArm64 then Url := WebViewUrlArm else Url := WebViewUrl;
  WebViewPage.Clear;
  WebViewPage.AbortButton.Show;
  WebViewPage.Add(Url, 'WebView2.exe', '');
  Tick := 0;
  WebViewPage.SetText(SetupMessage(msgDownloadingLabel2), '');
  WebViewPage.Show;
  try
    try
      WebViewPage.Download;
      WebViewPage.AbortButton.Hide;
      WebViewPage.SetText('Installing WebView2. This can take a minute...', '');
      WebViewPage.ProgressBar.Style := npbstMarquee;
      if not Exec(ExpandConstant('{tmp}\WebView2.exe'), '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
        Log(Format('WebView2 was not installed: %d', [Code]));
    except
      Log('WebView2 could not be fetched: ' + GetExceptionMessage);
    end;
  finally
    WebViewPage.ProgressBar.Style := npbstNormal;
    WebViewPage.Hide;
  end;
  Result := HasWebView;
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
begin
  Result := '';
  OldDir := InstalledIn;
  if not Stopped(OldDir) or not Stopped(ExpandConstant('{app}')) then
    Result := 'Dhaal is still running. Please close it with a right click on its icon by the clock, then try again.';
  { An update must not keep the shield down for a long download. }
  if (Result <> '') or WizardSilent or HasWebView then exit;
  { Without it, or when the download is stopped, Dhaal is installed all the same and blocks from the tray. }
  while not WebViewAdded do
    if SuppressibleMsgBox('WebView2 is not installed. Without it Dhaal blocks ads, but cannot show its window.' + #13#10#13#10 +
      'Please check your internet connection and try again. Or press Cancel to go on without it, and get it later from' + #13#10 +
      'https://developer.microsoft.com/microsoft-edge/webview2', mbError, MB_RETRYCANCEL, IDCANCEL) <> IDRETRY then break;
end;

{ Another folder was chosen this time: the old copy goes, and Windows starts the new one from now on. }
procedure Moved;
var Dir, Start: String;
begin
  Dir := AddBackslash(OldDir);
  if RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Dhaal', Start) then
    RegWriteStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Dhaal', '"' + ExpandConstant('{app}\dhaal.exe') + '" --hidden');
  DeleteFile(Dir + 'dhaal.exe');
  DeleteFile(Dir + 'unins000.exe'); DeleteFile(Dir + 'unins000.dat'); DeleteFile(Dir + 'unins000.msg');
  DeleteFile(Dir + 'licences\LICENSE.md'); DeleteFile(Dir + 'licences\CREDITS.md'); DeleteFile(Dir + 'licences\AnekBangla-OFL.txt');
  RemoveDir(Dir + 'licences'); RemoveDir(OldDir);
end;

{ Outside the user's own folders, everybody who uses this PC could swap the program for something else.
  Dhaal's own folder is closed to them. Drives without permissions (FAT) stay as they are. }
procedure CloseFolder;
var App, Who: String; Code: Integer;
begin
  App := ExpandConstant('{app}');
  if (Pos(Lowercase(AddBackslash(GetEnv('USERPROFILE'))), Lowercase(App)) = 1) or (CompareText(ExtractFileName(App), 'Dhaal') <> 0) then exit;
  Who := '"' + App + '" /grant "' + GetEnv('USERDOMAIN') + '\' + GetEnv('USERNAME') + ':(OI)(CI)F" *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F /q';
  if Exec(ExpandConstant('{sys}\icacls.exe'), Who, '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + App + '" /inheritance:r /q', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ The certificate comes first, and only after a yes on the first page. A silent install asks nothing, so it adds none. }
procedure CurStepChanged(CurStep: TSetupStep);
var Code: Integer;
begin
  if CurStep = ssPostInstall then begin
    CloseFolder;
    if New and not WizardSilent then SwitchOn;
    if (OldDir <> '') and (CompareText(OldDir, RemoveBackslashUnlessRoot(ExpandConstant('{app}'))) <> 0) then Moved;
  end;
  if (CurStep <> ssInstall) or WizardSilent or (Permission.SelectedValueIndex <> 0) then exit;
  WizardForm.StatusLabel.Caption := 'Adding the certificate...';
  ExtractTemporaryFile('dhaal.exe');
  if Exec(ExpandConstant('{tmp}\dhaal.exe'), '--prepare', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
    if not ShellExec('runas', ExpandConstant('{sys}\certutil.exe'), '-f -addstore Root "' + ExpandConstant('{localappdata}\Dhaal\ca.cer') + '"', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      { Declined or failed: the app offers the certificate again when it opens. }
      Log('The certificate was not added.')
    else
      { One from an older version is of no use any more. }
      Exec(ExpandConstant('{tmp}\dhaal.exe'), '--tidy', '', SW_SHOWNORMAL, ewWaitUntilTerminated, Code);
end;
