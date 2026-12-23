#define RecoveryRoot "..\..\dist\windows\ethernet-test"
[Setup]
AppId={{8B1F2F64-0F31-4C63-9A2C-5C7D3B4B0A51}
AppName=SavLink (Ethernet Test Build)
AppVersion=0.5.8-ethernet-test
AppPublisher=SavLink
AppMutex=SavLink.Desktop.Instance
SetupMutex=SavLink.Setup
DefaultDirName={localappdata}\Programs\SavLink-Ethernet-Test
DefaultGroupName=SavLink
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\..\dist\windows\ethernet-test
OutputBaseFilename=SavLink-Windows-Setup-0.5.8-Ethernet-Test
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\bin\savlink-desktop.exe
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\..\dist\windows\ethernet-test\payload\bin\*"; DestDir: "{app}\bin"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\dist\windows\ethernet-test\README-INSTALL.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\ethernet-test\payload\Install-SavLinkPrerequisites.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "SavLink-EthernetFallback.ps1"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "Install-SavLinkPrerequisites.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "prerequisites\winfsp-2.2.26323.msi"; DestDir: "{tmp}"; Flags: dontcopy

[Icons]
Name: "{group}\SavLink"; Filename: "{app}\bin\savlink-desktop.exe"; WorkingDir: "{app}"; IconFilename: "{app}\bin\savlink-desktop.exe"
Name: "{autodesktop}\SavLink"; Filename: "{app}\bin\savlink-desktop.exe"; WorkingDir: "{app}"; IconFilename: "{app}\bin\savlink-desktop.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\bin\savlink-desktop.exe"; Description: "Launch SavLink"; Flags: postinstall nowait skipifsilent

[Code]
function RunElevatedPrerequisite(const Arguments: String; var ExitCode: Integer): Boolean;
begin
  Result := ShellExec('runas', ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -ExecutionPolicy Bypass ' + Arguments, '', SW_SHOWNORMAL,
    ewWaitUntilTerminated, ExitCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode: Integer;
  Params: String;
begin
  Result := '';
  ExtractTemporaryFile('winfsp-2.2.26323.msi');
  ExtractTemporaryFile('Install-SavLinkPrerequisites.ps1');
  Params := '-File "' + ExpandConstant('{tmp}\Install-SavLinkPrerequisites.ps1') +
    '" -MsiPath "' + ExpandConstant('{tmp}\winfsp-2.2.26323.msi') + '"';
  if not RunElevatedPrerequisite(Params, ExitCode) then
  begin
    Result := 'Windows permission was not granted. SavLink setup cannot configure WinFsp and local-network access.';
    exit;
  end;
  if ExitCode <> 0 then
    Result := 'SavLink prerequisites could not be installed. Windows returned exit code ' + IntToStr(ExitCode) + '.';
end;

function InitializeUninstall(): Boolean;
var
  ExitCode: Integer;
begin
  Result := True;
  if FileExists(ExpandConstant('{app}\Install-SavLinkPrerequisites.ps1')) then
  begin
    if not RunElevatedPrerequisite('-File "' + ExpandConstant('{app}\Install-SavLinkPrerequisites.ps1') +
      '" -MsiPath "not-used.msi" -RemoveFirewall', ExitCode) or (ExitCode <> 0) then
      MsgBox('SavLink will be removed, but Windows firewall rules could not be removed. You can remove the three SavLink rules from Windows Defender Firewall settings.', mbInformation, MB_OK);
  end;
  if FileExists(ExpandConstant('{app}\bin\SavLink-EthernetFallback.ps1')) then
  begin
    if not RunElevatedPrerequisite('-File "' + ExpandConstant('{app}\bin\SavLink-EthernetFallback.ps1') +
      '" -Action Cleanup', ExitCode) or (ExitCode <> 0) then
      MsgBox('SavLink could not safely remove its Ethernet recovery helper. The recovery task and journal were retained to protect network connectivity.', mbInformation, MB_OK);
  end;
end;


