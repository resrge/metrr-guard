; MetrrGuard installer (Inno Setup 6 or 7). Build with build.cmd, or:
;   ISCC.exe installer\metrrguard.iss /DAppVersion=0.2.2
;
; Installs the MetrrGuard window (Electron) and the MetrrGuard DNS service,
; registers and starts the service, and opens the app. Uninstalling stops the
; service, which puts network DNS settings back the way they were.
;
; If the earlier "AppName" build is installed, its settings, rules, lists and
; query log are copied over and it is uninstalled first.

#ifndef AppVersion
  #define AppVersion "0.2.2"
#endif
#define Product "MetrrGuard"
#define ServiceExe "service\metrrguard-dns.exe"

[Setup]
AppId={{C2F7A9D4-58B1-4E63-8D0A-1F94B6E37A25}
AppName={#Product}
AppVersion={#AppVersion}
AppVerName={#Product} {#AppVersion}
AppPublisher=RESRGE
AppPublisherURL=https://resrge.com
DefaultDirName={autopf}\{#Product}
DefaultGroupName={#Product}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename={#Product}-Setup-{#AppVersion}
SetupIconFile=..\app\assets\icon.ico
UninstallDisplayIcon={app}\{#Product}.exe
UninstallDisplayName={#Product}
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
CloseApplications=no
MinVersion=10.0.17763

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\app\dist\win-unpacked\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\target\release\metrrguard-dns.exe"; DestDir: "{app}\service"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\{#Product}"; Filename: "{app}\MetrrGuard.exe"
Name: "{group}\Restore network DNS"; Filename: "powershell.exe"; \
  Parameters: "-NoProfile -WindowStyle Hidden -Command ""Start-Process -FilePath '{app}\{#ServiceExe}' -ArgumentList 'restore-dns' -Verb RunAs"""; \
  IconFilename: "{app}\MetrrGuard.exe"; Comment: "Put network adapters back to their DNS settings from before MetrrGuard"
Name: "{autodesktop}\{#Product}"; Filename: "{app}\MetrrGuard.exe"; Tasks: desktopicon

[Run]
; Register the service (or point an existing one at the new files) and start it.
Filename: "{app}\{#ServiceExe}"; Parameters: "install --start"; Flags: runhidden waituntilterminated; \
  StatusMsg: "Starting the MetrrGuard service and downloading filter lists..."
; Open the app as the signed-in user (not elevated).
Filename: "{app}\MetrrGuard.exe"; Description: "Open {#Product}"; Flags: nowait postinstall skipifsilent runasoriginaluser
Filename: "{app}\MetrrGuard.exe"; Parameters: "--hidden"; Flags: nowait runasoriginaluser; Check: WizardSilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM MetrrGuard.exe"; Flags: runhidden; RunOnceId: "CloseApp"
; Stops the service (which restores DNS) and removes it.
Filename: "{app}\{#ServiceExe}"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"
Filename: "{sys}\reg.exe"; Parameters: "delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v com.resrge.metrrguard /f"; Flags: runhidden; RunOnceId: "RemoveAutostart"

[Code]
const
  OldUninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6B1E0C4F-3A1D-4F2B-9C6E-7A2D5B8E41C3}_is1';

function RunHidden(const FileName, Params: String): Integer;
var
  Code: Integer;
begin
  if Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := Code
  else
    Result := -1;
end;

// Move from the earlier "AppName" build. Returns an error message, or '' if all is well.
// Order matters: stop the old service (restores DNS, closes the log), copy the
// data, and only then uninstall, because a silent uninstall deletes the old data.
function MigrateOldInstall(): String;
var
  OldApp, OldData, NewData, Uninstaller: String;
  Code, I: Integer;
begin
  Result := '';
  if not RegQueryStringValue(HKLM, OldUninstallKey, 'UninstallString', Uninstaller) then
    Exit;
  Uninstaller := RemoveQuotes(Uninstaller);

  RunHidden(ExpandConstant('{sys}\taskkill.exe'), '/F /IM AppName.exe');
  if RegQueryStringValue(HKLM, OldUninstallKey, 'Inno Setup: App Path', OldApp) then
    RunHidden(AddBackslash(OldApp) + 'service\appname-dns.exe', 'stop');
  RunHidden(ExpandConstant('{sys}\logman.exe'), 'stop AppName-DnsClient -ets');

  OldData := ExpandConstant('{commonappdata}\AppName');
  NewData := ExpandConstant('{commonappdata}\MetrrGuard');
  if DirExists(OldData) and not FileExists(NewData + '\metrrguard.toml') then
  begin
    // robocopy: exit codes below 8 mean success.
    Code := RunHidden(ExpandConstant('{sys}\robocopy.exe'),
      '"' + OldData + '" "' + NewData + '" /E /XD logs /XF api.token /R:3 /W:1');
    if (Code < 0) or (Code >= 8) then
    begin
      Result := 'Could not copy your AppName settings to MetrrGuard, so nothing was removed. ' +
                'Restart Windows and run this installer again.';
      Exit;
    end;
    if FileExists(NewData + '\appname.toml') then
      if not RenameFile(NewData + '\appname.toml', NewData + '\metrrguard.toml') then
      begin
        Result := 'Could not move your AppName settings to MetrrGuard, so nothing was removed.';
        Exit;
      end;
  end;

  RunHidden(Uninstaller, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART');
  // The uninstaller hands over to a second process; wait until it has really finished.
  for I := 1 to 120 do
  begin
    if not RegKeyExists(HKLM, OldUninstallKey) then
      Exit;
    Sleep(500);
  end;
  Result := 'The earlier AppName version could not be removed. Uninstall AppName from ' +
            'Windows Settings, then run this installer again. Your settings are already copied.';
end;

// Before copying files: retire the old build, then stop our own service and
// close the window so files aren't locked.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  OwnService: String;
begin
  Result := MigrateOldInstall();
  if Result <> '' then
    Exit;
  RunHidden(ExpandConstant('{sys}\taskkill.exe'), '/F /IM MetrrGuard.exe');
  OwnService := ExpandConstant('{app}\{#ServiceExe}');
  if FileExists(OwnService) then
    RunHidden(OwnService, 'stop')
  else
    RunHidden(ExpandConstant('{sys}\sc.exe'), 'stop MetrrGuardDNS');
  Sleep(800);
end;

// Let the user keep or remove settings, rules and the query log.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{commonappdata}\MetrrGuard');
    if DirExists(DataDir) then
      if UninstallSilent() or
         (MsgBox('Also delete your MetrrGuard settings, rules, downloaded lists and query log?',
                 mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES) then
        DelTree(DataDir, True, True, True);
  end;
end;
