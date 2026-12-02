; AutoKRP installer (Inno Setup 6.3+ / 7). Built by build.bat:
;   ISCC.exe /DAppVer=1.56.0 /DSrcDir=<dist\installer\AutoKRP> [/DExeName=AutoKRP-Monitor /DAppGuid=<guid>] /O<dist> installer\AutoKRP.iss
; The installer copies the program only. Data stays where it is (%LOCALAPPDATA%\AutoKRP or the folder chosen
; at first start), so an installed copy continues with the data of the portable exe for the same Windows user.
; Uninstalling never deletes data.

#ifndef AppVer
  #define AppVer "0.0.0"
#endif
#ifndef SrcDir
  #define SrcDir "..\dist\installer\AutoKRP"
#endif
; 1.56 modular builds: build.bat passes the exe name (AutoKRP-Monitor, ...) and its own AppId, so a custom build
; installs next to the full app instead of replacing it. Data is shared (same data folder).
#ifndef ExeName
  #define ExeName "AutoKRP"
#endif
#ifndef AppGuid
  #define AppGuid "AD6B0823-5846-4C49-9730-7DAAD1702EE9"
#endif

[Setup]
AppId={{{#AppGuid}}
AppName={#ExeName}
AppVersion={#AppVer}
AppVerName={#ExeName} {#AppVer}
AppPublisher=Kamyar RP
AppPublisherURL=https://github.com/kamyar-rp/AutoKRP
AppSupportURL=https://github.com/kamyar-rp/AutoKRP/issues
VersionInfoVersion={#AppVer}
DefaultDirName={autopf}\{#ExeName}
DefaultGroupName={#ExeName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputBaseFilename={#ExeName}-Setup-{#AppVer}
; 1.59.4: build.bat passes a clean icon made by dev\mkicon.py (default Inno icon when there is none)
#ifdef SetupIcon
SetupIconFile={#SetupIcon}
#endif
UninstallDisplayIcon={app}\{#ExeName}.exe
UninstallDisplayName={#ExeName} {#AppVer}
LicenseFile=..\LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
; 1.59.3: inbound Windows Firewall rule for server (web) mode; tied to the program file, so changing the port later still works
Name: "firewall"; Description: "Allow the web server through Windows Firewall (server mode)"; GroupDescription: "Windows Firewall:"

[Files]
Source: "{#SrcDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#ExeName}"; Filename: "{app}\{#ExeName}.exe"
Name: "{autodesktop}\{#ExeName}"; Filename: "{app}\{#ExeName}.exe"; Tasks: desktopicon

[Run]
; close a running copy (for example the portable exe in the tray) of the user who started the setup
Filename: "{app}\{#ExeName}.exe"; Parameters: "--quit-running"; Flags: runhidden waituntilterminated runasoriginaluser; StatusMsg: "Closing a running AutoKRP..."
; Windows Firewall rule (as Administrator); allowed networks and Trap/Syslog ports are applied later from the server window
Filename: "{app}\{#ExeName}.exe"; Parameters: "--firewall-apply --quiet"; Flags: runhidden waituntilterminated; Tasks: firewall; StatusMsg: "Windows Firewall rule..."
; 1.59.7: if the update stopped the background server (auto-start task), start it again right away
Filename: "{app}\{#ExeName}.exe"; Parameters: "--resume-server"; Flags: runhidden waituntilterminated runasoriginaluser; StatusMsg: "Starting the AutoKRP server again..."
; start as the user who started the setup (not as Administrator): the data folder belongs to that user
Filename: "{app}\{#ExeName}.exe"; Description: "{cm:LaunchProgram,{#ExeName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; 1.59.3: remove this edition's Windows Firewall rules (data is never deleted)
Filename: "{app}\{#ExeName}.exe"; Parameters: "--firewall-remove --quiet"; Flags: runhidden waituntilterminated; RunOnceId: "AutoKRPFirewall"
; 1.59.8: remove the auto-start task ("AutoKRP Server") only if it points to this installed program (data is never deleted)
Filename: "{app}\{#ExeName}.exe"; Parameters: "--remove-own-service"; Flags: runhidden waituntilterminated; RunOnceId: "AutoKRPTask"

[UninstallDelete]
Type: dirifempty; Name: "{app}"

[Messages]
FinishedLabel=AutoKRP is installed.%n%nYour data was not moved or changed (a backup of the main data files is taken on first start of a new version, in "upgrade_backups" in the data folder). If the background server was running, it has been started again. Open AutoKRP with the same Windows user to continue with it. If server auto-start was set up from the portable exe, open the app and choose "Update to this copy".

[Code]
// Before files are replaced: close the running installed copy (its files are in use).
// 1.59.15: if something is still running afterwards the setup stops here (nothing is copied, no rollback in the
// middle of the update) and the background server is started again.
// 1.59.17: the old "_internal" folder is no longer deleted by the installer. It is renamed to "_internal.old" and removed
// only after a successful update; if the setup fails or is cancelled it is put back, so the installed program keeps working.
// 1.59.18: failure handling reworked (I1-I3 of the 1.59.17 Windows report).
// - the old "_internal" folder and the program file are set aside ("_internal.old", "<exe>.old") and put back if the
//   setup fails or is cancelled; if the half-copied folder is locked it is renamed to "_internal.bad-N" and, as the
//   last resort, the old files are mirrored back with robocopy; nothing is deleted before a successful update.
// - "healthy" now needs python dll + base_library.zip + the UI, so a damaged install is repaired instead of being
//   treated as a working one; the "close a running copy" step has a time limit (100 s) and a broken exe does not block a repair.
var
  UpdateDone: Boolean;
  MovedOld: Boolean;
  MovedExe: Boolean;
  OldDirCur: String;   // 1.59.19: the folder this run set aside (restored only when this run moved something)

function AppHealthy(): Boolean;
var
  fr: TFindRec;
begin
  Result := False;
  if FindFirst(ExpandConstant('{app}\_internal\python*.dll'), fr) then
  begin
    FindClose(fr);
    Result := FileExists(ExpandConstant('{app}\_internal\base_library.zip')) and
              FileExists(ExpandConstant('{app}\_internal\ui\index.html'));
  end;
end;

function TryRename(const A, B: String): Boolean;
var
  i: Integer;
begin
  Result := False;
  for i := 1 to 6 do
  begin
    if RenameFile(A, B) then
    begin
      Result := True;
      exit;
    end;
    Sleep(500);
  end;
end;

// put the previous "_internal" back; returns False (and shows why) if it could not be done
function RestoreOld(const oldDir: String): Boolean;
var
  curDir, bad, cmd: String;
  i, rc: Integer;
begin
  Result := True;
  curDir := ExpandConstant('{app}\_internal');
  if not DirExists(oldDir) then
    exit;
  if DirExists(curDir) then
    DelTree(curDir, True, True, True);
  if DirExists(curDir) then
  begin
    // a locked file keeps the half-copied folder: move it out of the way
    for i := 0 to 20 do
    begin
      bad := ExpandConstant('{app}\_internal.bad-') + IntToStr(i);
      if not DirExists(bad) then
      begin
        if TryRename(curDir, bad) then
          break;
      end;
    end;
  end;
  if not DirExists(curDir) then
  begin
    if TryRename(oldDir, curDir) then
      exit;
  end;
  // last resort: copy the old files back over whatever is left
  cmd := '/C robocopy "' + oldDir + '" "' + curDir + '" /MIR /R:3 /W:2 /NFL /NDL /NJH /NJS /NP >nul';
  rc := 99;
  Exec(ExpandConstant('{cmd}'), cmd, '', SW_HIDE, ewWaitUntilTerminated, rc);
  if AppHealthy() and (rc < 16) then
  begin
    // the program is complete again; a failed delete of the leftover only leaves a harmless folder (removed by the next setup)
    DelTree(oldDir, True, True, True);
    exit;
  end;
  Result := False;
  if not WizardSilent() then
    MsgBox('The previous program files could not be put back automatically.' + #13#10 +
           'They are kept in: ' + oldDir + #13#10 +
           'Close AutoKRP (also from Task Manager), then rename that folder to "_internal" (delete the broken "_internal" first), ' +
           'or run this setup again. Your data was not changed.', mbError, MB_OK);
end;

procedure RestoreExe();
var
  exe, old: String;
begin
  exe := ExpandConstant('{app}\{#ExeName}.exe');
  old := exe + '.old';
  if not FileExists(old) then
    exit;
  if FileExists(exe) then
    DeleteFile(exe);
  if not FileExists(exe) then
    TryRename(old, exe);
end;

// close a running copy: PowerShell with a time limit. 0 = closed or nothing running, 98 = did not finish in time, 99 = the exe cannot start
function QuitRunning(const exe: String): Integer;
var
  rc: Integer;
  par: String;
begin
  rc := 99;
  par := '-NoProfile -ExecutionPolicy Bypass -Command "try{$p=Start-Process -FilePath ''' + exe +
         ''' -ArgumentList ''--quit-running'' -WindowStyle Hidden -PassThru; if(-not $p.WaitForExit(100000)){try{$p.Kill()}catch{}; exit 98}; exit $p.ExitCode}catch{exit 99}"';
  if not ExecAsOriginalUser(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), par, '', SW_HIDE, ewWaitUntilTerminated, rc) then
    rc := 99;
  Result := rc;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  rc: Integer;
  exe, oldDir, curDir, oldExe: String;
  j: Integer;
begin
  Result := '';
  MovedOld := False;
  MovedExe := False;
  exe := ExpandConstant('{app}\{#ExeName}.exe');
  oldExe := exe + '.old';
  oldDir := ExpandConstant('{app}\_internal.old');
  curDir := ExpandConstant('{app}\_internal');
  OldDirCur := oldDir;
  // a previous failed update left the old files aside: put them back first so a repair install can run
  if FileExists(oldExe) and not FileExists(exe) then
    RestoreExe();
  if DirExists(oldDir) and not AppHealthy() then
    RestoreOld(oldDir);
  // 1.59.19: a leftover folder of a failed update is never used again by this run: it is deleted if possible,
  // otherwise this run uses another name (and a failed setup restores only what THIS run set aside)
  if DirExists(oldDir) then
  begin
    DelTree(oldDir, True, True, True);
    j := 0;
    while DirExists(OldDirCur) and (j < 20) do
    begin
      j := j + 1;
      OldDirCur := oldDir + '-' + IntToStr(j);
      if DirExists(OldDirCur) then
        DelTree(OldDirCur, True, True, True);
    end;
  end;
  if FileExists(exe) and AppHealthy() then
  begin
    rc := QuitRunning(exe);
    if (rc <> 0) and (rc <> 98) and (rc <> 99) then
    begin
      ExecAsOriginalUser(exe, '--resume-server', '', SW_HIDE, ewNoWait, rc);
      Result := 'AutoKRP is still running and could not be closed (the server window or a copy of another user). ' +
                'Close it (also from Task Manager) and run the setup again. Nothing was changed.';
      exit;
    end;
  end;
  // set the program file aside (it is the first thing that fails if something still holds it)
  if FileExists(exe) then
  begin
    if FileExists(oldExe) then
      DeleteFile(oldExe);
    if not TryRename(exe, oldExe) then
    begin
      if AppHealthy() then
        ExecAsOriginalUser(exe, '--resume-server', '', SW_HIDE, ewNoWait, rc);
      Result := 'The program file is still in use and cannot be replaced (an antivirus or another program may be holding it). ' +
                'Close it and run the setup again. Nothing was changed.';
      exit;
    end;
    MovedExe := True;
  end;
  // set the old program files aside (restored if the update does not finish)
  if DirExists(curDir) then
  begin
    if TryRename(curDir, OldDirCur) then
      MovedOld := True
    else
    begin
      RestoreExe();
      if AppHealthy() then
        ExecAsOriginalUser(exe, '--resume-server', '', SW_HIDE, ewNoWait, rc);
      Result := 'The program folder is still in use and cannot be updated. Close AutoKRP (also from Task Manager) and run the setup again. Nothing was changed.';
    end;
  end;
end;

procedure CleanLeftovers();
var
  fr: TFindRec;
  base: String;
begin
  base := ExpandConstant('{app}');
  DeleteFile(ExpandConstant('{app}\{#ExeName}.exe.old'));
  if FindFirst(base + '\_internal.*', fr) then
  begin
    try
      repeat
        if ((fr.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and
           ((Pos('_internal.old', fr.Name) = 1) or (Pos('_internal.bad-', fr.Name) = 1)) then
          DelTree(base + '\' + fr.Name, True, True, True);
      until not FindNext(fr);
    finally
      FindClose(fr);
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    UpdateDone := True;
    CleanLeftovers();
  end;
end;

// setup cancelled or failed after the server was stopped: put the program file and the folder back (both before anything starts),
// then start the background server again only if the program is intact; never wait for it.
procedure DeinitializeSetup();
var
  rc: Integer;
  exe: String;
begin
  exe := ExpandConstant('{app}\{#ExeName}.exe');
  if not UpdateDone then
  begin
    // 1.59.19: restore only what this run set aside (a leftover from an older failed run is never "restored" over a healthy program)
    if MovedExe then
      RestoreExe();
    if MovedOld then
      RestoreOld(OldDirCur);
    if FileExists(exe) and AppHealthy() then
      ExecAsOriginalUser(exe, '--resume-server', '', SW_HIDE, ewNoWait, rc);
  end;
end;

// Uninstall: close a running copy first; data is never deleted.
function InitializeUninstall(): Boolean;
var
  rc: Integer;
  exe: String;
begin
  exe := ExpandConstant('{app}\{#ExeName}.exe');
  if FileExists(exe) then
    Exec(exe, '--quit-running', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and not UninstallSilent then
    MsgBox('AutoKRP was removed. Your data was kept (%LOCALAPPDATA%\AutoKRP or the folder you chose). ' +
           'To delete it, use RESET in the app before uninstalling, or delete that folder yourself. ' +
           'If server auto-start was enabled, remove it from the app first or delete the "AutoKRP Server" task in Task Scheduler.',
           mbInformation, MB_OK);
end;
