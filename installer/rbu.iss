#if VER < EncodeVer(6,3,0)
  #error Inno Setup 6.3 or newer is required to compile this script.
#endif

; RBU - Rust Bulk Uninstaller
; Build with scripts/build-installer.ps1, or pass the defines to ISCC directly.

#ifndef AppVersion
  #define AppVersion "0.6.2"
#endif
#ifndef Arch
  #define Arch "x64"
#endif
#ifndef SourceDir
  #define SourceDir "..\target\release"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "rbu-setup"
#endif

[Setup]
AppId={{7E2A9C4B-3F6D-4A18-9B57-2D8E6F1C0A93}
AppName=RBU - Rust Bulk Uninstaller
AppVersion={#AppVersion}
AppPublisher=RBU contributors
AppPublisherURL=https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller
AppSupportURL=https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller
AppUpdatesURL=https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller
DefaultDirName={autopf}\RBU
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
SetupIconFile=..\assets\rbu.ico
UninstallDisplayIcon={app}\rbu-gui.exe
WizardStyle=modern
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
ChangesEnvironment=yes

#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif

[Files]
Source: "{#SourceDir}\rbu-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\rbu.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "startmenuicon"; Description: "Create a &Start Menu shortcut"; GroupDescription: "Shortcuts:"
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked
Name: "addtopath"; Description: "Add the rbu CLI to &PATH"; GroupDescription: "Command line:"

[Icons]
Name: "{autoprograms}\RBU - Rust Bulk Uninstaller"; Filename: "{app}\rbu-gui.exe"; Tasks: startmenuicon
Name: "{autodesktop}\RBU - Rust Bulk Uninstaller"; Filename: "{app}\rbu-gui.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\rbu-gui.exe"; Description: "Launch RBU"; Flags: nowait postinstall skipifsilent

[Code]
{ The PATH string logic lives in its own file so that Free Pascal can compile
  the same source for the model tests in installer/tests. }
#include "path_logic.inc"

const
  EnvironmentKeyHKCU = 'Environment';
  EnvironmentKeyHKLM = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  { In the hive itself, the installer remembers the PATH entry it added there. }
  PathRecordKey = 'Software\RBU';
  REG_SZ = 1;
  REG_EXPAND_SZ = 2;

{ Inno Setup cannot report the type of a value, and a REG_SZ PATH must not
  quietly become REG_EXPAND_SZ, so the type is asked for directly. }
function RegQueryValueExW(hKey: Integer; lpValueName: String; lpReserved: DWORD;
  var lpType: DWORD; lpData: DWORD; var lpcbData: DWORD): Integer;
  external 'RegQueryValueExW@advapi32.dll stdcall';

function HiveRootKey(Hive: Integer): Integer;
begin
  if Hive = PathHiveHKLM then
    Result := HKLM
  else
    Result := HKCU;
end;

{ The type of the PATH value: REG_SZ, REG_EXPAND_SZ, or 0 when there is none. }
function PathValueType(RootKey: Integer; const SubKey: String): DWORD;
var
  Kind, Size: DWORD;
begin
  Kind := 0;
  Size := 0;
  if RegQueryValueExW(RootKey, 'Path', 0, Kind, 0, Size) = 0 then
    Result := Kind
  else
    Result := 0;
end;

{ Write PATH back in the type it had; a value that did not exist is created expanded. }
function WritePathValue(RootKey: Integer; const SubKey, Value: String;
  ValueType: DWORD): Boolean;
begin
  if ValueType = REG_SZ then
    Result := RegWriteStringValue(RootKey, SubKey, 'Path', Value)
  else
    Result := RegWriteExpandStringValue(RootKey, SubKey, 'Path', Value);
end;

procedure RememberPathEntry(RootKey: Integer; const Entry, ValueAfter: String);
begin
  if RegWriteStringValue(RootKey, PathRecordKey, 'PathEntry', Entry) then
    RegWriteStringValue(RootKey, PathRecordKey, 'PathValueAfter', ValueAfter)
  else
    Log('Could not record the PATH entry under ' + PathRecordKey);
end;

procedure ForgetPathEntry(RootKey: Integer);
begin
  RegDeleteValue(RootKey, PathRecordKey, 'PathEntry');
  RegDeleteValue(RootKey, PathRecordKey, 'PathValueAfter');
  RegDeleteKeyIfEmpty(RootKey, PathRecordKey);
end;

{ Bring the PATH of one hive in line with what the user asked for.

  WantedHive is the hive that gets the entry: HKLM for an all-users install,
  HKCU otherwise, PathHiveNone when the task is unchecked or RBU is being
  uninstalled. The hive the installer does not want is only touched when its
  own record names the expected entry and PATH contains exactly one copy of
  it; otherwise the PATH is left alone and a stale record is forgotten. }
procedure UpdatePathHive(Hive: Integer; const SubKey, Entry: String;
  WantedHive: Integer);
var
  RootKey: Integer;
  ValueType: DWORD;
  State: TPathHiveState;
  PathValue, RecordEntry, ValueAfter: String;
  Action: TPathAction;
  Written: Boolean;
begin
  RootKey := HiveRootKey(Hive);
  ValueType := PathValueType(RootKey, SubKey);
  if (ValueType <> 0) and (ValueType <> REG_SZ) and (ValueType <> REG_EXPAND_SZ) then
  begin
    Log('PATH under ' + SubKey + ' is not a string; RBU leaves it alone');
    Exit;
  end;

  PathValue := '';
  RegQueryStringValue(RootKey, SubKey, 'Path', PathValue);
  RecordEntry := '';
  RegQueryStringValue(RootKey, PathRecordKey, 'PathEntry', RecordEntry);
  ValueAfter := '';
  RegQueryStringValue(RootKey, PathRecordKey, 'PathValueAfter', ValueAfter);

  State.Value := PathValue;
  State.RecordEntry := RecordEntry;
  Action := PlanPathHive(Hive, State, Entry, WantedHive);
  if not ApplyPathAction(State, Action, Entry) then
    Exit;

  case Action of
    paAdd:
      begin
        if not WritePathValue(RootKey, SubKey, State.Value, ValueType) then
        begin
          Log('Could not add ' + Entry + ' to PATH under ' + SubKey);
          Exit;
        end;
        RememberPathEntry(RootKey, Entry, State.Value);
      end;
    paRemove:
      begin
        if (ValueAfter <> '') and (ValueAfter <> PathValue) then
          Log('PATH under ' + SubKey + ' changed since RBU was installed; only the RBU entry is removed');
        if ValueType = 0 then
          Written := True
        else if State.Value = '' then
        begin
          { Windows keeps no empty user PATH; the system one stays, empty. }
          if Hive = PathHiveHKCU then
            Written := RegDeleteValue(RootKey, SubKey, 'Path')
          else
            Written := WritePathValue(RootKey, SubKey, '', ValueType);
        end
        else
          Written := WritePathValue(RootKey, SubKey, State.Value, ValueType);
        if Written then
          ForgetPathEntry(RootKey)
        else
          Log('Could not remove the RBU entry from PATH under ' + SubKey + '; its record is kept');
      end;
    paForget:
      begin
        Log('PATH under ' + SubKey + ' is ambiguous or the RBU record is stale; PATH is left alone and the record is forgotten');
        ForgetPathEntry(RootKey);
      end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Entry: String;
  WantedHive: Integer;
begin
  if CurStep <> ssPostInstall then
    Exit;

  Entry := ExpandConstant('{app}');
  WantedHive := PathHiveNone;
  if WizardIsTaskSelected('addtopath') then
  begin
    if IsAdminInstallMode then
      WantedHive := PathHiveHKLM
    else
      WantedHive := PathHiveHKCU;
  end;

  UpdatePathHive(PathHiveHKCU, EnvironmentKeyHKCU, Entry, WantedHive);
  UpdatePathHive(PathHiveHKLM, EnvironmentKeyHKLM, Entry, WantedHive);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Entry: String;
begin
  if CurUninstallStep <> usUninstall then
    Exit;

  Entry := ExpandConstant('{app}');
  UpdatePathHive(PathHiveHKCU, EnvironmentKeyHKCU, Entry, PathHiveNone);
  UpdatePathHive(PathHiveHKLM, EnvironmentKeyHKLM, Entry, PathHiveNone);
end;
