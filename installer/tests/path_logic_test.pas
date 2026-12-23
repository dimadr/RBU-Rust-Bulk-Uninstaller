{$mode objfpc}{$H+}
{
  String-model tests for the PATH logic the installer uses (RBU-05).

  Compiled and run on CI with Free Pascal, from the repository root:

      fpc -B -oinstaller/tests/path_logic_test.exe installer/tests/path_logic_test.pas
      installer/tests/path_logic_test.exe

  The installer itself is exercised end to end by scripts/test-installer.ps1;
  every check here names the rule it proves. The exit code is 1 on any failure.
}
program path_logic_test;

uses
  SysUtils;

{$I ../path_logic.inc}

const
  AppDir = 'C:\Users\runner\AppData\Local\Programs\RBU';
  SystemPath = 'C:\Windows\System32;C:\Windows';
  UserPath = '%USERPROFILE%\AppData\Local\Microsoft\WindowsApps';

var
  States: array[PathHiveHKCU..PathHiveHKLM] of TPathHiveState;
  Failures: Integer = 0;

procedure Check(Condition: Boolean; const Name: String);
begin
  if Condition then
    WriteLn('ok - ', Name)
  else
  begin
    WriteLn('FAIL - ', Name);
    Failures := Failures + 1;
  end;
end;

procedure CheckEquals(const Actual, Expected, Name: String);
begin
  if Actual = Expected then
    Check(True, Name)
  else
  begin
    WriteLn('  expected "', Expected, '" got "', Actual, '"');
    Check(False, Name);
  end;
end;

{ A machine with the given user PATH and an untouched system PATH. }
procedure FreshMachine(const UserValue: String);
begin
  States[PathHiveHKCU].Value := UserValue;
  States[PathHiveHKCU].RecordEntry := '';
  States[PathHiveHKLM].Value := SystemPath;
  States[PathHiveHKLM].RecordEntry := '';
end;

{ One run of the installer or the uninstaller over both hives. }
procedure RunInstaller(WantedHive: Integer);
var
  Hive: Integer;
begin
  for Hive := PathHiveHKCU to PathHiveHKLM do
    ApplyPathAction(States[Hive],
      PlanPathHive(Hive, States[Hive], AppDir, WantedHive), AppDir);
end;

begin
  { Entries are compared by their meaning, not by their spelling }
  CheckEquals(NormalizePathEntry('"C:\Dir\"'), 'C:\Dir',
    'quotes and a trailing backslash are not part of an entry');
  CheckEquals(NormalizePathEntry(' C:\Dir\\ '), 'C:\Dir',
    'every trailing backslash goes');
  CheckEquals(NormalizePathEntry('C:\'), 'C:\',
    'a drive root keeps its backslash');
  CheckEquals(NormalizePathEntry('\\host\share\'), '\\host\share\',
    'a share root keeps its backslash');
  CheckEquals(NormalizePathEntry('   '), '', 'a blank entry is nothing');
  Check(SamePathEntry('c:\DIR\', 'C:\dir'),
    'entry comparison ignores case and a trailing backslash');
  Check(not SamePathEntry('C:\Dir', 'C:\Dir2'),
    'a longer name is a different entry');

  { Adding and removing on a string }
  CheckEquals(AddPathEntry('', AppDir), AppDir,
    'an empty PATH gets the entry alone');
  CheckEquals(AddPathEntry('C:\a;', AppDir), 'C:\a;' + AppDir,
    'a PATH ending in a separator is not doubled');
  CheckEquals(AddPathEntry('C:\a', AppDir), 'C:\a;' + AppDir,
    'the entry is appended');
  CheckEquals(AddPathEntry('C:\a;C:\rbu\', 'c:\RBU'), 'C:\a;C:\rbu\',
    'an entry that is there in another spelling is not added twice');
  CheckEquals(RemovePathEntry('C:\a;' + AppDir + ';C:\b', AppDir), 'C:\a;C:\b',
    'a middle entry is removed together with its separator');
  CheckEquals(RemovePathEntry('C:\a;', AppDir), 'C:\a;',
    'removing what is absent changes nothing');
  CheckEquals(RemovePathEntry('C:\a;;C:\b', AppDir), 'C:\a;;C:\b',
    'empty entries are left as they are');
  Check(CountPathEntries('C:\a;c:\rbu\;C:\rbu;C:\b', 'C:\rbu') = 2,
    'every spelling of a matching entry is counted');
  Check(CountPathEntries('C:\a;C:\b', 'C:\rbu') = 0,
    'an absent entry has count zero');

  { A fresh per-user install }
  FreshMachine(UserPath);
  RunInstaller(PathHiveHKCU);
  CheckEquals(States[PathHiveHKCU].Value, UserPath + ';' + AppDir,
    'install: the entry is appended to the user PATH');
  CheckEquals(States[PathHiveHKCU].RecordEntry, AppDir,
    'install: the installer records the entry it added');
  CheckEquals(States[PathHiveHKLM].Value, SystemPath,
    'install: the system PATH is not touched');
  CheckEquals(States[PathHiveHKLM].RecordEntry, '',
    'install: nothing is recorded for the system PATH');

  { Another program changes PATH afterwards: the uninstaller takes back only its own entry }
  States[PathHiveHKCU].Value := UserPath + ';C:\other;' + AppDir;
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value, UserPath + ';C:\other',
    'uninstall: only the RBU entry goes, even after PATH changed');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'uninstall: the record is forgotten');
  CheckEquals(States[PathHiveHKLM].Value, SystemPath,
    'uninstall: the system PATH is not touched');

  { An entry the user put there before the installer, twice }
  FreshMachine(UserPath + ';' + AppDir + ';' + AppDir);
  RunInstaller(PathHiveHKCU);
  CheckEquals(States[PathHiveHKCU].Value, UserPath + ';' + AppDir + ';' + AppDir,
    'a user entry is not added again');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'a user entry is not claimed');
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value, UserPath + ';' + AppDir + ';' + AppDir,
    'update with the task unchecked: a user entry stays');
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value, UserPath + ';' + AppDir + ';' + AppDir,
    'uninstall: a user entry stays, duplicates included');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'a user entry is still not claimed');

  { An entry the installer added, then an update with the task unchecked }
  FreshMachine(UserPath);
  RunInstaller(PathHiveHKCU);
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value, UserPath,
    'update with the task unchecked: the installer takes back its own entry');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'update with the task unchecked: the record is forgotten');

  { Duplicates of an owned entry are ambiguous, so nothing is removed }
  FreshMachine(UserPath);
  RunInstaller(PathHiveHKCU);
  States[PathHiveHKCU].Value := UserPath + ';' + AppDir + ';C:\other;' + AppDir;
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value,
    UserPath + ';' + AppDir + ';C:\other;' + AppDir,
    'uninstall: duplicate copies of an owned entry are left untouched');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'uninstall: the record for ambiguous duplicates is forgotten');

  { Duplicates in different spellings are still ambiguous }
  FreshMachine(UserPath);
  RunInstaller(PathHiveHKCU);
  States[PathHiveHKCU].Value := UserPath + ';' + AppDir + ';' + AppDir + '\';
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value,
    UserPath + ';' + AppDir + ';' + AppDir + '\',
    'uninstall: spelling variants of an owned entry are left untouched');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'uninstall: the record for spelling-variant duplicates is forgotten');

  { A record whose entry the user removed by hand }
  FreshMachine(UserPath);
  RunInstaller(PathHiveHKCU);
  States[PathHiveHKCU].Value := UserPath;
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value, UserPath,
    'a record without its entry changes nothing');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'a record without its entry is forgotten');

  { A record that names another path does not prove ownership }
  FreshMachine(UserPath);
  RunInstaller(PathHiveHKCU);
  States[PathHiveHKCU].RecordEntry := 'C:\stale\RBU';
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKCU].Value, UserPath + ';' + AppDir,
    'a mismatched record leaves the entry in PATH alone');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'a mismatched record is forgotten');

  { A stale record does not claim an entry the user already has }
  FreshMachine(UserPath + ';' + AppDir);
  States[PathHiveHKCU].RecordEntry := 'C:\stale\RBU';
  RunInstaller(PathHiveHKCU);
  CheckEquals(States[PathHiveHKCU].Value, UserPath + ';' + AppDir,
    'a stale record does not claim an existing user entry');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'the stale record is forgotten on a keep');

  { The install mode changes from per-user to all users }
  FreshMachine(UserPath);
  RunInstaller(PathHiveHKCU);
  RunInstaller(PathHiveHKLM);
  CheckEquals(States[PathHiveHKCU].Value, UserPath,
    'moving to all users: the user entry RBU added is taken back');
  CheckEquals(States[PathHiveHKCU].RecordEntry, '',
    'moving to all users: its record goes with it');
  CheckEquals(States[PathHiveHKLM].Value, SystemPath + ';' + AppDir,
    'moving to all users: the entry is added to the system PATH');
  CheckEquals(States[PathHiveHKLM].RecordEntry, AppDir,
    'moving to all users: the system entry is recorded');
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKLM].Value, SystemPath,
    'uninstall: the system entry RBU added is taken back');
  CheckEquals(States[PathHiveHKLM].RecordEntry, '',
    'uninstall: its record is forgotten');

  { A user entry in the system PATH, a per-user install }
  FreshMachine(UserPath);
  States[PathHiveHKLM].Value := SystemPath + ';' + AppDir;
  RunInstaller(PathHiveHKCU);
  CheckEquals(States[PathHiveHKLM].Value, SystemPath + ';' + AppDir,
    'a per-user install leaves a user entry in the system PATH alone');
  RunInstaller(PathHiveNone);
  CheckEquals(States[PathHiveHKLM].Value, SystemPath + ';' + AppDir,
    'uninstall leaves a user entry in the system PATH alone');

  if Failures > 0 then
  begin
    WriteLn(Failures, ' check(s) failed');
    Halt(1);
  end;
  WriteLn('all checks passed');
end.
