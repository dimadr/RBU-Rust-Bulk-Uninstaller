{
  Pure PATH string logic shared by the installer ([Code] section of rbu.iss)
  and the Free Pascal model tests in installer/tests.

  Nothing here touches the registry. The installer reads one hive into a
  TPathHiveState, asks PlanPathHive what to do, applies the answer with
  ApplyPathAction and writes the result back; the tests drive the same two
  functions with in-memory states.

  The file has to compile in both compilers: no uses clause, no Inno Setup
  support functions, 1-based strings.
}

const
  { Which hive a decision is about; PathHiveNone is "no hive asks for the entry". }
  PathHiveNone = 0;
  PathHiveHKCU = 1;
  PathHiveHKLM = 2;

type
  TPathAction = (paKeep, paAdd, paRemove, paForget);

  { One hive as the installer found it. RecordEntry is the PATH entry the
    installer itself added to this hive on an earlier run, '' when it added
    nothing there (the entry may still exist, put in by the user). }
  TPathHiveState = record
    Value: String;
    RecordEntry: String;
  end;

function BackslashCount(const Value: String): Integer;
var
  Index: Integer;
begin
  Result := 0;
  for Index := 1 to Length(Value) do
    if Value[Index] = '\' then
      Result := Result + 1;
end;

{ The entry without quotes and without trailing backslashes, except on a root. }
function NormalizePathEntry(const Entry: String): String;
var
  Candidate: String;
begin
  Candidate := Trim(Entry);
  if (Length(Candidate) >= 2) and (Candidate[1] = '"') and
     (Candidate[Length(Candidate)] = '"') then
    Candidate := Copy(Candidate, 2, Length(Candidate) - 2);
  Candidate := Trim(Candidate);
  while (Length(Candidate) >= 2) and (Candidate[Length(Candidate)] = '\') do
  begin
    { 'C:\' and '\\host\share\' are roots; their backslash stays. }
    if (Length(Candidate) = 3) and (Candidate[2] = ':') then
      Break;
    if (Copy(Candidate, 1, 2) = '\\') and
       (BackslashCount(Copy(Candidate, 1, Length(Candidate) - 1)) = 3) then
      Break;
    Candidate := Copy(Candidate, 1, Length(Candidate) - 1);
  end;
  Result := Candidate;
end;

function SamePathEntry(const A, B: String): Boolean;
begin
  Result := CompareText(NormalizePathEntry(A), NormalizePathEntry(B)) = 0;
end;

function PathContains(const Value, Entry: String): Boolean;
var
  Rest, Item: String;
  Separator: Integer;
begin
  Result := False;
  if NormalizePathEntry(Entry) = '' then
    Exit;
  Rest := Value;
  while True do
  begin
    Separator := Pos(';', Rest);
    if Separator > 0 then
    begin
      Item := Copy(Rest, 1, Separator - 1);
      Delete(Rest, 1, Separator);
    end
    else
    begin
      Item := Rest;
      Rest := '';
    end;

    if SamePathEntry(Item, Entry) then
    begin
      Result := True;
      Exit;
    end;

    if Separator = 0 then
      Break;
  end;
end;

function CountPathEntries(const Value, Entry: String): Integer;
var
  Rest, Item: String;
  Separator: Integer;
begin
  Result := 0;
  if NormalizePathEntry(Entry) = '' then
    Exit;
  Rest := Value;
  while True do
  begin
    Separator := Pos(';', Rest);
    if Separator > 0 then
    begin
      Item := Copy(Rest, 1, Separator - 1);
      Delete(Rest, 1, Separator);
    end
    else
    begin
      Item := Rest;
      Rest := '';
    end;

    if SamePathEntry(Item, Entry) then
      Result := Result + 1;

    if Separator = 0 then
      Break;
  end;
end;

function AddPathEntry(const Value, Entry: String): String;
begin
  if PathContains(Value, Entry) then
    Result := Value
  else if (Value = '') or (Value[Length(Value)] = ';') then
    Result := Value + Entry
  else
    Result := Value + ';' + Entry;
end;

function RemovePathEntry(const Value, Entry: String): String;
var
  Rest, Item, Remaining: String;
  Separator: Integer;
  HasItem: Boolean;
begin
  if NormalizePathEntry(Entry) = '' then
  begin
    Result := Value;
    Exit;
  end;
  Rest := Value;
  Remaining := '';
  HasItem := False;
  while True do
  begin
    Separator := Pos(';', Rest);
    if Separator > 0 then
    begin
      Item := Copy(Rest, 1, Separator - 1);
      Delete(Rest, 1, Separator);
    end
    else
    begin
      Item := Rest;
      Rest := '';
    end;

    if not SamePathEntry(Item, Entry) then
    begin
      if HasItem then
        Remaining := Remaining + ';';
      Remaining := Remaining + Item;
      HasItem := True;
    end;

    if Separator = 0 then
      Break;
  end;
  Result := Remaining;
end;

{ What the installer does with the PATH of one hive.

  WantedHive is the hive the user asked for the entry in (PathHiveNone when
  the task is unchecked or RBU is being uninstalled).

  An entry is only ever removed when the installer's own record names that
  exact entry and the PATH contains exactly one copy of it. A duplicate, a
  missing entry or a record for another path is ambiguous: the PATH is left
  untouched and the stale record is forgotten with paForget. Whatever the
  user added is left alone. }
function PlanPathHive(Hive: Integer; const State: TPathHiveState;
  const Entry: String; WantedHive: Integer): TPathAction;
var
  HasRecord, Owned, Present: Boolean;
begin
  HasRecord := NormalizePathEntry(State.RecordEntry) <> '';
  Owned := HasRecord and SamePathEntry(State.RecordEntry, Entry);
  Present := PathContains(State.Value, Entry);
  if Hive = WantedHive then
  begin
    if Present then
    begin
      if HasRecord and not Owned then
        Result := paForget
      else
        Result := paKeep;
    end
    else
      Result := paAdd;
  end
  else if Owned and (CountPathEntries(State.Value, Entry) = 1) then
    Result := paRemove
  else if HasRecord then
    Result := paForget
  else
    Result := paKeep;
end;

{ Carry an action out on the hive state. Returns True when the state changed
  and the caller has to write it back (the value, the record, or both). }
function ApplyPathAction(var State: TPathHiveState; Action: TPathAction;
  const Entry: String): Boolean;
begin
  Result := False;
  case Action of
    paKeep:
      Result := False;
    paAdd:
      begin
        State.Value := AddPathEntry(State.Value, Entry);
        State.RecordEntry := Entry;
        Result := True;
      end;
    paRemove:
      begin
        State.Value := RemovePathEntry(State.Value, State.RecordEntry);
        State.RecordEntry := '';
        Result := True;
      end;
    paForget:
      begin
        State.RecordEntry := '';
        Result := True;
      end;
  end;
end;
