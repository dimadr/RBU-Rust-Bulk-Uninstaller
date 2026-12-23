param(
    [Parameter(Mandatory = $true)]
    [string]$Installer
)

# End-to-end check of the PATH handling in installer/rbu.iss (RBU-05).
#
# Installs per-user without elevation, the way a plain user would, and looks
# at the user PATH and at the installer's ownership record before and after
# install, update and uninstall. The string logic itself is covered by
# installer/tests/path_logic_test.pas; this runs the real installer.
#
# The user PATH is replaced for the duration and restored afterwards; run
# this on a disposable account (CI), not on a developer machine.

$ErrorActionPreference = 'Stop'

$installerPath = (Resolve-Path -LiteralPath $Installer).Path
$uninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{7E2A9C4B-3F6D-4A18-9B57-2D8E6F1C0A93}_is1'
$script:appDir = $null
$keep = 'C:\rbu-path-test-keep'
$other = 'C:\rbu-path-test-other'
$late = 'C:\rbu-path-test-late'
$logDir = Join-Path ([System.IO.Path]::GetTempPath()) "rbu-installer-test-$PID"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$script:run = 0

function Read-UserPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
    try {
        $value = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $value) {
            return @{ Value = $null; Kind = $null }
        }
        return @{ Value = $value; Kind = $key.GetValueKind('Path') }
    } finally {
        $key.Close()
    }
}

function Set-UserPath($Value, $Kind) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        if ($null -eq $Value) {
            $key.DeleteValue('Path', $false)
        } else {
            $key.SetValue('Path', $Value, [Microsoft.Win32.RegistryValueKind]$Kind)
        }
    } finally {
        $key.Close()
    }
}

function Read-SystemPath {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
    try {
        return $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } finally {
        $key.Close()
    }
}

function Read-RecordEntry {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\RBU')
    if ($null -eq $key) {
        return $null
    }
    try {
        return $key.GetValue('PathEntry', $null)
    } finally {
        $key.Close()
    }
}

function Write-RecordEntry([string]$Value) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\RBU')
    try {
        $key.SetValue('PathEntry', $Value, [Microsoft.Win32.RegistryValueKind]::String)
    } finally {
        $key.Close()
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
    Write-Host "ok - $Message"
}

function Assert-UserPath([string]$Expected, [string]$Kind, [string]$Message) {
    $path = Read-UserPath
    if ($path.Value -ne $Expected -or $path.Kind -ne $Kind) {
        throw "ASSERTION FAILED: $Message (PATH is [$($path.Value)] of type $($path.Kind), expected [$Expected] of type $Kind)"
    }
    Write-Host "ok - $Message"
}

function Install-Rbu([string]$Tasks) {
    $script:run++
    $log = Join-Path $logDir "setup-$($script:run).log"
    $arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /LOG=`"$log`" /MERGETASKS=`"$Tasks`""
    $process = Start-Process -FilePath $installerPath -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "Setup exited with $($process.ExitCode); see $log"
    }
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($uninstallKey)
    if ($null -eq $key) {
        throw 'RBU is not registered as installed for this user'
    }
    try {
        $script:appDir = ([string]$key.GetValue('InstallLocation', $null)).TrimEnd('\')
    } finally {
        $key.Close()
    }
    Assert-True (Test-Path -LiteralPath (Join-Path $script:appDir 'rbu-gui.exe')) "the application folder is $script:appDir"
}

function Uninstall-Rbu {
    $script:run++
    $log = Join-Path $logDir "uninstall-$($script:run).log"
    $uninstaller = Join-Path $script:appDir 'unins000.exe'
    Assert-True (Test-Path -LiteralPath $uninstaller) 'the uninstaller is in place'
    $process = Start-Process -FilePath $uninstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`"$log`"" -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "The uninstaller exited with $($process.ExitCode); see $log"
    }
    Assert-True (-not (Test-Path -LiteralPath $script:appDir)) 'the application folder is gone'
}

$originalPath = Read-UserPath
$systemPathBefore = Read-SystemPath
try {
    # 1. A REG_SZ user PATH with entries of its own: the installer appends its
    #    folder and keeps the type; PATH changes afterwards; the uninstaller
    #    takes back its own entry and nothing else.
    Set-UserPath "$keep;$other" ([Microsoft.Win32.RegistryValueKind]::String)
    Install-Rbu 'addtopath'
    $appDir = $script:appDir
    Assert-UserPath "$keep;$other;$appDir" 'String' 'install: the folder is appended and the PATH stays REG_SZ'
    Assert-True ((Read-RecordEntry) -eq $appDir) 'install: the installer records the entry it added'
    Assert-True ((Read-SystemPath) -eq $systemPathBefore) 'install: the system PATH is not touched'

    Set-UserPath "$keep;$other;$appDir;$late" ([Microsoft.Win32.RegistryValueKind]::String)
    Uninstall-Rbu
    Assert-UserPath "$keep;$other;$late" 'String' 'uninstall: only the RBU entry goes, later changes stay'
    Assert-True ($null -eq (Read-RecordEntry)) 'uninstall: the record is forgotten'
    Assert-True ((Read-SystemPath) -eq $systemPathBefore) 'uninstall: the system PATH is not touched'

    # 2. An entry the user put there before, twice: never claimed, never
    #    removed, whatever the installer is asked to do.
    $userEntry = "$keep;$appDir;$appDir"
    Set-UserPath $userEntry ([Microsoft.Win32.RegistryValueKind]::ExpandString)
    Install-Rbu 'addtopath'
    Assert-UserPath $userEntry 'ExpandString' 'a user entry is not added again'
    Assert-True ($null -eq (Read-RecordEntry)) 'a user entry is not claimed'
    Install-Rbu '!addtopath'
    Assert-UserPath $userEntry 'ExpandString' 'update with the task unchecked: a user entry stays'
    Uninstall-Rbu
    Assert-UserPath $userEntry 'ExpandString' 'uninstall: a user entry stays, duplicates included'
    Assert-True ($null -eq (Read-RecordEntry)) 'a user entry is still not claimed'

    # 3. An entry the installer added is taken back by an update with the
    #    task unchecked.
    Set-UserPath $keep ([Microsoft.Win32.RegistryValueKind]::String)
    Install-Rbu 'addtopath'
    Assert-UserPath "$keep;$appDir" 'String' 'second install: the folder is appended again'
    Install-Rbu '!addtopath'
    Assert-UserPath $keep 'String' 'update with the task unchecked: the installer takes back its own entry'
    Assert-True ($null -eq (Read-RecordEntry)) 'update with the task unchecked: the record is forgotten'
    Uninstall-Rbu
    Assert-UserPath $keep 'String' 'uninstall after the entry is gone: the PATH stays as it is'

    # 4. Duplicates of an owned entry are ambiguous: nothing is removed and
    #    the stale claim is forgotten.
    Set-UserPath $keep ([Microsoft.Win32.RegistryValueKind]::String)
    Install-Rbu 'addtopath'
    Set-UserPath "$keep;$appDir;$other;$appDir" ([Microsoft.Win32.RegistryValueKind]::String)
    Uninstall-Rbu
    Assert-UserPath "$keep;$appDir;$other;$appDir" 'String' 'uninstall: duplicate copies of an owned entry are left untouched'
    Assert-True ($null -eq (Read-RecordEntry)) 'uninstall: the ambiguous record is forgotten'

    # 5. A record naming another path does not prove ownership.
    Set-UserPath $keep ([Microsoft.Win32.RegistryValueKind]::String)
    Install-Rbu 'addtopath'
    Assert-UserPath "$keep;$appDir" 'String' 'fifth install: the folder is appended again'
    Write-RecordEntry 'C:\rbu-path-test-stale'
    Uninstall-Rbu
    Assert-UserPath "$keep;$appDir" 'String' 'uninstall: a mismatched record leaves the entry in PATH alone'
    Assert-True ($null -eq (Read-RecordEntry)) 'uninstall: a mismatched record is forgotten'

    # 6. A REG_EXPAND_SZ PATH keeps its type through install and uninstall.
    Set-UserPath "$keep;$other" ([Microsoft.Win32.RegistryValueKind]::ExpandString)
    Install-Rbu 'addtopath'
    Assert-UserPath "$keep;$other;$appDir" 'ExpandString' 'install: a REG_EXPAND_SZ PATH stays REG_EXPAND_SZ'
    Assert-True ((Read-RecordEntry) -eq $appDir) 'install: the entry is recorded for an expanded PATH'
    Uninstall-Rbu
    Assert-UserPath "$keep;$other" 'ExpandString' 'uninstall: a REG_EXPAND_SZ PATH stays REG_EXPAND_SZ'
    Assert-True ($null -eq (Read-RecordEntry)) 'uninstall: the expanded PATH record is forgotten'

    # 7. A PATH that is not a string is left untouched and never recorded.
    Set-UserPath 7 ([Microsoft.Win32.RegistryValueKind]::DWord)
    Install-Rbu 'addtopath'
    $path = Read-UserPath
    Assert-True (($path.Value -eq 7) -and ($path.Kind -eq 'DWord')) 'install: a non-string PATH is left alone'
    Assert-True ($null -eq (Read-RecordEntry)) 'install: a non-string PATH is not recorded'
    Uninstall-Rbu
    $path = Read-UserPath
    Assert-True (($path.Value -eq 7) -and ($path.Kind -eq 'DWord')) 'uninstall: a non-string PATH is left alone'

    Write-Host 'The installer PATH checks passed.'
} catch {
    Get-ChildItem -LiteralPath $logDir -Filter *.log | ForEach-Object {
        Write-Host "--- $($_.Name)"
        Get-Content -LiteralPath $_.FullName | Select-Object -Last 60
    }
    throw
} finally {
    if ($script:appDir -and (Test-Path -LiteralPath $script:appDir)) {
        Remove-Item -LiteralPath $script:appDir -Recurse -Force
    }
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\RBU', $false)
    Set-UserPath $originalPath.Value $originalPath.Kind
    Remove-Item -LiteralPath $logDir -Recurse -Force -ErrorAction SilentlyContinue
}
