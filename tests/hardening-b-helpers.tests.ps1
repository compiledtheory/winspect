# Rigorous unit tests for Hardening B owned helper functions
$commonPath = Join-Path (Join-Path $ScriptsDir 'lib') 'common.ps1'
. $commonPath

$auditDir = Join-Path $ScriptsDir 'audit'
$netPath  = Join-Path $auditDir 'audit-network-exposure.ps1'
$persPath = Join-Path $auditDir 'audit-persistence.ps1'
$appPath  = Join-Path $auditDir 'audit-app-hygiene.ps1'
$evtPath  = Join-Path $auditDir 'audit-security-events.ps1'

# --- 1. common.ps1: Write-Utf8Json / Write-AtomicJson / Read-JsonFile ---
$singleArrFile = Join-Path $TmpRoot 'single-arr.json'
Write-Utf8Json -Path $singleArrFile -InputObject @('only-one') | Out-Null
$singleRaw = [IO.File]::ReadAllText($singleArrFile, [Text.Encoding]::UTF8).Trim()
Assert-True ($singleRaw.StartsWith('[') -and $singleRaw.EndsWith(']')) 'Common: Write-Utf8Json preserves single-element array' "raw='$singleRaw'"

$emptyArrFile = Join-Path $TmpRoot 'empty-arr.json'
Write-Utf8Json -Path $emptyArrFile -InputObject @() | Out-Null
$emptyRaw = [IO.File]::ReadAllText($emptyArrFile, [Text.Encoding]::UTF8).Trim()
Assert-Eq ($emptyRaw -replace '\s+', '') '[]' 'Common: Write-Utf8Json writes empty JSON array for @()'

$atomicSingleFile = Join-Path $TmpRoot 'atomic-single.json'
Write-AtomicJson -Path $atomicSingleFile -InputObject @([PSCustomObject]@{ id = 1 }) | Out-Null
$atomicRaw = [IO.File]::ReadAllText($atomicSingleFile, [Text.Encoding]::UTF8).Trim()
Assert-True ($atomicRaw.StartsWith('[') -and $atomicRaw.EndsWith(']')) 'Common: Write-AtomicJson preserves single-element array' "raw='$atomicRaw'"

$atomicEmptyFile = Join-Path $TmpRoot 'atomic-empty.json'
Write-AtomicJson -Path $atomicEmptyFile -InputObject @() | Out-Null
$atomicEmptyRaw = [IO.File]::ReadAllText($atomicEmptyFile, [Text.Encoding]::UTF8).Trim()
Assert-Eq ($atomicEmptyRaw -replace '\s+', '') '[]' 'Common: Write-AtomicJson writes empty JSON array for @()'

$blankJsonFile = Join-Path $TmpRoot 'blank.json'
[IO.File]::WriteAllText($blankJsonFile, "   `r`n  ", (New-Object Text.UTF8Encoding($false)))
Assert-True ($null -eq (Read-JsonFile -Path $blankJsonFile)) 'Common: Read-JsonFile returns $null on whitespace-only file'

$zeroByteFile = Join-Path $TmpRoot 'zero.json'
[IO.File]::WriteAllText($zeroByteFile, '', (New-Object Text.UTF8Encoding($false)))
Assert-True ($null -eq (Read-JsonFile -Path $zeroByteFile)) 'Common: Read-JsonFile returns $null on empty file'

# --- 2. common.ps1: Test-AuditOnlyMode & Assert-NotAuditOnly ---
Assert-True (-not (Test-AuditOnlyMode '')) 'Common: AuditOnly "" is false'
Assert-True (-not (Test-AuditOnlyMode '   ')) 'Common: AuditOnly whitespace is false'
Assert-True (-not (Test-AuditOnlyMode '0')) 'Common: AuditOnly "0" is false'
Assert-True (-not (Test-AuditOnlyMode ' 0 ')) 'Common: AuditOnly " 0 " is false'
Assert-True (-not (Test-AuditOnlyMode 'false')) 'Common: AuditOnly "false" is false'
Assert-True (-not (Test-AuditOnlyMode 'FALSE')) 'Common: AuditOnly "FALSE" is false'
Assert-True (-not (Test-AuditOnlyMode 'no')) 'Common: AuditOnly "no" is false'
Assert-True (-not (Test-AuditOnlyMode 'off')) 'Common: AuditOnly "off" is false'
Assert-True (Test-AuditOnlyMode '1') 'Common: AuditOnly "1" is true'
Assert-True (Test-AuditOnlyMode ' 1') 'Common: AuditOnly " 1" is true'
Assert-True (Test-AuditOnlyMode 'true') 'Common: AuditOnly "true" is true'
Assert-True (Test-AuditOnlyMode 'TRUE') 'Common: AuditOnly "TRUE" is true'
Assert-True (Test-AuditOnlyMode 'yes') 'Common: AuditOnly "yes" is true'
Assert-True (Test-AuditOnlyMode 'anything') 'Common: AuditOnly unknown non-empty value fails safe to true'

$prevGuard = $env:WINSPECT_AUDIT_ONLY
try {
    $env:WINSPECT_AUDIT_ONLY = ' 1'
    Assert-Throws { Assert-NotAuditOnly -Action 'test-write' } 'Common: Assert-NotAuditOnly blocks " 1"' 'WINSPECT_AUDIT_ONLY'
    $env:WINSPECT_AUDIT_ONLY = 'true'
    Assert-Throws { Assert-NotAuditOnly -Action 'test-write' } 'Common: Assert-NotAuditOnly blocks "true"' 'WINSPECT_AUDIT_ONLY'
    $env:WINSPECT_AUDIT_ONLY = '0'
    $didThrow = $false
    try { Assert-NotAuditOnly -Action 'test-write' } catch { $didThrow = $true }
    Assert-True (-not $didThrow) 'Common: Assert-NotAuditOnly allows "0"'
} finally {
    $env:WINSPECT_AUDIT_ONLY = $prevGuard
}

# --- 3. common.ps1: Get-ChromiumBrowserPaths with empty env vars ---
$prevLocal = $env:LOCALAPPDATA
$prevApp   = $env:APPDATA
try {
    $env:LOCALAPPDATA = ''
    $env:APPDATA = ''
    $bPaths = Get-ChromiumBrowserPaths
    Assert-True ($bPaths.Count -ge 6) 'Common: Get-ChromiumBrowserPaths falls back when env vars empty'
    $badRoot = @($bPaths | Where-Object { $_.Root -match '^\\' })
    Assert-Eq $badRoot.Count 0 'Common: Get-ChromiumBrowserPaths never emits drive-root-relative paths'
} finally {
    $env:LOCALAPPDATA = $prevLocal
    $env:APPDATA = $prevApp
}

# --- 4. audit-network-exposure.ps1: Get-BindingScope & ConvertFrom-NetstatOutput ---
Import-ScriptFunctions -Path $netPath -Names @('Get-BindingScope', 'ConvertFrom-NetstatOutput')

Assert-Eq (Get-BindingScope $null) 'Unknown' 'NetExposure: null is Unknown'
Assert-Eq (Get-BindingScope '') 'Unknown' 'NetExposure: empty is Unknown'
Assert-Eq (Get-BindingScope '   ') 'Unknown' 'NetExposure: whitespace is Unknown'
Assert-Eq (Get-BindingScope 'not-an-ip') 'Unknown' 'NetExposure: invalid string is Unknown'
Assert-Eq (Get-BindingScope ' 127.0.0.1 ') 'Localhost' 'NetExposure: trimmed 127.0.0.1 is Localhost'
Assert-Eq (Get-BindingScope '0:0:0:0:0:0:0:1') 'Localhost' 'NetExposure: expanded IPv6 loopback is Localhost'
Assert-Eq (Get-BindingScope '[::1]') 'Localhost' 'NetExposure: bracketed ::1 is Localhost'
Assert-Eq (Get-BindingScope '::ffff:127.0.0.1') 'Localhost' 'NetExposure: mapped IPv4 loopback is Localhost'
Assert-Eq (Get-BindingScope '::FFFF:127.9.9.9') 'Localhost' 'NetExposure: uppercase mapped 127.x is Localhost'
Assert-Eq (Get-BindingScope '::ffff:0.0.0.0') 'All-Interfaces' 'NetExposure: mapped 0.0.0.0 is All-Interfaces'
Assert-Eq (Get-BindingScope '0:0:0:0:0:0:0:0') 'All-Interfaces' 'NetExposure: expanded IPv6 any is All-Interfaces'
Assert-Eq (Get-BindingScope '::') 'All-Interfaces' 'NetExposure: :: is All-Interfaces'
Assert-Eq (Get-BindingScope '*') 'All-Interfaces' 'NetExposure: * is All-Interfaces'
Assert-Eq (Get-BindingScope 'fe80::1%12') 'LAN-Bound' 'NetExposure: scoped link-local IPv6 is LAN-Bound'
Assert-Eq (Get-BindingScope '192.168.1.42') 'LAN-Bound' 'NetExposure: RFC1918 IPv4 is LAN-Bound'
Assert-Eq (Get-BindingScope '::ffff:192.168.1.42') 'LAN-Bound' 'NetExposure: mapped LAN IPv4 is LAN-Bound'

$sampleNetstat = @(
    'Active Connections',
    '  Proto  Local Address          Foreign Address        State           PID',
    '  TCP    0.0.0.0:135            0.0.0.0:0              NASLUCHIWANIE   1024',
    '  TCP    127.0.0.1:8080         127.0.0.1:50123        ESTABLISHED     2222',
    '  TCP    [::]:445               [::]:0                 LISTENING       4',
    '  UDP    0.0.0.0:5353           *:*                                    1500',
    '  UDP    [::1]:1900             *:*                                    1600'
)
$parsedNs = ConvertFrom-NetstatOutput $sampleNetstat
Assert-Eq $parsedNs.tcp.Count 2 'NetExposure: ConvertFrom-NetstatOutput keeps only :0 TCP listeners (locale-independent)'
Assert-Eq $parsedNs.tcp[0].LocalPort 135 'NetExposure: ConvertFrom-NetstatOutput parses IPv4 TCP port'
Assert-Eq $parsedNs.tcp[1].LocalAddress '::' 'NetExposure: ConvertFrom-NetstatOutput strips IPv6 brackets'
Assert-Eq $parsedNs.tcp[1].OwningProcess 4 'NetExposure: ConvertFrom-NetstatOutput parses PID'
Assert-Eq $parsedNs.udp.Count 2 'NetExposure: ConvertFrom-NetstatOutput parses UDP endpoints'

# --- 5. audit-persistence.ps1: Resolve-ExePath, Test-UnusualPath, ConvertFrom-SchtasksCsvRow ---
Import-ScriptFunctions -Path $persPath -Names @('Resolve-ExePath', 'Test-UnusualPath', 'ConvertFrom-SchtasksCsvRow')

Assert-Eq (Resolve-ExePath $null) '' 'Persistence: Resolve-ExePath null -> empty'
Assert-Eq (Resolve-ExePath '   ') '' 'Persistence: Resolve-ExePath whitespace -> empty'
Assert-Eq (Resolve-ExePath 'C:\Program Files\My App\agent.exe --quiet --port=123') 'C:\Program Files\My App\agent.exe' 'Persistence: Resolve-ExePath handles unquoted path with spaces'
Assert-Eq (Resolve-ExePath '"C:\Program Files\My App\agent.exe" --flag') 'C:\Program Files\My App\agent.exe' 'Persistence: Resolve-ExePath handles quoted path with spaces'
Assert-Eq (Resolve-ExePath '\??\C:\Windows\System32\drivers\foo.exe /k') 'C:\Windows\System32\drivers\foo.exe' 'Persistence: Resolve-ExePath strips NT \??\ prefix'
Assert-Eq (Resolve-ExePath 'C:\My Tools\run.cmd arg1 arg2') 'C:\My Tools\run.cmd' 'Persistence: Resolve-ExePath handles unquoted .cmd with spaces'
Assert-Eq (Resolve-ExePath 'cmd.exe /c echo hi') 'cmd.exe' 'Persistence: Resolve-ExePath handles bare exe name'

Assert-True (-not (Test-UnusualPath $null)) 'Persistence: Test-UnusualPath null -> false'
Assert-True (-not (Test-UnusualPath '')) 'Persistence: Test-UnusualPath empty -> false'
Assert-True (Test-UnusualPath 'C:/Users/bob/Downloads/drop.exe') 'Persistence: Test-UnusualPath normalizes forward slashes'
Assert-True (Test-UnusualPath '%TEMP%\evil.exe') 'Persistence: Test-UnusualPath expands %TEMP%'
Assert-True (Test-UnusualPath 'C:\Users\Public\loader.dll') 'Persistence: Test-UnusualPath flags Users\Public'
Assert-True (Test-UnusualPath 'powershell.exe -e AAAA') 'Persistence: Test-UnusualPath flags -e abbreviation'
Assert-True (Test-UnusualPath 'pwsh -ec AAAA') 'Persistence: Test-UnusualPath flags pwsh -ec'
Assert-True (Test-UnusualPath 'powershell.exe -encodedcommand AAAA') 'Persistence: Test-UnusualPath flags -encodedcommand'
Assert-True (-not (Test-UnusualPath 'powershell.exe -ExecutionPolicy Bypass -File C:\Tools\safe.ps1')) 'Persistence: Test-UnusualPath does not false-positive on -ExecutionPolicy'
Assert-True (Test-UnusualPath 'mshta.exe http://example.invalid/a.hta') 'Persistence: Test-UnusualPath flags mshta'

$csvRow = '"HOST","\MyTask, One","N/A","Ready","Interactive","N/A","N/A","N/A","""C:\Program Files\App\a.exe"" --run","c9"'
$csvCols = ConvertFrom-SchtasksCsvRow $csvRow
Assert-Eq $csvCols[1] '\MyTask, One' 'Persistence: ConvertFrom-SchtasksCsvRow handles comma in quotes'
Assert-Eq $csvCols[8] '"C:\Program Files\App\a.exe" --run' 'Persistence: ConvertFrom-SchtasksCsvRow unescapes doubled quotes'

# --- 6. audit-app-hygiene.ps1: version comparison & winget parser ---
Import-ScriptFunctions -Path $appPath -Names @('ConvertTo-ComparableVersion', 'Compare-AppVersion', 'ConvertFrom-WingetUpgradeLines')

Assert-True ($null -eq (ConvertTo-ComparableVersion $null)) 'AppHygiene: null version -> null'
Assert-True ($null -eq (ConvertTo-ComparableVersion '')) 'AppHygiene: empty version -> null'
Assert-True ($null -eq (ConvertTo-ComparableVersion 'abc')) 'AppHygiene: non-numeric version -> null'
Assert-Eq (Compare-AppVersion '6.2' '6.23') -1 'AppHygiene: WinRAR 6.2 < 6.23'
Assert-Eq (Compare-AppVersion '6.02' '6.23') -1 'AppHygiene: WinRAR 6.02 < 6.23'
Assert-Eq (Compare-AppVersion '5.91' '6.23') -1 'AppHygiene: WinRAR 5.91 < 6.23'
Assert-Eq (Compare-AppVersion '6.23' '6.23') 0 'AppHygiene: WinRAR 6.23 == 6.23'
Assert-Eq (Compare-AppVersion '7.00' '6.23') 1 'AppHygiene: WinRAR 7.00 > 6.23'
Assert-Eq (Compare-AppVersion '1.2.3.4.5' '1.2.3.4') 0 'AppHygiene: 5-part version truncated safely to 4 parts'
Assert-Eq (Compare-AppVersion '9.0' '10.0') -1 'AppHygiene: numeric 9.0 < 10.0'
Assert-Eq (Compare-AppVersion '2.7.18' '3.9') -1 'AppHygiene: Python 2.7.18 < 3.9'
Assert-Eq (Compare-AppVersion '3.11.9' '3.9') 1 'AppHygiene: Python 3.11.9 >= 3.9 (supported)'
Assert-Eq (Compare-AppVersion '1.1.1w' '3.0') -1 'AppHygiene: OpenSSL 1.1.1w < 3.0'

$wgSample = @(
    'Nazwa        Identyfikator    Wersja   Dostepna   Zrodlo',
    '----------------------------------------------------------',
    '7-Zip 23.01  7zip.7zip        23.01    24.09      winget',
    'Not a row',
    'Git          Git.Git          2.40.0   2.47.0     winget'
)
$wgParsed = ConvertFrom-WingetUpgradeLines $wgSample
Assert-Eq $wgParsed.Count 2 'AppHygiene: ConvertFrom-WingetUpgradeLines parses localized header structurally'

# --- 7. audit-security-events.ps1: Format-EventDetail ---
Import-ScriptFunctions -Path $evtPath -Names @('Format-EventDetail')
$dZero = Format-EventDetail 'Base' 0 $false
Assert-True ($dZero -match 'audit policy off') 'SecEvents: Format-EventDetail explains 0-event ambiguity'
$dCap = Format-EventDetail 'Base' 200 $true
Assert-True ($dCap -match 'capped') 'SecEvents: Format-EventDetail flags capped queries'
