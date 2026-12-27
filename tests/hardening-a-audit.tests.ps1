# Hardening tests for owned audit scripts (Part A)
# Covers hostile inputs, pl-PL decimal-comma culture, JSON schema/types, paths with spaces/brackets,
# missing-cmdlet guards, and execution time bounds.

$auditDir = Join-Path $ScriptsDir 'audit'
$psExe = if (Get-Command powershell.exe -ErrorAction SilentlyContinue) { 'powershell.exe' } else { $null }

$ownedScripts = @(
    'audit-system.ps1',
    'audit-extended.ps1',
    'audit-health-metrics.ps1',
    'audit-network-diag.ps1',
    'audit-storage.ps1',
    'audit-disk-space.ps1',
    'audit-drivers.ps1',
    'diagnose-disk.ps1'
)

# --- 1. Hostile input tests for Test-IcmpTarget (audit-network-diag.ps1) ---
$netDiagPath = Join-Path $auditDir 'audit-network-diag.ps1'
Import-ScriptFunctions -Path $netDiagPath -Names @('Test-IcmpTarget')

$rNull = Test-IcmpTarget -Target $null -Count 2 -TimeoutMs 100
Assert-Eq $rNull.ok $false 'HardeningA: Test-IcmpTarget null target returns ok=false'
Assert-Eq $rNull.loss_pct 100 'HardeningA: Test-IcmpTarget null target returns loss_pct=100'

$rEmpty = Test-IcmpTarget -Target '' -Count 2 -TimeoutMs 100
Assert-Eq $rEmpty.ok $false 'HardeningA: Test-IcmpTarget empty target returns ok=false'

$rZero = Test-IcmpTarget -Target '127.0.0.1' -Count 0 -TimeoutMs 100
Assert-Eq $rZero.ok $false 'HardeningA: Test-IcmpTarget Count=0 avoids division by zero'
Assert-Eq $rZero.sent 0 'HardeningA: Test-IcmpTarget Count=0 returns sent=0'

$rNeg = Test-IcmpTarget -Target '127.0.0.1' -Count -5 -TimeoutMs 100
Assert-Eq $rNeg.ok $false 'HardeningA: Test-IcmpTarget negative Count avoids division by zero'

$rLocal = Test-IcmpTarget -Target '127.0.0.1' -Count 1 -TimeoutMs 500
Assert-Eq $rLocal.sent 1 'HardeningA: Test-IcmpTarget loopback sent=1'
Assert-True ($rLocal.loss_pct -ge 0 -and $rLocal.loss_pct -le 100) 'HardeningA: Test-IcmpTarget loss_pct in [0,100]'

# --- 2. Hostile input tests for Get-DirSizeGB / Get-SubfolderSizes (audit-disk-space.ps1) ---
$diskSpacePath = Join-Path $auditDir 'audit-disk-space.ps1'
Import-ScriptFunctions -Path $diskSpacePath -Names @('Get-DirSizeGB', 'Get-SubfolderSizes')

Assert-Eq (Get-DirSizeGB $null) 0 'HardeningA: Get-DirSizeGB null returns 0'
Assert-Eq (Get-DirSizeGB '') 0 'HardeningA: Get-DirSizeGB empty string returns 0'
Assert-Eq (Get-DirSizeGB '   ') 0 'HardeningA: Get-DirSizeGB whitespace returns 0'
Assert-Eq (Get-DirSizeGB (Join-Path $TmpRoot 'does-not-exist-xyz')) 0 'HardeningA: Get-DirSizeGB missing path returns 0'

$weirdDir = Join-Path $TmpRoot 'folder with spaces [and brackets]'
New-Item -Path $weirdDir -ItemType Directory -Force | Out-Null
Assert-Eq (Get-DirSizeGB $weirdDir) 0 'HardeningA: Get-DirSizeGB empty weird dir returns 0'

$subWeird = Join-Path $weirdDir 'sub [1]'
New-Item -Path $subWeird -ItemType Directory -Force | Out-Null
$bigBytes = New-Object byte[] (64 * 1024)
[System.IO.File]::WriteAllBytes((Join-Path $subWeird 'sample [a].bin'), $bigBytes)
$subs = @(Get-SubfolderSizes $weirdDir 5)
Assert-Eq $subs.Count 1 'HardeningA: Get-SubfolderSizes handles spaces & brackets'
Assert-True ($subs[0].Path -like '*sub `[1`]*' -or $subs[0].Path -eq $subWeird) 'HardeningA: Get-SubfolderSizes returns exact path'

Assert-Eq (@(Get-SubfolderSizes $null 5)).Count 0 'HardeningA: Get-SubfolderSizes null returns empty array'
Assert-Eq (@(Get-SubfolderSizes '' 5)).Count 0 'HardeningA: Get-SubfolderSizes empty returns empty array'
Assert-Eq (@(Get-SubfolderSizes (Join-Path $TmpRoot 'missing-root') 5)).Count 0 'HardeningA: Get-SubfolderSizes missing returns empty array'

# --- 3. Hostile input tests for Get-FolderMB (audit-extended.ps1) ---
$extPath = Join-Path $auditDir 'audit-extended.ps1'
Import-ScriptFunctions -Path $extPath -Names @('Get-FolderMB')

Assert-Eq (Get-FolderMB $null) $null 'HardeningA: Get-FolderMB null returns null'
Assert-Eq (Get-FolderMB '') $null 'HardeningA: Get-FolderMB empty returns null'
Assert-Eq (Get-FolderMB (Join-Path $TmpRoot 'nope-ext-dir')) $null 'HardeningA: Get-FolderMB missing returns null'
$mbVal = Get-FolderMB $weirdDir
Assert-True ($null -ne $mbVal -and $mbVal -ge 0.0) 'HardeningA: Get-FolderMB handles spaces & brackets and returns numeric MB'

# --- 4. Static regression checks for old-Windows cmdlet guards & localized traps ---
$guardExpectations = @(
    @{ File = 'audit-system.ps1';       Cmdlet = 'Get-PhysicalDisk' },
    @{ File = 'audit-system.ps1';       Cmdlet = 'Get-ScheduledTask' },
    @{ File = 'audit-system.ps1';       Cmdlet = 'Get-AppxPackage' },
    @{ File = 'audit-extended.ps1';     Cmdlet = 'Get-DnsClientServerAddress' },
    @{ File = 'audit-extended.ps1';     Cmdlet = 'Get-PhysicalDisk' },
    @{ File = 'audit-network-diag.ps1'; Cmdlet = 'Get-NetIPConfiguration' },
    @{ File = 'audit-network-diag.ps1'; Cmdlet = 'Get-NetTCPConnection' },
    @{ File = 'audit-network-diag.ps1'; Cmdlet = 'Resolve-DnsName' },
    @{ File = 'audit-storage.ps1';      Cmdlet = 'Get-PhysicalDisk' },
    @{ File = 'audit-storage.ps1';      Cmdlet = 'Get-Volume' },
    @{ File = 'diagnose-disk.ps1';      Cmdlet = 'Get-MpComputerStatus' },
    @{ File = 'diagnose-disk.ps1';      Cmdlet = 'Get-MpPreference' },
    @{ File = 'diagnose-disk.ps1';      Cmdlet = 'Get-PhysicalDisk' }
)
foreach ($g in $guardExpectations) {
    $src = [System.IO.File]::ReadAllText((Join-Path $auditDir $g.File))
    $pat = 'Get-Command\s+' + [regex]::Escape($g.Cmdlet)
    Assert-True ($src -match $pat) "HardeningA: $($g.File) guards $($g.Cmdlet) with Get-Command"
}

$driversSrc = [System.IO.File]::ReadAllText((Join-Path $auditDir 'audit-drivers.ps1'))
Assert-True ($driversSrc -match '\$null\s+-ne\s+\$_\.ConfigManagerErrorCode') 'HardeningA: audit-drivers.ps1 guards null ConfigManagerErrorCode'
Assert-True ($driversSrc -match '-MaxEvents\s+\d+') 'HardeningA: audit-drivers.ps1 bounds Get-WinEvent with -MaxEvents'

$diskSpaceSrc = [System.IO.File]::ReadAllText($diskSpacePath)
$plVss = @(
    'Uzywane miejsce w magazynie kopii w tle: 1,25 GB (1%)',
    'Przydzielone miejsce w magazynie kopii w tle: 2,50 GB (2%)',
    'Maksymalne miejsce w magazynie kopii w tle: 10,00 GB (10%)'
)
$vssPatMatch = [regex]::Match($diskSpaceSrc, "Select-String\s+-Pattern\s+'([^']+)'")
Assert-True $vssPatMatch.Success 'HardeningA: audit-disk-space.ps1 has vssadmin Select-String pattern'
if ($vssPatMatch.Success) {
    $vssPat = $vssPatMatch.Groups[1].Value
    $matchedLines = @($plVss | Where-Object { $_ -match $vssPat })
    Assert-Eq $matchedLines.Count 3 'HardeningA: vssadmin pattern matches localized Polish output'
}

# --- 5. Live runs under simulated pl-PL culture (decimal comma) with JSON validation ---
if (-not $psExe) {
    Write-TestSkip 'HardeningA: Live pl-PL JSON & smoke runs' 'powershell.exe not found'
    return
}

$jsonDir = Join-Path $TmpRoot 'json out [pl-PL]'
New-Item -Path $jsonDir -ItemType Directory -Force | Out-Null

function Invoke-UnderPlCulture([string]$CommandBody, [int]$TimeoutMs = 90000) {
    $wrapper = @"
[System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('pl-PL')
[System.Threading.Thread]::CurrentThread.CurrentUICulture = [System.Globalization.CultureInfo]::GetCultureInfo('pl-PL')
$CommandBody
exit `$LASTEXITCODE
"@
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -Command "' + ($wrapper -replace '"', '\"') + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $exited = $proc.WaitForExit($TimeoutMs)
    if (-not $exited) {
        try { $proc.Kill() } catch {}
        $sw.Stop()
        return [PSCustomObject]@{ TimedOut = $true; ExitCode = -1; StdOut = ''; StdErr = 'Timed out'; ElapsedMs = $sw.ElapsedMilliseconds }
    }
    $sw.Stop()
    return [PSCustomObject]@{
        TimedOut  = $false
        ExitCode  = $proc.ExitCode
        StdOut    = $stdoutTask.Result
        StdErr    = $stderrTask.Result
        ElapsedMs = $sw.ElapsedMilliseconds
    }
}

# 5a. audit-network-diag.ps1 under pl-PL
$netJson = Join-Path $jsonDir 'net diag.json'
$netRun = Invoke-UnderPlCulture "& '$netDiagPath' -PingCount 1 -ExternalHost '127.0.0.1' -DnsTestNames 'localhost' -JsonOut '$netJson'" 30000
Assert-True (-not $netRun.TimedOut) "HardeningA: audit-network-diag.ps1 finished within 30s (${($netRun.ElapsedMs)}ms)"
Assert-Eq $netRun.ExitCode 0 'HardeningA: audit-network-diag.ps1 exit code 0 under pl-PL'
Assert-True ($netRun.StdOut -match 'NETWORK_DIAG_DONE') 'HardeningA: audit-network-diag.ps1 printed completion marker'
Assert-True (Test-Path -LiteralPath $netJson) 'HardeningA: audit-network-diag.ps1 created JSON at path with spaces/brackets'
if (Test-Path -LiteralPath $netJson) {
    $netObj = [System.IO.File]::ReadAllText($netJson, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($null -ne $netObj.timestamp -and $null -ne $netObj.diagnosis.status) 'HardeningA: network JSON has timestamp and diagnosis.status'
    Assert-True ($null -ne $netObj.gateway_ping -and $null -ne $netObj.external_ping) 'HardeningA: network JSON has gateway_ping and external_ping'
    Assert-True ($netObj.external_ping.sent -eq 1) 'HardeningA: network JSON external_ping.sent is numeric 1'
    Assert-True ($netRun.StdOut -notmatch 'loss=\d+,\d+%') 'HardeningA: audit-network-diag.ps1 uses dot decimal under pl-PL'
}

# 5b. audit-storage.ps1 under pl-PL
$storagePath = Join-Path $auditDir 'audit-storage.ps1'
$stoJson = Join-Path $jsonDir 'storage diag.json'
$stoRun = Invoke-UnderPlCulture "& '$storagePath' -DaysBack 1 -JsonOut '$stoJson'" 45000
Assert-True (-not $stoRun.TimedOut) "HardeningA: audit-storage.ps1 finished within 45s (${($stoRun.ElapsedMs)}ms)"
Assert-Eq $stoRun.ExitCode 0 'HardeningA: audit-storage.ps1 exit code 0 under pl-PL'
Assert-True ($stoRun.StdOut -match 'STORAGE_DIAG_DONE') 'HardeningA: audit-storage.ps1 printed completion marker'
Assert-True (Test-Path -LiteralPath $stoJson) 'HardeningA: audit-storage.ps1 created JSON at path with spaces/brackets'
if (Test-Path -LiteralPath $stoJson) {
    $stoObj = [System.IO.File]::ReadAllText($stoJson, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($null -ne $stoObj.summary -and $null -ne $stoObj.disks -and $null -ne $stoObj.volumes) 'HardeningA: storage JSON has summary, disks, volumes'
    Assert-Eq $stoObj.days_back 1 'HardeningA: storage JSON preserves days_back=1'
}

# 5c. audit-health-metrics.ps1 under pl-PL
$hmPath = Join-Path $auditDir 'audit-health-metrics.ps1'
$hmJson = Join-Path $jsonDir 'health metrics.json'
$hmRun = Invoke-UnderPlCulture "& '$hmPath' -CpuSampleSeconds 5 -DaysBack 1 -JsonOut '$hmJson'" 60000
Assert-True (-not $hmRun.TimedOut) "HardeningA: audit-health-metrics.ps1 finished within 60s (${($hmRun.ElapsedMs)}ms)"
Assert-Eq $hmRun.ExitCode 0 'HardeningA: audit-health-metrics.ps1 exit code 0 under pl-PL'
Assert-True ($hmRun.StdOut -match 'HEALTH_METRICS_AUDIT_DONE') 'HardeningA: audit-health-metrics.ps1 printed completion marker'
Assert-True (Test-Path -LiteralPath $hmJson) 'HardeningA: audit-health-metrics.ps1 created JSON at path with spaces/brackets'
if (Test-Path -LiteralPath $hmJson) {
    $hmObj = [System.IO.File]::ReadAllText($hmJson, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($null -ne $hmObj.memory -and $null -ne $hmObj.idle_cpu -and $null -ne $hmObj.reliability -and $null -ne $hmObj.battery -and $null -ne $hmObj.boot -and $null -ne $hmObj.thermals) 'HardeningA: health JSON has all 6 top-level sections'
    Assert-True ($hmRun.StdOut -notmatch 'Window:\s*\d+,\d+s') 'HardeningA: audit-health-metrics.ps1 Window uses dot decimal under pl-PL'
}

# 5d. diagnose-disk.ps1 under pl-PL
$diagDiskPath = Join-Path $auditDir 'diagnose-disk.ps1'
$ddRun = Invoke-UnderPlCulture "& '$diagDiskPath'" 45000
Assert-True (-not $ddRun.TimedOut) 'HardeningA: diagnose-disk.ps1 finished within 45s'
Assert-Eq $ddRun.ExitCode 0 'HardeningA: diagnose-disk.ps1 exit code 0 under pl-PL'
Assert-True ($ddRun.StdOut -match 'DISK_DIAG_DONE') 'HardeningA: diagnose-disk.ps1 printed completion marker'

# 5e. audit-system.ps1 under pl-PL
$sysPath = Join-Path $auditDir 'audit-system.ps1'
$sysRun = Invoke-UnderPlCulture "& '$sysPath'" 60000
Assert-True (-not $sysRun.TimedOut) 'HardeningA: audit-system.ps1 finished within 60s'
Assert-Eq $sysRun.ExitCode 0 'HardeningA: audit-system.ps1 exit code 0 under pl-PL'
Assert-True ($sysRun.StdOut -match 'AUDIT_DONE') 'HardeningA: audit-system.ps1 printed completion marker'
Assert-True ($sysRun.StdOut -notmatch 'TotalRAM_GB:\s*\d+,\d+') 'HardeningA: audit-system.ps1 TotalRAM_GB uses dot decimal under pl-PL'
