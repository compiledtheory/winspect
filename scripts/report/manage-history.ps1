#Requires -Version 5.1
<#
.SYNOPSIS
    Manages comparable per-machine metric, state, and finding snapshots across runs.
.DESCRIPTION
    Stores normalized snapshots in runs/history_<hostname>.json using atomic writes.
    Every snapshot records:
    - Comparable metrics (RAM, commit %, idle CPU, disk free, boot time, crashes, battery, score)
    - System state (enabled Run-key startup items, Automatic services, errored PnP devices)
    - Findings (for tracking recurring issues across multiple audits)
    - Retained HTML report path (for quick access from the Compare tab)
.EXAMPLE
    .\manage-history.ps1 -Action add -Kind debloat-before -RunId 20261226_120000 -HealthMetricsPath .\hm_before.json -HealthScore 60 -CFreeGb 48.7 -CFreePct 12.3 -CaptureSystemState
.EXAMPLE
    .\manage-history.ps1 -Action add -Kind audit-only -AuditPayloadPath .\runs\MYPC_audit_20261226_120000_payload.json -ReportPath .\report.html -CaptureSystemState
.EXAMPLE
    .\manage-history.ps1 -Action list -Target MYPC
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('add', 'list', 'show')]
    [string]$Action,

    [ValidateSet('audit-only', 'debloat-before', 'debloat-after')]
    [string]$Kind = 'audit-only',

    [string]$RunId,
    [string]$Label,
    [string]$Target = $env:COMPUTERNAME,
    [string]$Hostname,
    [string]$MachineUuid,
    [string]$RunsDir,
    [string]$HistoryPath,

    [string]$AuditPayloadPath,
    [string]$HealthMetricsPath,
    [string]$ManifestPath,
    [string]$ReportPath,

    [switch]$CaptureSystemState,

    [Nullable[int]]$HealthScore,
    [Nullable[int]]$FreeRamMb,
    [Nullable[double]]$TotalRamGb,
    [Nullable[double]]$CFreeGb,
    [Nullable[double]]$CFreePct,
    [Nullable[double]]$BootTimeS,
    [string]$Timestamp,
    [ValidateRange(1, 10000)]
    [int]$MaxSnapshots = 200
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'

if (-not $RunsDir) {
    $RunsDir = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'runs'
}

function Resolve-FsPath([string]$Path) {
    if (-not $Path) { return $Path }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Get-SafeName([string]$Name) {
    if (-not $Name) { return 'UNKNOWN' }
    return ($Name -replace '[^a-zA-Z0-9._-]', '_')
}

function Limit-String([string]$Value, [int]$MaxLen = 500) {
    if ($null -eq $Value) { return $null }
    if ($Value.Length -le $MaxLen) { return $Value }
    return $Value.Substring(0, $MaxLen)
}

function ConvertTo-SafeDouble($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return $null }
    $d = 0.0
    if ($Value -is [double] -or $Value -is [float] -or $Value -is [decimal] -or $Value -is [int] -or $Value -is [long]) {
        $d = [double]$Value
    } else {
        $s = ([string]$Value).Trim()
        if (-not $s) { return $null }
        if (-not [double]::TryParse($s, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) {
            return $null
        }
    }
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $null }
    return $d
}

function ConvertTo-SafeInt($Value) {
    $d = ConvertTo-SafeDouble $Value
    if ($null -eq $d) { return $null }
    if ($d -gt [int]::MaxValue -or $d -lt [int]::MinValue) { return $null }
    return [int][math]::Round($d, 0)
}

function Get-TimestampSortKey($Entry) {
    $raw = [string](Get-Prop $Entry 'timestamp')
    $dto = [datetimeoffset]::MinValue
    if ($raw -and [datetimeoffset]::TryParse($raw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$dto)) {
        return ('0_' + $dto.UtcTicks.ToString('D20', [System.Globalization.CultureInfo]::InvariantCulture))
    }
    return ('1_' + $raw)
}

function Get-HistoryLockName([string]$Path) {
    $norm = (Resolve-FsPath $Path).ToLowerInvariant()
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($norm)
        $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant().Substring(0, 24)
        return "Local\WinspectHistory_$hash"
    } finally {
        $sha.Dispose()
    }
}

function Invoke-WithHistoryLock([string]$Path, [scriptblock]$Body, [int]$TimeoutMs = 15000) {
    $name = Get-HistoryLockName $Path
    $mutex = New-Object System.Threading.Mutex($false, $name)
    $acquired = $false
    try {
        try {
            $acquired = $mutex.WaitOne($TimeoutMs)
        } catch [System.Threading.AbandonedMutexException] {
            $acquired = $true
        }
        if (-not $acquired) {
            throw "HISTORY_LOCK_TIMEOUT: Could not acquire lock for '$Path' within ${TimeoutMs}ms."
        }
        & $Body
    } finally {
        if ($acquired) {
            try { $mutex.ReleaseMutex() } catch {}
        }
        $mutex.Dispose()
    }
}

function Read-JsonFile([string]$Path, [switch]$AllowCorrupt) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $raw = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
        if ($raw -and $raw[0] -eq [char]0xFEFF) {
            $raw = $raw.Substring(1)
        }
        if ([string]::IsNullOrWhiteSpace($raw)) {
            if ($AllowCorrupt) { return $null }
            throw "JSON file is empty: $Path"
        }
        return ($raw | ConvertFrom-Json)
    } catch {
        if ($AllowCorrupt) {
            Write-Warning "Failed to parse JSON file '$Path': $($_.Exception.Message)"
            return $null
        }
        throw
    }
}

function Write-AtomicJson([string]$Path, $Object) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $guid = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $tmp = "$Path.tmp.$PID.$guid"
    $bak = "$Path.bak.$guid"
    try {
        $json = $Object | ConvertTo-Json -Depth 9
        [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
        $replaced = $false
        $lastErr = $null
        for ($i = 0; $i -lt 5; $i++) {
            try {
                if (Test-Path -LiteralPath $Path) {
                    [IO.File]::Replace($tmp, $Path, $bak, $true)
                    if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue }
                } else {
                    [IO.File]::Move($tmp, $Path)
                }
                $replaced = $true
                break
            } catch [System.IO.IOException] {
                $lastErr = $_
                Start-Sleep -Milliseconds (50 * ($i + 1))
            }
        }
        if (-not $replaced) {
            if ($lastErr) { throw $lastErr }
            throw "Failed to atomically replace history file '$Path'."
        }
    } catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Get-Prop($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $null }
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Get-LiveSystemState {
    $startupItems = New-Object System.Collections.Generic.List[string]
    $runKeys = @(
        @{ Hive = 'HKCU'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' }
        @{ Hive = 'HKLM'; Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' }
        @{ Hive = 'HKLM32'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' }
    )
    foreach ($rk in $runKeys) {
        if (Test-Path -LiteralPath $rk.Path) {
            $props = Get-ItemProperty -LiteralPath $rk.Path -ErrorAction SilentlyContinue
            if ($props) {
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -notlike 'PS*') {
                        [void]$startupItems.Add("$($rk.Hive):$($p.Name)")
                    }
                }
            }
        }
    }

    $autoServices = @(Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.StartType -eq 'Automatic' } |
        Select-Object -ExpandProperty Name |
        Sort-Object -Unique)

    $errorDevices = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter 'ConfigManagerErrorCode != 0' -ErrorAction SilentlyContinue |
        ForEach-Object {
            $nm = if ($_.Name) { $_.Name } else { $_.DeviceID }
            "$nm (Code $($_.ConfigManagerErrorCode))"
        } | Sort-Object -Unique)

    return [ordered]@{
        startup_items = @($startupItems | Sort-Object -Unique)
        auto_services = $autoServices
        error_devices = $errorDevices
    }
}

$RunsDir = Resolve-FsPath $RunsDir
if ($AuditPayloadPath)  { $AuditPayloadPath  = Resolve-FsPath $AuditPayloadPath }
if ($HealthMetricsPath) { $HealthMetricsPath = Resolve-FsPath $HealthMetricsPath }
if ($ManifestPath)      { $ManifestPath      = Resolve-FsPath $ManifestPath }
if ($ReportPath)        { $ReportPath        = Resolve-FsPath $ReportPath }

$ap = Read-JsonFile $AuditPayloadPath -AllowCorrupt
$hm = Read-JsonFile $HealthMetricsPath -AllowCorrupt
$mf = Read-JsonFile $ManifestPath -AllowCorrupt

if (-not $hm -and $ap) {
    $hm = Get-Prop $ap 'health_metrics'
}

$effHost = if ($Hostname) {
    $Hostname
} elseif ($ap -and (Get-Prop $ap 'hostname')) {
    [string](Get-Prop $ap 'hostname')
} elseif ($mf -and (Get-Prop (Get-Prop $mf 'machine_id') 'hostname')) {
    [string](Get-Prop (Get-Prop $mf 'machine_id') 'hostname')
} elseif ($hm -and (Get-Prop $hm 'hostname')) {
    [string](Get-Prop $hm 'hostname')
} else {
    $Target
}

$effUuid = if ($MachineUuid) {
    $MachineUuid
} elseif ($mf -and (Get-Prop (Get-Prop $mf 'machine_id') 'bios_uuid')) {
    [string](Get-Prop (Get-Prop $mf 'machine_id') 'bios_uuid')
} elseif ($ap -and (Get-Prop $ap 'manifest_path') -and (Test-Path -LiteralPath ([string](Get-Prop $ap 'manifest_path')))) {
    try {
        $apm = Read-JsonFile ([string](Get-Prop $ap 'manifest_path'))
        $u = Get-Prop (Get-Prop $apm 'machine_id') 'bios_uuid'
        if ($u) { [string]$u } else { $null }
    } catch { $null }
} else {
    $null
}

if (-not $HistoryPath) {
    $safeHost = Get-SafeName $effHost
    $HistoryPath = Join-Path $RunsDir "history_${safeHost}.json"
} else {
    $HistoryPath = Resolve-FsPath $HistoryPath
}

function Get-HistoryEntries([string]$Path, [string]$FilterUuid, [switch]$RecoverCorrupt) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    $data = $null
    try {
        $data = Read-JsonFile $Path
    } catch {
        if ($RecoverCorrupt) {
            $stamp = (Get-Date).ToString('yyyyMMdd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
            $guid = [guid]::NewGuid().ToString('N').Substring(0, 6)
            $backup = "$Path.corrupt.${stamp}_${guid}"
            try {
                Move-Item -LiteralPath $Path -Destination $backup -Force -ErrorAction Stop
                Write-Warning "Corrupt history file moved to '$backup'; starting fresh history."
            } catch {
                Write-Warning "Corrupt history file '$Path' could not be moved ($($_.Exception.Message)); starting fresh history."
            }
            return @()
        } else {
            Write-Warning "HISTORY_CORRUPT: Failed to parse '$Path': $($_.Exception.Message)"
            return @()
        }
    }
    if ($null -eq $data) { return @() }
    $arr = if ($data -is [array]) {
        @($data)
    } elseif ($data.PSObject.Properties['snapshots']) {
        $sn = $data.PSObject.Properties['snapshots'].Value
        if ($null -eq $sn) { @() } else { @($sn) }
    } else {
        @($data)
    }
    $arr = @($arr | Where-Object { $null -ne $_ -and $_ -isnot [string] -and $_ -isnot [ValueType] -and $null -ne $_.PSObject.Properties })
    if ($FilterUuid) {
        return @($arr | Where-Object {
            $su = Get-Prop (Get-Prop $_ 'machine_id') 'bios_uuid'
            (-not $su) -or ($su -eq $FilterUuid)
        })
    }
    return $arr
}

if ($Action -eq 'list' -or $Action -eq 'show') {
    $entries = @(Get-HistoryEntries -Path $HistoryPath -FilterUuid $effUuid | Sort-Object { Get-TimestampSortKey $_ })
    if ($Action -eq 'show') {
        Write-Output (ConvertTo-Json -InputObject @($entries) -Depth 9)
        exit 0
    }
    if ($entries.Count -eq 0) {
        Write-Output "NO_HISTORY: $HistoryPath"
        exit 0
    }
    Write-Output "HISTORY_PATH: $HistoryPath ($($entries.Count) snapshot(s))"
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $entries | ForEach-Object {
        $mt = Get-Prop $_ 'metrics'
        Write-Output ([string]::Format($inv, '  {0} | {1,-14} | Score={2} | RAM={3}MB | Commit={4}% | CPU={5}% | C:={6}GB | Boot={7}s',
            (Get-Prop $_ 'timestamp'), (Get-Prop $_ 'kind'),
            (Get-Prop $mt 'health_score'), (Get-Prop $mt 'free_ram_mb'),
            (Get-Prop $mt 'commit_pct'), (Get-Prop $mt 'idle_cpu_avg_pct'),
            (Get-Prop $mt 'c_free_gb'), (Get-Prop $mt 'boot_time_s')))
    }
    exit 0
}

# --- Action: add ---
$effRunId = if ($RunId) {
    $RunId
} elseif ($ap -and (Get-Prop $ap 'run_id')) {
    [string](Get-Prop $ap 'run_id')
} elseif ($mf -and (Get-Prop $mf 'run_id')) {
    [string](Get-Prop $mf 'run_id')
} else {
    (Get-Date).ToString('yyyyMMdd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
}

$effTs = if ($Timestamp) {
    $Timestamp
} elseif ($hm -and (Get-Prop $hm 'timestamp')) {
    [string](Get-Prop $hm 'timestamp')
} elseif ($ap -and (Get-Prop $ap 'timestamp')) {
    [string](Get-Prop $ap 'timestamp')
} elseif ($mf -and (Get-Prop $mf 'updated_at')) {
    [string](Get-Prop $mf 'updated_at')
} else {
    (Get-Date).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
}

$mem  = Get-Prop $hm 'memory'
$cpu  = Get-Prop $hm 'idle_cpu'
$rel  = Get-Prop $hm 'reliability'
$bat  = Get-Prop $hm 'battery'
$boot = Get-Prop $hm 'boot'

$mfMetrics = $null
if ($mf) {
    $mm = Get-Prop $mf 'metrics'
    if ($Kind -eq 'debloat-before') { $mfMetrics = Get-Prop $mm 'before' }
    elseif ($Kind -eq 'debloat-after') { $mfMetrics = Get-Prop $mm 'after' }
}

$mScore    = if ($null -ne $HealthScore) { ConvertTo-SafeInt $HealthScore } elseif ($ap -and $null -ne (Get-Prop $ap 'health_score')) { ConvertTo-SafeInt (Get-Prop $ap 'health_score') } elseif ($mfMetrics -and $null -ne (Get-Prop $mfMetrics 'health_score')) { ConvertTo-SafeInt (Get-Prop $mfMetrics 'health_score') } else { $null }
$mFreeRam  = if ($null -ne $FreeRamMb) { ConvertTo-SafeInt $FreeRamMb } elseif ($mem -and $null -ne (Get-Prop $mem 'available_mb')) { ConvertTo-SafeInt (Get-Prop $mem 'available_mb') } elseif ($ap -and $null -ne (Get-Prop $ap 'free_ram_mb')) { ConvertTo-SafeInt (Get-Prop $ap 'free_ram_mb') } elseif ($mfMetrics -and $null -ne (Get-Prop $mfMetrics 'free_ram_mb')) { ConvertTo-SafeInt (Get-Prop $mfMetrics 'free_ram_mb') } else { $null }
$mTotalRamRaw = if ($null -ne $TotalRamGb) { ConvertTo-SafeDouble $TotalRamGb } elseif ($mem -and $null -ne (Get-Prop $mem 'total_ram_mb')) { $v = ConvertTo-SafeDouble (Get-Prop $mem 'total_ram_mb'); if ($null -ne $v) { [math]::Round($v / 1024, 2) } else { $null } } elseif ($mem -and $null -ne (Get-Prop $mem 'total_mb')) { $v = ConvertTo-SafeDouble (Get-Prop $mem 'total_mb'); if ($null -ne $v) { [math]::Round($v / 1024, 2) } else { $null } } elseif ($ap -and $null -ne (Get-Prop $ap 'total_ram_gb')) { ConvertTo-SafeDouble (Get-Prop $ap 'total_ram_gb') } else { $null }
$mTotalRam = $mTotalRamRaw
$mCFreeGb  = if ($null -ne $CFreeGb) { ConvertTo-SafeDouble $CFreeGb } elseif ($ap -and $null -ne (Get-Prop $ap 'c_free_gb')) { ConvertTo-SafeDouble (Get-Prop $ap 'c_free_gb') } elseif ($mfMetrics -and $null -ne (Get-Prop $mfMetrics 'c_free_gb')) { ConvertTo-SafeDouble (Get-Prop $mfMetrics 'c_free_gb') } else { $null }
$mCFreePct = if ($null -ne $CFreePct) { ConvertTo-SafeDouble $CFreePct } elseif ($ap -and $null -ne (Get-Prop $ap 'c_free_pct')) { ConvertTo-SafeDouble (Get-Prop $ap 'c_free_pct') } else { $null }
$mBootS    = if ($null -ne $BootTimeS) { ConvertTo-SafeDouble $BootTimeS } elseif ($boot -and $null -ne (Get-Prop $boot 'latest_boot_s')) { ConvertTo-SafeDouble (Get-Prop $boot 'latest_boot_s') } elseif ($mfMetrics -and $null -ne (Get-Prop $mfMetrics 'boot_time_s')) { ConvertTo-SafeDouble (Get-Prop $mfMetrics 'boot_time_s') } else { $null }

# Capture system state (startup items, auto services, errored PnP devices)
$stateObj = [ordered]@{
    startup_items = @()
    auto_services = @()
    error_devices = @()
    findings      = @()
}
if ($CaptureSystemState) {
    $live = Get-LiveSystemState
    $stateObj.startup_items = $live.startup_items
    $stateObj.auto_services = $live.auto_services
    $stateObj.error_devices = $live.error_devices
} elseif ($ap -and (Get-Prop $ap 'state')) {
    $apState = Get-Prop $ap 'state'
    if (Get-Prop $apState 'startup_items') { $stateObj.startup_items = @(Get-Prop $apState 'startup_items') }
    if (Get-Prop $apState 'auto_services') { $stateObj.auto_services = @(Get-Prop $apState 'auto_services') }
    if (Get-Prop $apState 'error_devices') { $stateObj.error_devices = @(Get-Prop $apState 'error_devices') }
}

if ($ap -and (Get-Prop $ap 'findings')) {
    $stateObj.findings = @(Get-Prop $ap 'findings' | Select-Object -First 500 | ForEach-Object {
        $cat = Limit-String ([string](Get-Prop $_ 'category')) 200
        $ttl = Limit-String ([string](Get-Prop $_ 'title')) 500
        $sev = Limit-String ([string](Get-Prop $_ 'severity')) 50
        [ordered]@{
            key      = ("{0}|{1}" -f (Limit-String $cat.Trim().ToLowerInvariant() 100), (Limit-String $ttl.Trim().ToLowerInvariant() 200))
            category = $cat
            title    = $ttl
            severity = $sev
        }
    })
}

$snapshot = [ordered]@{
    snapshot_id = "${effRunId}_${Kind}"
    run_id      = $effRunId
    kind        = $Kind
    label       = Limit-String $(if ($Label) { $Label } else { "$Kind ($effRunId)" }) 300
    timestamp   = $effTs
    report_path = if ($ReportPath) { $ReportPath } else { $null }
    machine_id  = [ordered]@{
        hostname  = $effHost
        bios_uuid = $effUuid
    }
    metrics     = [ordered]@{
        health_score            = $mScore
        free_ram_mb             = $mFreeRam
        total_ram_gb            = $mTotalRam
        commit_pct              = ConvertTo-SafeDouble (Get-Prop $mem 'commit_pct')
        pages_per_sec           = ConvertTo-SafeDouble (Get-Prop $mem 'pages_per_sec')
        mem_comp_mb             = ConvertTo-SafeDouble (Get-Prop $mem 'mem_comp_mb')
        c_free_gb               = $mCFreeGb
        c_free_pct              = $mCFreePct
        idle_cpu_avg_pct        = ConvertTo-SafeDouble (Get-Prop $cpu 'avg_cpu_pct')
        idle_cpu_peak_pct       = ConvertTo-SafeDouble (Get-Prop $cpu 'peak_cpu_pct')
        boot_time_s             = $mBootS
        main_path_s             = ConvertTo-SafeDouble (Get-Prop $boot 'main_path_s')
        post_boot_s             = ConvertTo-SafeDouble (Get-Prop $boot 'post_boot_s')
        app_crashes             = ConvertTo-SafeInt (Get-Prop $rel 'application_crashes')
        unexpected_shutdowns    = ConvertTo-SafeInt (Get-Prop $rel 'unexpected_shutdowns')
        whea_errors             = ConvertTo-SafeInt (Get-Prop $rel 'hardware_errors_whea')
        battery_full_charge_mwh = ConvertTo-SafeInt (Get-Prop $bat 'full_charge_mwh')
        battery_wear_pct        = ConvertTo-SafeDouble (Get-Prop $bat 'wear_pct')
    }
    state       = $stateObj
}

$totalSaved = 0
Invoke-WithHistoryLock -Path $HistoryPath -Body {
    $existing = @(Get-HistoryEntries -Path $HistoryPath -FilterUuid $null -RecoverCorrupt)
    # Deduplicate by (run_id, kind) so re-running never creates duplicate rows
    $filtered = @($existing | Where-Object {
        -not ((Get-Prop $_ 'run_id') -eq $effRunId -and (Get-Prop $_ 'kind') -eq $Kind)
    })
    $updated = @($filtered + @([PSCustomObject]$snapshot) | Sort-Object { Get-TimestampSortKey $_ })
    if ($MaxSnapshots -gt 0 -and $updated.Count -gt $MaxSnapshots) {
        $updated = @($updated[($updated.Count - $MaxSnapshots)..($updated.Count - 1)])
    }
    $wrapper = [ordered]@{
        hostname   = $effHost
        updated_at = (Get-Date).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        snapshots  = $updated
    }
    Write-AtomicJson -Path $HistoryPath -Object $wrapper
    $script:totalSaved = $updated.Count
}
Write-Output "HISTORY_SAVED: $HistoryPath | Snapshot=$($snapshot.snapshot_id) | Total=$script:totalSaved"
