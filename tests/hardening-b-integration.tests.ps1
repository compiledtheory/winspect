# Integration tests for Hardening B owned audit scripts (read-only, -JsonOut schema, pl-PL culture)
$auditDir = Join-Path $ScriptsDir 'audit'

function Invoke-AuditScript {
    param(
        [string]$ScriptName,
        [string]$JsonOutPath,
        [string]$Culture = ''
    )
    $full = Join-Path $auditDir $ScriptName
    $cmd = if ($Culture) {
        "[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('$Culture'); " +
        "[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::GetCultureInfo('$Culture'); " +
        "& '$full' -JsonOut '$JsonOutPath'"
    } else {
        "& '$full' -JsonOut '$JsonOutPath'"
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd) -Wait -PassThru -NoNewWindow
    $sw.Stop()
    return [PSCustomObject]@{ ExitCode = $p.ExitCode; ElapsedMs = $sw.ElapsedMilliseconds }
}

# 1. audit-network-exposure.ps1
$netJson = Join-Path $TmpRoot 'net_exposure.json'
$rNet = Invoke-AuditScript -ScriptName 'audit-network-exposure.ps1' -JsonOutPath $netJson
Assert-Eq $rNet.ExitCode 0 'Int-NetExposure: exits 0'
Assert-True ($rNet.ElapsedMs -lt 60000) 'Int-NetExposure: completes within 60s' "elapsed=$($rNet.ElapsedMs)ms"
Assert-True (Test-Path -LiteralPath $netJson) 'Int-NetExposure: writes JSON output'
$jNet = [IO.File]::ReadAllText($netJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
Assert-True ($null -ne $jNet.timestamp -and $null -ne $jNet.hostname) 'Int-NetExposure: has timestamp and hostname'
Assert-True ($null -ne $jNet.summary.tcp_listen_count -and $null -ne $jNet.summary.udp_endpoint_count) 'Int-NetExposure: summary counts present'
Assert-True ($jNet.summary.tcp_listen_count -ge 0) 'Int-NetExposure: tcp_listen_count non-negative'
$pid0Unknown = @($jNet.tcp_listeners | Where-Object { $_.pid -eq 0 -and ($_.flags -contains 'UnknownOwner') })
Assert-Eq $pid0Unknown.Count 0 'Int-NetExposure: PID 0 never flagged UnknownOwner'

# 2. audit-security-config.ps1 (also under pl-PL culture)
$secJson = Join-Path $TmpRoot 'sec_config_pl.json'
$rSec = Invoke-AuditScript -ScriptName 'audit-security-config.ps1' -JsonOutPath $secJson -Culture 'pl-PL'
Assert-Eq $rSec.ExitCode 0 'Int-SecConfig (pl-PL): exits 0'
Assert-True ($rSec.ElapsedMs -lt 60000) 'Int-SecConfig (pl-PL): completes within 60s' "elapsed=$($rSec.ElapsedMs)ms"
Assert-True (Test-Path -LiteralPath $secJson) 'Int-SecConfig (pl-PL): writes JSON output'
$jSec = [IO.File]::ReadAllText($secJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
Assert-True ($jSec.summary.total_checks -ge 8) 'Int-SecConfig (pl-PL): records at least 8 checks' "count=$($jSec.summary.total_checks)"
Assert-True ($jSec.checks.Count -eq $jSec.summary.total_checks) 'Int-SecConfig (pl-PL): summary.total_checks matches checks.Count'
if ($null -ne $jSec.updates -and $null -ne $jSec.updates.days_since) {
    Assert-True ($jSec.updates.days_since -ge 0) 'Int-SecConfig (pl-PL): updates.days_since clamped >= 0'
}

# 3. audit-security-events.ps1 (non-elevated safe, pl-PL culture)
$evtJson = Join-Path $TmpRoot 'sec_events_pl.json'
$rEvt = Invoke-AuditScript -ScriptName 'audit-security-events.ps1' -JsonOutPath $evtJson -Culture 'pl-PL'
Assert-Eq $rEvt.ExitCode 0 'Int-SecEvents (pl-PL): exits 0'
Assert-True ($rEvt.ElapsedMs -lt 60000) 'Int-SecEvents (pl-PL): completes within 60s' "elapsed=$($rEvt.ElapsedMs)ms"
Assert-True (Test-Path -LiteralPath $evtJson) 'Int-SecEvents (pl-PL): writes JSON output'
$jEvt = [IO.File]::ReadAllText($evtJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
Assert-True ($jEvt.categories.Count -eq 7) 'Int-SecEvents (pl-PL): reports all 7 categories' "count=$($jEvt.categories.Count)"
Assert-True ($jEvt.inspected_logs.Count -ge 3) 'Int-SecEvents (pl-PL): logs inspected_logs metadata'
$zeroCats = @($jEvt.categories | Where-Object { $_.status -ne 'Unavailable' -and $_.count -eq 0 })
foreach ($zc in $zeroCats) {
    Assert-True ($zc.detail -match 'audit policy') "Int-SecEvents: zero-count category '$($zc.category)' notes audit policy ambiguity"
}

# 4. audit-persistence.ps1
$perJson = Join-Path $TmpRoot 'persistence.json'
$rPer = Invoke-AuditScript -ScriptName 'audit-persistence.ps1' -JsonOutPath $perJson
Assert-Eq $rPer.ExitCode 0 'Int-Persistence: exits 0'
Assert-True ($rPer.ElapsedMs -lt 60000) 'Int-Persistence: completes within 60s' "elapsed=$($rPer.ElapsedMs)ms"
Assert-True (Test-Path -LiteralPath $perJson) 'Int-Persistence: writes JSON output'
$jPer = [IO.File]::ReadAllText($perJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
Assert-True ($null -ne $jPer.summary.run_entries_count -and $null -ne $jPer.winlogon) 'Int-Persistence: schema fields present'
Assert-True ($jPer.summary.flagged_count -eq @($jPer.flagged).Count) 'Int-Persistence: summary.flagged_count matches flagged array'

# 5. audit-app-hygiene.ps1 (no -CheckUpdates to stay offline/fast)
$appJson = Join-Path $TmpRoot 'app_hygiene.json'
$rApp = Invoke-AuditScript -ScriptName 'audit-app-hygiene.ps1' -JsonOutPath $appJson
Assert-Eq $rApp.ExitCode 0 'Int-AppHygiene: exits 0'
Assert-True ($rApp.ElapsedMs -lt 60000) 'Int-AppHygiene: completes within 60s' "elapsed=$($rApp.ElapsedMs)ms"
Assert-True (Test-Path -LiteralPath $appJson) 'Int-AppHygiene: writes JSON output'
$jApp = [IO.File]::ReadAllText($appJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
Assert-True ($jApp.summary.installed_count -ge 0) 'Int-AppHygiene: installed_count present'
Assert-True ($jApp.outdated_status -like 'Skipped*') 'Int-AppHygiene: winget skipped without -CheckUpdates'
