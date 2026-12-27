# Hardening D tests: manage-history.ps1
$histScript = Join-Path (Join-Path $ScriptsDir 'report') 'manage-history.ps1'
$hdDir = Join-Path $TmpRoot 'hd_history'
New-Item -Path $hdDir -ItemType Directory -Force | Out-Null

# 1. Corrupt history recovery on add
$corruptHist = Join-Path $hdDir 'history_corrupt.json'
[IO.File]::WriteAllText($corruptHist, '{truncated json...', (New-Object Text.UTF8Encoding($false)))
$null = & $histScript -Action add -Kind 'audit-only' -RunId 'rec1' -Hostname 'HDPC' -HistoryPath $corruptHist -HealthScore 75 -Timestamp '2026-12-01T10:00:00Z' 3>$null
$corruptBackups = @(Get-ChildItem -LiteralPath $hdDir -Filter 'history_corrupt.json.corrupt.*')
Assert-True ($corruptBackups.Count -ge 1) 'HD-History: Corrupt file moved to .corrupt.* backup'
$recShow = & $histScript -Action show -HistoryPath $corruptHist | ConvertFrom-Json
Assert-Eq @($recShow).Count 1 'HD-History: Single entry show returns array of length 1'
Assert-Eq $recShow[0].metrics.health_score 75 'HD-History: Recovered history persisted new snapshot'

# 2. Empty snapshots wrapper is not treated as a snapshot entry
$emptyWrap = Join-Path $hdDir 'history_emptywrap.json'
[IO.File]::WriteAllText($emptyWrap, '{"hostname":"HDPC","snapshots":[]}', (New-Object Text.UTF8Encoding($false)))
$ewShow = & $histScript -Action show -HistoryPath $emptyWrap | ConvertFrom-Json
Assert-Eq @($ewShow).Count 0 'HD-History: Empty snapshots wrapper yields 0 entries'

# 3. BOM-prefixed empty/valid history
$bomHist = Join-Path $hdDir 'history_bom.json'
[IO.File]::WriteAllText($bomHist, '{"hostname":"HDPC","snapshots":[]}', (New-Object Text.UTF8Encoding($true)))
$null = & $histScript -Action add -Kind 'audit-only' -RunId 'bom1' -Hostname 'HDPC' -HistoryPath $bomHist -HealthScore 80 -Timestamp '2026-12-01T12:00:00Z'
$bomShow = & $histScript -Action show -HistoryPath $bomHist | ConvertFrom-Json
Assert-Eq @($bomShow).Count 1 'HD-History: BOM history recovered cleanly'

# 4. NaN / Infinity / string metrics become null and output stays valid JSON
$weirdHm = Join-Path $hdDir 'weird_hm.json'
$weirdAp = Join-Path $hdDir 'weird_ap.json'
[IO.File]::WriteAllText($weirdHm, '{"timestamp":"2026-12-02T10:00:00+02:00","memory":{"available_mb":"N/A","total_mb":"bad","commit_pct":"NaN","pages_per_sec":"Infinity","mem_comp_mb":"-Infinity"},"idle_cpu":{"avg_cpu_pct":"oops","peak_cpu_pct":12.5},"reliability":{"application_crashes":"many","unexpected_shutdowns":null,"hardware_errors_whea":0},"boot":{"latest_boot_s":"slow"}}', (New-Object Text.UTF8Encoding($false)))
$longTitle = 'T' * 1200
$manyFindings = @(1..520 | ForEach-Object { @{ category = 'Cat'; title = "$longTitle $_"; severity = 'low' } })
$apObj = @{ hostname = 'HDPC'; run_id = 'w1'; timestamp = '2026-12-02T10:00:00+02:00'; health_score = 70; findings = $manyFindings }
[IO.File]::WriteAllText($weirdAp, ($apObj | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
$weirdHist = Join-Path $hdDir 'history_weird.json'
$null = & $histScript -Action add -Kind 'audit-only' -RunId 'w1' -Label ('L' * 600) -Hostname 'HDPC' -HistoryPath $weirdHist -AuditPayloadPath $weirdAp -HealthMetricsPath $weirdHm
$wShow = & $histScript -Action show -HistoryPath $weirdHist | ConvertFrom-Json
Assert-True ($null -eq $wShow[0].metrics.commit_pct) 'HD-History: NaN commit_pct coerced to null'
Assert-True ($null -eq $wShow[0].metrics.pages_per_sec) 'HD-History: Infinity pages_per_sec coerced to null'
Assert-True ($null -eq $wShow[0].metrics.free_ram_mb) 'HD-History: String N/A free_ram_mb coerced to null'
Assert-True ($null -eq $wShow[0].metrics.idle_cpu_avg_pct) 'HD-History: Garbage string avg_cpu_pct coerced to null'
Assert-Eq $wShow[0].metrics.idle_cpu_peak_pct 12.5 'HD-History: Valid numeric peak preserved'
Assert-True ($wShow[0].label.Length -le 300) 'HD-History: Long label truncated'
Assert-True (@($wShow[0].state.findings).Count -eq 500) 'HD-History: Findings capped at 500'
Assert-True ($wShow[0].state.findings[0].title.Length -le 500) 'HD-History: Long finding title truncated'

# 5. Corrupt input files warn and continue without throwing
$badAp = Join-Path $hdDir 'bad_ap.json'
[IO.File]::WriteAllText($badAp, '{not valid', (New-Object Text.UTF8Encoding($false)))
$null = & $histScript -Action add -Kind 'audit-only' -RunId 'badin1' -Hostname 'HDPC' -HistoryPath $weirdHist -AuditPayloadPath $badAp -HealthScore 66 -Timestamp '2026-12-03T10:00:00Z' 3>$null
$wShow2 = & $histScript -Action show -HistoryPath $weirdHist | ConvertFrom-Json
Assert-Eq @($wShow2).Count 2 'HD-History: Corrupt input payload warns and continues'

# 6. Mixed timezone offset chronological sorting
$tzHist = Join-Path $hdDir 'history_tz.json'
# 10:00+02:00 = 08:00Z (earlier), 09:00Z = 09:00Z (later)
$null = & $histScript -Action add -Kind 'audit-only' -RunId 'tzLate'  -Hostname 'HDPC' -HistoryPath $tzHist -Timestamp '2026-12-01T09:00:00Z' -HealthScore 90
$null = & $histScript -Action add -Kind 'audit-only' -RunId 'tzEarly' -Hostname 'HDPC' -HistoryPath $tzHist -Timestamp '2026-12-01T10:00:00+02:00' -HealthScore 50
$tzShow = & $histScript -Action show -HistoryPath $tzHist | ConvertFrom-Json
Assert-Eq $tzShow[0].run_id 'tzEarly' 'HD-History: Mixed timezone offset sorts earliest UTC first'
Assert-Eq $tzShow[1].run_id 'tzLate'  'HD-History: Mixed timezone offset sorts latest UTC second'

# 7. MaxSnapshots cap keeps newest N
$capHist = Join-Path $hdDir 'history_cap.json'
for ($i = 1; $i -le 8; $i++) {
    $ts = "2026-12-0$i" + "T10:00:00Z"
    $null = & $histScript -Action add -Kind 'audit-only' -RunId "c$i" -Hostname 'HDPC' -HistoryPath $capHist -Timestamp $ts -HealthScore (50 + $i) -MaxSnapshots 3
}
$capShow = & $histScript -Action show -HistoryPath $capHist | ConvertFrom-Json
Assert-Eq @($capShow).Count 3 'HD-History: MaxSnapshots caps count at 3'
Assert-Eq $capShow[0].run_id 'c6' 'HD-History: Cap keeps newest snapshots (oldest kept is c6)'
Assert-Eq $capShow[2].run_id 'c8' 'HD-History: Cap keeps newest snapshot (c8)'

# 8. pl-PL culture uses invariant dot decimal in list output
$prevCulture = [Threading.Thread]::CurrentThread.CurrentCulture
try {
    [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('pl-PL')
    $plHist = Join-Path $hdDir 'history_pl.json'
    $null = & $histScript -Action add -Kind 'audit-only' -RunId 'pl1' -Hostname 'HDPC' -HistoryPath $plHist -CFreeGb 45.7 -BootTimeS 32.4 -Timestamp '2026-12-01T10:00:00Z'
    $plList = & $histScript -Action list -HistoryPath $plHist | Out-String
    Assert-True ($plList -match '45\.7GB' -and $plList -match '32\.4s') 'HD-History: pl-PL list output uses invariant dot decimal'
} finally {
    [Threading.Thread]::CurrentThread.CurrentCulture = $prevCulture
}

# 9. Concurrent writers (4 parallel processes) all succeed with mutex locking
$parHist = Join-Path $hdDir 'history_parallel.json'
$procs = @()
for ($i = 1; $i -le 4; $i++) {
    $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$histScript`" -Action add -Kind audit-only -RunId `"par$i`" -Hostname PARPC -HistoryPath `"$parHist`" -HealthScore $(60+$i) -Timestamp `"2026-12-01T10:0$i`:00Z`""
    $procs += Start-Process -FilePath 'powershell.exe' -ArgumentList $argStr -PassThru -WindowStyle Hidden
}
foreach ($p in $procs) { $null = $p.WaitForExit(30000) }
$parShow = & $histScript -Action show -HistoryPath $parHist | ConvertFrom-Json
Assert-Eq @($parShow).Count 4 'HD-History: 4 concurrent writers all persisted safely'
$leftovers = @(Get-ChildItem -LiteralPath $hdDir -File | Where-Object { $_.Name -match '\.(tmp|bak)\.' })
Assert-Eq $leftovers.Count 0 'HD-History: No leftover tmp/bak files after concurrent writes'
