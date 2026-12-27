# Hardening D tests: generate-report.ps1 (fuzz, XSS, tag balance, culture, read-only fallback)
$reportScript = Join-Path (Join-Path $ScriptsDir 'report') 'generate-report.ps1'
$rpDir = Join-Path $TmpRoot 'hd report space'
New-Item -Path $rpDir -ItemType Directory -Force | Out-Null

function Test-HtmlTagBalance([string]$Html, [string]$Tag) {
    $openCount  = ([regex]::Matches($Html, "<$Tag(?:\s|>|/)", [Text.RegularExpressions.RegexOptions]::IgnoreCase)).Count
    $closeCount = ([regex]::Matches($Html, "</$Tag\s*>", [Text.RegularExpressions.RegexOptions]::IgnoreCase)).Count
    return [PSCustomObject]@{ Open = $openCount; Close = $closeCount; Balanced = ($openCount -eq $closeCount) }
}

function Test-CssWidthsClamped([string]$Html) {
    $matches = [regex]::Matches($Html, 'style="[^"]*(?:width|height):([^;"%]+)%')
    foreach ($m in $matches) {
        $valStr = $m.Groups[1].Value.Trim()
        $d = 0.0
        if (-not [double]::TryParse($valStr, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) {
            return $false
        }
        if ($d -lt 0 -or $d -gt 100) {
            return $false
        }
    }
    return $true
}

# 1. Minimal empty payload {}
$minAp = Join-Path $rpDir 'min_ap.json'
$minOut = Join-Path $rpDir 'min_report.html'
[IO.File]::WriteAllText($minAp, '{}', (New-Object Text.UTF8Encoding($false)))
$null = & $reportScript -AuditOnly -AuditPayloadPath $minAp -OutPath $minOut
$minHtml = [IO.File]::ReadAllText($minOut, [Text.Encoding]::UTF8)
Assert-True ($minHtml -match 'id="tab-overview"' -and $minHtml -match 'id="tab-perf"' -and $minHtml -match 'id="tab-findings"') 'HD-Report: Minimal {} renders core tabs'
foreach ($tag in @('div','section','details','table')) {
    $b = Test-HtmlTagBalance $minHtml $tag
    Assert-True $b.Balanced "HD-Report: Minimal {} balanced <$tag> ($($b.Open)/$($b.Close))"
}

# 2. Hostile / fuzz payload: strings for numbers, NaN, huge values, empty hm, XSS corpus, 100k string
$xss1 = '<script>alert(1)</script>'
$xss2 = '</script><img src=x onerror=alert(2)>"''`'
$rtl  = "Safe`u{202E}evil"
$bigStr = 'A' * 10000
$fuzzAp = [ordered]@{
    hostname            = "FUZZ$xss1"
    os_version          = "Win11 $xss2"
    run_id              = 'fuzz1'
    timestamp           = "not-a-date$xss1"
    health_score        = 'NaN'
    free_ram_mb         = 'N/A'
    total_ram_gb        = 'Infinity'
    c_free_gb           = -5
    c_free_pct          = 999
    findings            = @(
        [ordered]@{ category = "Cat$xss1"; severity = 'high'; title = "Title $xss2"; evidence = $bigStr; recommendation = "$rtl $xss1"; temporal = 'current' }
        [ordered]@{ category = 'Empty'; severity = $null; title = $null; evidence = $null; recommendation = $null; temporal = $null }
    )
    coverage            = @([ordered]@{ check = "Chk$xss1"; status = 'Warning'; detail = $xss2 })
    score_deductions    = @([ordered]@{ category = 'C'; reason = $xss1; severity = 'low'; temporal = 'current'; points = 'bad' })
    bottlenecks         = @($xss1)
    warnings            = @($xss2)
    failed_checks       = @()
    unavailable_metrics = @($xss1)
    steps               = [ordered]@{ audit_system = 'done' }
    health_metrics      = [ordered]@{
        timestamp   = "badts$xss1"
        memory      = [ordered]@{ commit_pct = 250; committed_mb = 'N/A'; commit_limit_mb = 'bad'; available_mb = $xss1; total_ram_mb = 'bad'; pages_per_sec = 'NaN'; memory_compression_mb = 'Infinity' }
        idle_cpu    = [ordered]@{ avg_cpu_pct = "$xss1"; peak_cpu_pct = -10; window_seconds = 30; samples = @('bad', 10, 150, 'NaN') }
        reliability = [ordered]@{ days_back = 30; application_crashes = 'many'; application_hangs = 'none'; windows_crashes = 'x'; unexpected_shutdowns = -2; hardware_errors_whea = 'err'; critical_sys_events = 0 }
        battery     = [ordered]@{ present = $true; charge_pct = 180; status = $xss1; on_ac_power = $true; full_charge_mwh = $xss1 }
        thermals    = [ordered]@{ available = $true; cpu_temp_c = $xss1; gpu_temp_c = 77; gpu_util_pct = $xss2; cpu_source = $xss1; gpu_source = $xss2; gpu_name = $xss1 }
        boot        = [ordered]@{ latest_boot_s = $xss1; main_path_s = 'bad'; post_boot_s = $null; history = @([ordered]@{ timestamp = $xss1; boot_s = 'bad' }) }
    }
    storage_diag        = [ordered]@{ summary = [ordered]@{ disk_count = 1; volume_count = 1; ntfs_event_count = 'bad'; storage_event_count = 'x'; total_events = 0 }; volumes = @([ordered]@{ drive = 'C:'; free_pct = 'bad' }) }
    network_diag        = [ordered]@{ diagnosis = [ordered]@{ status = 'Healthy'; detail = $xss1 }; gateway_ping = [ordered]@{ target = '1.1.1.1'; avg_ms = $xss1; loss_pct = 0 }; external_ping = [ordered]@{ target = '8.8.8.8'; avg_ms = 20; loss_pct = 0 }; dns_avg_ms = 12; adapters = @(); dns_tests = @(); tcp_states = @(); proxy = [ordered]@{ enabled = $false }; anomalies = @() }
    security_config     = [ordered]@{ summary = [ordered]@{ total_checks = 1; ok_count = 1; warn_count = 'bad'; info_count = 0; unavailable_count = 0 }; checks = @() }
    network_exposure    = [ordered]@{ summary = [ordered]@{ flagged_count = 'bad'; tcp_listen_count = 0; non_localhost_tcp = 0; udp_endpoint_count = 0; inbound_allow_rules = 0 } }
    persistence         = [ordered]@{ summary = [ordered]@{ flagged_count = 'bad'; run_entries_count = 1; startup_files_count = 'bad'; scheduled_tasks = 0; auto_services = 'x'; wmi_subscriptions = 0; signatures_checked = 0; winlogon_anomalies = 0 }; winlogon = [ordered]@{ shell = $xss1; userinit = $xss2; anomalies = @() } }
    app_hygiene         = [ordered]@{ summary = [ordered]@{ installed_count = 0; risk_count = 'bad'; remote_access = 0; pup_count = 'bad'; unsigned_sensitive = 0; extensions_count = 0 } }
    security_events     = [ordered]@{ summary = [ordered]@{ logs_inspected = 0; warn_count = 'bad'; unavailable_count = 'bad'; events_captured = 0 } }
}
$fuzzHist = [ordered]@{
    hostname  = 'FUZZ'
    snapshots = @(
        [ordered]@{ snapshot_id = 's1'; run_id = 'r1'; kind = 'audit-only'; timestamp = "bad1$xss1"; machine_id = [ordered]@{ hostname = 'FUZZ'; bios_uuid = $null }; metrics = [ordered]@{ health_score = 50; whea_errors = 1 } }
        [ordered]@{ snapshot_id = 's2'; run_id = 'r2'; kind = 'audit-only'; timestamp = '2026-12-26T10:00:00Z'; machine_id = [ordered]@{ hostname = 'FUZZ'; bios_uuid = $null }; metrics = [ordered]@{ health_score = 60; whea_errors = 3 }; state = [ordered]@{ startup_items = @($xss1); auto_services = @(); error_devices = @() } }
    )
}
$fuzzApPath   = Join-Path $rpDir 'fuzz_ap.json'
$fuzzHistPath = Join-Path $rpDir 'fuzz_hist.json'
$fuzzOut      = Join-Path $rpDir 'fuzz_report.html'
[IO.File]::WriteAllText($fuzzApPath,   ($fuzzAp   | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText($fuzzHistPath, ($fuzzHist | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))

$null = & $reportScript -AuditOnly -AuditPayloadPath $fuzzApPath -HistoryPath $fuzzHistPath -OutPath $fuzzOut
$fuzzHtml = [IO.File]::ReadAllText($fuzzOut, [Text.Encoding]::UTF8)

Assert-True ($fuzzHtml -notmatch '<script') 'HD-Report: Zero raw <script tags in fuzzed XSS report'
Assert-True ($fuzzHtml -notmatch '<img\s+src=x') 'HD-Report: Zero raw <img onerror tags in fuzzed XSS report'
Assert-True (Test-CssWidthsClamped $fuzzHtml) 'HD-Report: All CSS width/height % values numeric and clamped 0..100'
Assert-True ($fuzzHtml -match 'id="tab-sysnet"' -and $fuzzHtml -match 'id="tab-security"' -and $fuzzHtml -match 'id="tab-compare"') 'HD-Report: All 6 consolidated tabs rendered'
foreach ($tag in @('div','section','details','table')) {
    $b = Test-HtmlTagBalance $fuzzHtml $tag
    Assert-True $b.Balanced "HD-Report: Fuzz report balanced <$tag> ($($b.Open)/$($b.Close))"
}

# 3. pl-PL vs InvariantCulture produces identical CSS widths and invariant dates
$prevCulture = [Threading.Thread]::CurrentThread.CurrentCulture
try {
    $culApPath = Join-Path $rpDir 'cul_ap.json'
    $culAp = [ordered]@{
        hostname = 'CULPC'; os_version = 'Win11'; run_id = 'c1'; timestamp = '2026-12-26T14:35:00Z'
        health_score = 72; free_ram_mb = 4096; total_ram_gb = 8.5; c_free_gb = 45.7; c_free_pct = 12.3
        findings = @(); coverage = @(); score_deductions = @(); bottlenecks = @(); warnings = @(); failed_checks = @(); unavailable_metrics = @()
        health_metrics = [ordered]@{
            timestamp = '2026-12-26T14:35:00Z'
            memory = [ordered]@{ commit_pct = 63.4; committed_mb = 5100; commit_limit_mb = 8040; available_mb = 4096; total_ram_mb = 8192 }
            idle_cpu = [ordered]@{ avg_cpu_pct = 11.2; peak_cpu_pct = 24.5; window_seconds = 30; samples = @(10.5, 11.2, 12.8) }
            reliability = [ordered]@{ days_back = 30; application_crashes = 1 }
            battery = [ordered]@{ present = $true; charge_pct = 78.5; status = 'OK' }
        }
    }
    [IO.File]::WriteAllText($culApPath, ($culAp | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))

    [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
    $invOut = Join-Path $rpDir 'inv_report.html'
    $null = & $reportScript -AuditOnly -AuditPayloadPath $culApPath -OutPath $invOut
    $invHtml = [IO.File]::ReadAllText($invOut, [Text.Encoding]::UTF8)

    [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('pl-PL')
    $plOut = Join-Path $rpDir 'pl_report.html'
    $null = & $reportScript -AuditOnly -AuditPayloadPath $culApPath -OutPath $plOut
    $plHtml = [IO.File]::ReadAllText($plOut, [Text.Encoding]::UTF8)

    Assert-True ($plHtml -match 'width:63\.4%') 'HD-Report: pl-PL CSS width uses invariant decimal dot'
    Assert-True ($plHtml -match '2026-12-26') 'HD-Report: pl-PL date uses invariant format'
    Assert-True ($plHtml -notmatch 'width:\d+,\d+%') 'HD-Report: pl-PL has no decimal comma in CSS widths'
    Assert-True (Test-CssWidthsClamped $plHtml) 'HD-Report: pl-PL CSS widths clamped 0..100'
    Assert-True ($invHtml -match '87\.7%' -and $plHtml -match '87\.7%') 'HD-Report: Disk used % matches across invariant and pl-PL'
} finally {
    [Threading.Thread]::CurrentThread.CurrentCulture = $prevCulture
}

# 4. Read-only target -OutPath falls back cleanly to temp dir
$roPath = Join-Path $rpDir 'readonly_report.html'
[IO.File]::WriteAllText($roPath, 'locked', (New-Object Text.UTF8Encoding($false)))
$roItem = Get-Item -LiteralPath $roPath
$roItem.IsReadOnly = $true
try {
    $roOut = & $reportScript -AuditOnly -AuditPayloadPath $minAp -OutPath $roPath 3>$null | Out-String
    Assert-True ($roOut -match 'REPORT_GENERATED:\s*(.+)') 'HD-Report: Read-only OutPath falls back to temp file'
    $fbPath = ($Matches[1]).Trim()
    Assert-True ($fbPath -ne $roPath -and (Test-Path -LiteralPath $fbPath)) 'HD-Report: Fallback report file created'
    if ($fbPath -and $fbPath -ne $roPath -and (Test-Path -LiteralPath $fbPath)) {
        Remove-Item -LiteralPath $fbPath -Force -ErrorAction SilentlyContinue
    }
} finally {
    $roItem.IsReadOnly = $false
}
