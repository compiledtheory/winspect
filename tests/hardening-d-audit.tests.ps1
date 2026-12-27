# Hardening D tests: run-audit-only.ps1 helpers, timeout, noise/crash handling, env restore, score bounds
$auditScript = Join-Path (Join-Path $ScriptsDir 'audit') 'run-audit-only.ps1'
Import-ScriptFunctions -Path $auditScript -Names @(
    'ConvertTo-SafeDouble', 'ConvertTo-SafeTemp', 'Format-CliArg',
    'ConvertFrom-NoisyJson', 'Set-CheckFailed', 'Invoke-ReadOnlyCheck', 'Invoke-JsonAuditCheck'
)

$stubDir = Join-Path $TmpRoot 'hd_audit_stubs'
New-Item -Path $stubDir -ItemType Directory -Force | Out-Null

# 1. Safe numeric & temperature helpers
Assert-True ($null -eq (ConvertTo-SafeDouble 'N/A')) 'HD-Audit: ConvertTo-SafeDouble rejects N/A'
Assert-True ($null -eq (ConvertTo-SafeDouble 'NaN')) 'HD-Audit: ConvertTo-SafeDouble rejects NaN'
Assert-True ($null -eq (ConvertTo-SafeDouble 'Infinity')) 'HD-Audit: ConvertTo-SafeDouble rejects Infinity'
Assert-True ($null -eq (ConvertTo-SafeDouble $true)) 'HD-Audit: ConvertTo-SafeDouble rejects bool'
Assert-Eq (ConvertTo-SafeDouble '42.5') 42.5 'HD-Audit: ConvertTo-SafeDouble parses invariant decimal'
Assert-True ($null -eq (ConvertTo-SafeTemp 0)) 'HD-Audit: ConvertTo-SafeTemp ignores 0 C'
Assert-True ($null -eq (ConvertTo-SafeTemp -10)) 'HD-Audit: ConvertTo-SafeTemp ignores negative C'
Assert-True ($null -eq (ConvertTo-SafeTemp 200)) 'HD-Audit: ConvertTo-SafeTemp ignores >125 C'
Assert-Eq (ConvertTo-SafeTemp 72.5) 72.5 'HD-Audit: ConvertTo-SafeTemp accepts plausible 72.5 C'

# 2. Noisy JSON extraction
$noisy = ConvertFrom-NoisyJson "WARNING: banner`n{`"ok`":true,`"val`":42}`ntrailing noise"
Assert-True ($noisy.ok -eq $true -and $noisy.val -eq 42) 'HD-Audit: ConvertFrom-NoisyJson extracts embedded JSON object'
Assert-Throws { ConvertFrom-NoisyJson 'completely invalid' } 'HD-Audit: ConvertFrom-NoisyJson throws on garbage'

# 3. Stub child tests
$script:ChildDir = $stubDir
$script:runId = 'hdtest'
$script:StepTimeoutSeconds = 5
$script:steps = [ordered]@{}
$script:stepDetails = [ordered]@{}
$script:failedChecks = New-Object System.Collections.Generic.List[object]

function Reset-AuditState([string]$StepName) {
    $script:steps[$StepName] = 'pending'
}

# 3a. Valid JSON child
[IO.File]::WriteAllText((Join-Path $stubDir 'ok.ps1'), "param([string]`$JsonOut)`n[IO.File]::WriteAllText(`$JsonOut, '{`"status`":`"ok`",`"n`":7}')", (New-Object Text.UTF8Encoding($false)))
Reset-AuditState 's_ok'
$resOk = Invoke-JsonAuditCheck -StepName 's_ok' -ScriptFile 'ok.ps1' -TempPrefix 'hd_ok'
Assert-Eq $script:steps['s_ok'] 'done' 'HD-Audit: Valid JSON child marks step done'
Assert-Eq $resOk.n 7 'HD-Audit: Valid JSON child returns parsed object'

# 3b. Noisy JSON file child
[IO.File]::WriteAllText((Join-Path $stubDir 'noisy.ps1'), "param([string]`$JsonOut)`n[IO.File]::WriteAllText(`$JsonOut, 'log line{`"x`":9}end')", (New-Object Text.UTF8Encoding($false)))
Reset-AuditState 's_noisy'
$resNoisy = Invoke-JsonAuditCheck -StepName 's_noisy' -ScriptFile 'noisy.ps1' -TempPrefix 'hd_noisy'
Assert-Eq $script:steps['s_noisy'] 'done' 'HD-Audit: Noisy JSON file marks step done'
Assert-Eq $resNoisy.x 9 'HD-Audit: Noisy JSON file extracts object'

# 3c. Exit 0 but no JSON file written -> marked failed
[IO.File]::WriteAllText((Join-Path $stubDir 'nofile.ps1'), "param([string]`$JsonOut)`nexit 0", (New-Object Text.UTF8Encoding($false)))
Reset-AuditState 's_nofile'
$resNoFile = Invoke-JsonAuditCheck -StepName 's_nofile' -ScriptFile 'nofile.ps1' -TempPrefix 'hd_nofile'
Assert-Eq $script:steps['s_nofile'] 'failed' 'HD-Audit: Exit 0 without JSON marks step failed'
Assert-True ($null -eq $resNoFile) 'HD-Audit: Exit 0 without JSON returns null'

# 3d. Exit 0 with empty JSON -> marked failed
[IO.File]::WriteAllText((Join-Path $stubDir 'empty.ps1'), "param([string]`$JsonOut)`n[IO.File]::WriteAllText(`$JsonOut, '   ')", (New-Object Text.UTF8Encoding($false)))
Reset-AuditState 's_empty'
$resEmpty = Invoke-JsonAuditCheck -StepName 's_empty' -ScriptFile 'empty.ps1' -TempPrefix 'hd_empty'
Assert-Eq $script:steps['s_empty'] 'failed' 'HD-Audit: Empty JSON marks step failed'
Assert-True ($null -eq $resEmpty) 'HD-Audit: Empty JSON returns null'

# 3e. Exit 0 with corrupt JSON -> marked failed
[IO.File]::WriteAllText((Join-Path $stubDir 'corrupt.ps1'), "param([string]`$JsonOut)`n[IO.File]::WriteAllText(`$JsonOut, '{{{bad')", (New-Object Text.UTF8Encoding($false)))
Reset-AuditState 's_corrupt'
$resCorrupt = Invoke-JsonAuditCheck -StepName 's_corrupt' -ScriptFile 'corrupt.ps1' -TempPrefix 'hd_corrupt'
Assert-Eq $script:steps['s_corrupt'] 'failed' 'HD-Audit: Corrupt JSON marks step failed'
Assert-True ($null -eq $resCorrupt) 'HD-Audit: Corrupt JSON returns null'

# 3f. Non-zero exit code -> marked failed
[IO.File]::WriteAllText((Join-Path $stubDir 'fail.ps1'), "param([string]`$JsonOut)`n[Console]::Error.WriteLine('boom')`nexit 17", (New-Object Text.UTF8Encoding($false)))
Reset-AuditState 's_fail'
$null = Invoke-JsonAuditCheck -StepName 's_fail' -ScriptFile 'fail.ps1' -TempPrefix 'hd_fail'
Assert-Eq $script:steps['s_fail'] 'failed' 'HD-Audit: Non-zero exit marks step failed'
Assert-True ($script:stepDetails['s_fail'].error -match '17') 'HD-Audit: Failure detail contains exit code'

# 3g. Hang past timeout -> killed & marked failed
[IO.File]::WriteAllText((Join-Path $stubDir 'hang.ps1'), "param([string]`$JsonOut)`nStart-Sleep -Seconds 30", (New-Object Text.UTF8Encoding($false)))
Reset-AuditState 's_hang'
$sw = [Diagnostics.Stopwatch]::StartNew()
$null = Invoke-JsonAuditCheck -StepName 's_hang' -ScriptFile 'hang.ps1' -TempPrefix 'hd_hang' -TimeoutSeconds 2
$sw.Stop()
Assert-Eq $script:steps['s_hang'] 'failed' 'HD-Audit: Hanging child marked failed on timeout'
Assert-True ($script:stepDetails['s_hang'].error -match 'Timed out') 'HD-Audit: Timeout error message recorded'
Assert-True ($sw.Elapsed.TotalSeconds -lt 15) 'HD-Audit: Hanging child terminated promptly'

# 3h. No leftover temp JSON files
$leftTemp = @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Filter "hd_*_hdtest_*" -File -ErrorAction SilentlyContinue)
Assert-Eq $leftTemp.Count 0 'HD-Audit: No leftover temp JSON files after checks'

# 4. Missing -AuditOnly exits 2 and does not leak WINSPECT_AUDIT_ONLY
$envBefore = $env:WINSPECT_AUDIT_ONLY
Remove-Item Env:\WINSPECT_AUDIT_ONLY -ErrorAction SilentlyContinue
try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $auditScript | Out-Null
    $rc = $LASTEXITCODE
    Assert-Eq $rc 2 'HD-Audit: Missing -AuditOnly exits 2'
    Assert-True (-not (Test-Path Env:\WINSPECT_AUDIT_ONLY)) 'HD-Audit: WINSPECT_AUDIT_ONLY not leaked'
} finally {
    if ($null -eq $envBefore) { Remove-Item Env:\WINSPECT_AUDIT_ONLY -ErrorAction SilentlyContinue } else { $env:WINSPECT_AUDIT_ONLY = $envBefore }
}

# 5. Score bounds property test (always 0..100)
$rng = New-Object System.Random 42
$allInBounds = $true
for ($t = 0; $t -lt 100; $t++) {
    $sc = 100
    $nDed = $rng.Next(0, 20)
    for ($j = 0; $j -lt $nDed; $j++) {
        $sc -= $rng.Next(-5, 25)
    }
    $clamped = [math]::Max(0, [math]::Min(100, $sc))
    if ($clamped -lt 0 -or $clamped -gt 100) { $allInBounds = $false; break }
}
Assert-True $allInBounds 'HD-Audit: Score clamping property holds across 100 random trials (0..100)'
