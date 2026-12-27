# Hardening D tests: manage-manifest.ps1
$manifestScript = Join-Path (Join-Path $ScriptsDir 'report') 'manage-manifest.ps1'
$mdDir = Join-Path $TmpRoot 'hd_manifest'
New-Item -Path $mdDir -ItemType Directory -Force | Out-Null

function Get-CreatedPath($Output) {
    return (($Output | Where-Object { $_ -match '^CREATED_MANIFEST:' }) -replace '^CREATED_MANIFEST:\s*', '').Trim()
}

# 1. Same-second run IDs produce unique files and never overwrite
$m1 = Get-CreatedPath (& $manifestScript -Action new -Mode local -Target 'DUPPC' -RunsDir $mdDir)
$m2 = Get-CreatedPath (& $manifestScript -Action new -Mode local -Target 'DUPPC' -RunsDir $mdDir)
Assert-True ($m1 -and $m2 -and $m1 -ne $m2) 'HD-Manifest: Same-second new creates unique filenames'
Assert-True ((Test-Path -LiteralPath $m1) -and (Test-Path -LiteralPath $m2)) 'HD-Manifest: Both manifests exist on disk'

# 2. Plan approval + SHA-256 tamper detection (plan file edit, switches edit, hash deletion)
$mObj = Get-Content -LiteralPath $m1 -Raw -Encoding UTF8 | ConvertFrom-Json
$planFile = $mObj.plan.plan_file
[IO.File]::WriteAllText($planFile, "# Plan v1`n- clean temp", (New-Object Text.UTF8Encoding($false)))
$null = & $manifestScript -Action update -ManifestPath $m1 -PlanSwitches @('-CleanTemp') -PlanTargets @('Temp') -PlanKeep @('Docs') -ApprovePlan
$verifyOk = & $manifestScript -Action verify -ManifestPath $m1
Assert-True ($verifyOk -match 'VERIFY_OK:') 'HD-Manifest: Verify succeeds for intact approved plan'

# Edit switches without re-approval -> throws PLAN_APPROVAL_INVALIDATED
Assert-Throws {
    & $manifestScript -Action update -ManifestPath $m1 -PlanSwitches @('-CleanTemp', '-RemoveUwp')
} 'HD-Manifest: Modifying approved switches throws' 'PLAN_APPROVAL_INVALIDATED'

# Tamper plan file on disk -> throws PLAN_INTEGRITY_FAILED
[IO.File]::WriteAllText($planFile, "# Plan TAMPERED", (New-Object Text.UTF8Encoding($false)))
Assert-Throws {
    & $manifestScript -Action verify -ManifestPath $m1
} 'HD-Manifest: Plan file tamper detected by SHA-256' 'PLAN_INTEGRITY_FAILED'

# Restore plan file, delete plan_sha256 -> throws PLAN_INTEGRITY_FAILED
[IO.File]::WriteAllText($planFile, "# Plan v1`n- clean temp", (New-Object Text.UTF8Encoding($false)))
$mTamper = Get-Content -LiteralPath $m1 -Raw -Encoding UTF8 | ConvertFrom-Json
$mTamper.plan.plan_sha256 = $null
[IO.File]::WriteAllText($m1, ($mTamper | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
Assert-Throws {
    & $manifestScript -Action verify -ManifestPath $m1
} 'HD-Manifest: Deleted plan_sha256 on approved plan throws' 'PLAN_INTEGRITY_FAILED'

# 3. Machine mismatch guard (UUID & hostname)
$mRemote = Get-CreatedPath (& $manifestScript -Action new -Mode remote -Target 'REMPC' -Hostname 'HOST-A' -MachineUuid 'UUID-AAA' -RunsDir $mdDir)
Assert-Throws {
    & $manifestScript -Action verify -ManifestPath $mRemote -Hostname 'HOST-A' -MachineUuid 'UUID-BBB'
} 'HD-Manifest: UUID mismatch rejected' 'MACHINE_MISMATCH'
Assert-Throws {
    & $manifestScript -Action verify -ManifestPath $mRemote -Hostname 'HOST-B' -MachineUuid 'UUID-AAA'
} 'HD-Manifest: Hostname mismatch rejected' 'MACHINE_MISMATCH'

# 4. Corrupt, empty, BOM, and array manifest handling
$corruptFile = Join-Path $mdDir 'CORRUPT_1.json'
$emptyFile   = Join-Path $mdDir 'EMPTY_1.json'
$arrayFile   = Join-Path $mdDir 'ARRAY_1.json'
$histLike    = Join-Path $mdDir 'history_DUPPC.json'
[IO.File]::WriteAllText($corruptFile, '{bad json', (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText($emptyFile,   '   ',      (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText($arrayFile,   '[]',       (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText($histLike,    '{"hostname":"DUPPC","snapshots":[]}', (New-Object Text.UTF8Encoding($false)))

Assert-Throws { & $manifestScript -Action show -ManifestPath $corruptFile } 'HD-Manifest: Corrupt JSON throws MANIFEST_CORRUPT' 'MANIFEST_CORRUPT'
Assert-Throws { & $manifestScript -Action show -ManifestPath $emptyFile }   'HD-Manifest: Empty file throws MANIFEST_CORRUPT' 'MANIFEST_CORRUPT'
Assert-Throws { & $manifestScript -Action show -ManifestPath $arrayFile }   'HD-Manifest: Array JSON throws MANIFEST_CORRUPT' 'MANIFEST_CORRUPT'

# BOM-prefixed valid manifest reads cleanly
$bomFile = Join-Path $mdDir 'BOM_1.json'
$rawM2 = [IO.File]::ReadAllText($m2, [Text.Encoding]::UTF8)
[IO.File]::WriteAllText($bomFile, $rawM2, (New-Object Text.UTF8Encoding($true)))
$bomShown = & $manifestScript -Action show -ManifestPath $bomFile | ConvertFrom-Json
Assert-True ([bool]$bomShown.run_id) 'HD-Manifest: BOM-prefixed manifest reads cleanly'

# list skips corrupt/non-manifest files instead of crashing
$listOut = & $manifestScript -Action list -RunsDir $mdDir 3>$null | Out-String
Assert-True ($listOut -match 'DUPPC' -and $listOut -notmatch 'history_DUPPC') 'HD-Manifest: list survives corrupt files and skips history json'

# 5. Minimal manifest lacking steps/plan/metrics/notes does not null-ref on update
$minFile = Join-Path $mdDir 'MIN_1.json'
[IO.File]::WriteAllText($minFile, '{"run_id":"min1","mode":"remote","target":"MINPC"}', (New-Object Text.UTF8Encoding($false)))
$null = & $manifestScript -Action update -ManifestPath $minFile -Step 'audit_system' -StepStatus 'done' -BeforeFreeRamMb 2048 -Note 'hello'
$minAfter = Get-Content -LiteralPath $minFile -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Eq $minAfter.steps.audit_system 'done' 'HD-Manifest: update creates missing steps'
Assert-Eq $minAfter.metrics.before.free_ram_mb 2048 'HD-Manifest: update creates missing metrics.before'
Assert-True (@($minAfter.notes).Count -eq 1 -and $null -ne $minAfter.notes[0]) 'HD-Manifest: notes has no leading null'

# 6. resume detects in_progress -> interrupted
$null = & $manifestScript -Action update -ManifestPath $mRemote -Step 'audit_system' -StepStatus 'in_progress' -Hostname 'HOST-A' -MachineUuid 'UUID-AAA'
$resOut = & $manifestScript -Action resume -ManifestPath $mRemote -Hostname 'HOST-A' -MachineUuid 'UUID-AAA' | Out-String
Assert-True ($resOut -match 'INTERRUPTED_STEPS:.*audit_system') 'HD-Manifest: resume flags in_progress as interrupted'

# 7. Completion gate blocks completed when step is interrupted/failed
Assert-Throws {
    & $manifestScript -Action update -ManifestPath $mRemote -RunStatus 'completed' -Hostname 'HOST-A' -MachineUuid 'UUID-AAA'
} 'HD-Manifest: completion gate blocks unresolved interrupted step' 'COMPLETION_GATE_FAILED'

# 8. Notes cap at 200
$mCap = Get-CreatedPath (& $manifestScript -Action new -Mode remote -Target 'CAPPC' -Hostname 'CAPHOST' -MachineUuid 'UUID-CAP' -RunsDir $mdDir)
$capObj = Get-Content -LiteralPath $mCap -Raw -Encoding UTF8 | ConvertFrom-Json
$capObj.notes = @(1..205 | ForEach-Object { "old $_" })
[IO.File]::WriteAllText($mCap, ($capObj | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
$null = & $manifestScript -Action update -ManifestPath $mCap -Note 'newest' -Hostname 'CAPHOST' -MachineUuid 'UUID-CAP'
$capAfter = Get-Content -LiteralPath $mCap -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Eq @($capAfter.notes).Count 200 'HD-Manifest: notes capped at 200'
Assert-True ($capAfter.notes[-1] -match 'newest') 'HD-Manifest: notes cap keeps newest entry'

# 9. Atomic write leaves no leftover .tmp or .bak files
$leftovers = @(Get-ChildItem -LiteralPath $mdDir -File | Where-Object { $_.Name -match '\.(tmp|bak)\.' })
Assert-Eq $leftovers.Count 0 'HD-Manifest: No leftover tmp/bak files'
