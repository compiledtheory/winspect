#Requires -Version 5.1
<#
.SYNOPSIS
    Creates, lists, inspects, verifies, resumes, and atomically updates winspect run manifests.
.DESCRIPTION
    Persists per-machine debloat run state in runs/<target>_<run_id>.json with:
    - Per-operation states (pending, in_progress, done, failed, skipped, interrupted) + step_details
    - Atomic JSON writes (temp file + atomic replace) so crashes/reboots never corrupt state
    - Interrupted-operation detection on resume (flags stale in_progress steps)
    - Idempotent step updates
    - Approved-plan SHA-256 integrity validation (detects edits to plan file or switches after approval)
    - Machine-identity guard (hostname + BIOS UUID) to prevent resuming against the wrong PC
.EXAMPLE
    .\manage-manifest.ps1 -Action list
.EXAMPLE
    .\manage-manifest.ps1 -Action new -Mode local -Target $env:COMPUTERNAME
.EXAMPLE
    .\manage-manifest.ps1 -Action resume -ManifestPath .\runs\LAPTOP_20261225.json
.EXAMPLE
    .\manage-manifest.ps1 -Action verify -ManifestPath .\runs\LAPTOP_20261225.json -MachineUuid "<uuid>"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('list','new','show','update','verify','resume')]
    [string]$Action,

    [ValidateSet('local','remote')]
    [string]$Mode = 'local',

    [string]$Target = $env:COMPUTERNAME,
    [string]$Hostname,
    [string]$MachineUuid,
    [string]$UserSid,
    [string]$RunsDir,
    [string]$ManifestPath,
    [string]$Step,
    [ValidateSet('pending','in_progress','done','failed','skipped','interrupted')]
    [string]$StepStatus = 'done',
    [string]$ErrorMessage,
    [ValidateSet('in_progress','completed','failed')]
    [string]$RunStatus,
    [string]$Note,
    [switch]$ApprovePlan,
    [string[]]$PlanSwitches,
    [string[]]$PlanTargets,
    [string[]]$PlanKeep,
    [Nullable[int]]$BeforeFreeRamMb,
    [Nullable[double]]$BeforeCFreeGb,
    [Nullable[int]]$BeforeHealthScore,
    [Nullable[int]]$AfterFreeRamMb,
    [Nullable[double]]$AfterCFreeGb,
    [Nullable[int]]$AfterHealthScore
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if (-not $RunsDir) {
    $RunsDir = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'runs'
}

function Resolve-FsPath([string]$Path) {
    if (-not $Path) { return $Path }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Format-InvariantTime([datetime]$Dt, [string]$Format) {
    return $Dt.ToString($Format, [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-FileLockName([string]$Path) {
    $norm = (Resolve-FsPath $Path).ToLowerInvariant()
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($norm)
        $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant().Substring(0, 24)
        return "Local\WinspectManifest_$hash"
    } finally {
        $sha.Dispose()
    }
}

function Invoke-WithFileLock([string]$Path, [scriptblock]$Body, [int]$TimeoutMs = 15000) {
    $name = Get-FileLockName $Path
    $mutex = New-Object System.Threading.Mutex($false, $name)
    $acquired = $false
    try {
        try {
            $acquired = $mutex.WaitOne($TimeoutMs)
        } catch [System.Threading.AbandonedMutexException] {
            $acquired = $true
        }
        if (-not $acquired) {
            throw "MANIFEST_LOCK_TIMEOUT: Could not acquire lock for '$Path' within ${TimeoutMs}ms."
        }
        & $Body
    } finally {
        if ($acquired) {
            try { $mutex.ReleaseMutex() } catch {}
        }
        $mutex.Dispose()
    }
}

function Read-Manifest([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) {
        throw "Manifest not found: $Path"
    }
    try {
        $raw = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
    } catch {
        throw "MANIFEST_CORRUPT: Failed to read manifest '$Path': $($_.Exception.Message)"
    }
    if ($raw -and $raw[0] -eq [char]0xFEFF) {
        $raw = $raw.Substring(1)
    }
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "MANIFEST_CORRUPT: Manifest file '$Path' is empty."
    }
    try {
        $obj = $raw | ConvertFrom-Json
    } catch {
        throw "MANIFEST_CORRUPT: Invalid JSON in '$Path': $($_.Exception.Message)"
    }
    if ($null -eq $obj -or $obj -is [string] -or $obj -is [array] -or -not $obj.PSObject.Properties) {
        throw "MANIFEST_CORRUPT: Manifest '$Path' does not contain a JSON object."
    }
    return $obj
}

function Get-OrCreateProperty($Obj, [string]$Name, $DefaultValue) {
    if (-not $Obj.PSObject.Properties[$Name] -or $null -eq $Obj.$Name) {
        if ($Obj.PSObject.Properties[$Name]) {
            $Obj.$Name = $DefaultValue
        } else {
            $Obj | Add-Member -NotePropertyName $Name -NotePropertyValue $DefaultValue
        }
    }
    return $Obj.$Name
}

function Add-ManifestNote($Manifest, [string]$Text, [int]$MaxNotes = 200) {
    $existing = @()
    if ($Manifest.PSObject.Properties['notes'] -and $null -ne $Manifest.notes) {
        $existing = @($Manifest.notes | Where-Object { $null -ne $_ })
    }
    $stamp = Format-InvariantTime (Get-Date) 'HH:mm:ss'
    $all = @($existing + "[$stamp] $Text")
    if ($all.Count -gt $MaxNotes) {
        $all = @($all[($all.Count - $MaxNotes)..($all.Count - 1)])
    }
    if ($Manifest.PSObject.Properties['notes']) {
        $Manifest.notes = $all
    } else {
        $Manifest | Add-Member -NotePropertyName 'notes' -NotePropertyValue $all
    }
}

$RunsDir = Resolve-FsPath $RunsDir
if ($ManifestPath) {
    $ManifestPath = Resolve-FsPath $ManifestPath
}
if (-not (Test-Path -LiteralPath $RunsDir)) {
    New-Item -Path $RunsDir -ItemType Directory -Force | Out-Null
}

function Get-LocalMachineIdentity {
    $uuid = $null
    try { $uuid = (Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID } catch {}
    $sid = $null
    try { $sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value } catch {}
    return [ordered]@{
        hostname  = $env:COMPUTERNAME
        bios_uuid = $uuid
        user_sid  = $sid
    }
}

function Write-ManifestAtomic($Obj, $Path) {
    $resolved = Resolve-FsPath $Path
    $parent = Split-Path -Parent $resolved
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -Path $parent -ItemType Directory -Force | Out-Null
    }
    $json = $Obj | ConvertTo-Json -Depth 6
    $guid = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $tmp  = "$resolved.tmp.$PID.$guid"
    $bak  = "$resolved.bak.$guid"
    try {
        [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
        $replaced = $false
        $lastErr = $null
        for ($i = 0; $i -lt 5; $i++) {
            try {
                if (Test-Path -LiteralPath $resolved) {
                    [IO.File]::Replace($tmp, $resolved, $bak, $true)
                    if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue }
                } else {
                    [IO.File]::Move($tmp, $resolved)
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
            throw "Failed to atomically replace manifest '$resolved'."
        }
    } catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Get-PlanSha256($Manifest) {
    $plan = $Manifest.plan
    $planContent = ''
    if ($plan -and $plan.plan_file) {
        $resolvedPlan = Resolve-FsPath ([string]$plan.plan_file)
        if (Test-Path -LiteralPath $resolvedPlan) {
            $planContent = [IO.File]::ReadAllText($resolvedPlan, [Text.Encoding]::UTF8)
        }
    }
    $switches = if ($plan -and $null -ne $plan.switches) { @($plan.switches | Where-Object { $null -ne $_ }) } else { @() }
    $targets  = if ($plan -and $null -ne $plan.targets)  { @($plan.targets  | Where-Object { $null -ne $_ }) } else { @() }
    $keep     = if ($plan -and $null -ne $plan.keep)     { @($plan.keep     | Where-Object { $null -ne $_ }) } else { @() }
    $canonical = [ordered]@{
        switches = $switches
        targets  = $targets
        keep     = $keep
        content  = $planContent
    } | ConvertTo-Json -Depth 4 -Compress
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($canonical)
        $hash  = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Assert-MachineMatch($Manifest) {
    if (-not $Manifest.machine_id) { return }
    $expectedHost = $Manifest.machine_id.hostname
    $expectedUuid = $Manifest.machine_id.bios_uuid

    $actualHost = $Hostname
    $actualUuid = $MachineUuid
    if ($Manifest.mode -eq 'local' -and -not $actualHost -and -not $actualUuid) {
        $loc = Get-LocalMachineIdentity
        $actualHost = $loc.hostname
        $actualUuid = $loc.bios_uuid
    }

    if ($expectedUuid -and $actualUuid -and ($expectedUuid -ine $actualUuid)) {
        throw "MACHINE_MISMATCH: Manifest belongs to UUID '$expectedUuid' ($expectedHost), but current target reports UUID '$actualUuid' ($actualHost). Refusing to resume against the wrong machine."
    }
    if ($expectedHost -and $actualHost -and ($expectedHost -ine $actualHost)) {
        throw "MACHINE_MISMATCH: Manifest belongs to host '$expectedHost', but current target reports host '$actualHost'. Refusing to resume against the wrong machine."
    }
}

function Assert-PlanIntegrity($Manifest) {
    if (-not $Manifest.PSObject.Properties['plan'] -or $null -eq $Manifest.plan) { return }
    if (-not $Manifest.plan.approved) { return }
    if (-not $Manifest.plan.PSObject.Properties['plan_sha256'] -or [string]::IsNullOrWhiteSpace([string]$Manifest.plan.plan_sha256)) {
        throw "PLAN_INTEGRITY_FAILED: Approved plan is missing plan_sha256 hash. Re-review and re-approve the plan before continuing."
    }
    $currentHash = Get-PlanSha256 $Manifest
    if ($currentHash -ine $Manifest.plan.plan_sha256) {
        throw "PLAN_INTEGRITY_FAILED: Approved plan hash mismatch (expected $($Manifest.plan.plan_sha256), got $currentHash). Re-review and re-approve the plan before continuing."
    }
}

function Initialize-StepDetail($Manifest, $StepName) {
    if (-not $Manifest.PSObject.Properties['step_details']) {
        $Manifest | Add-Member -NotePropertyName 'step_details' -NotePropertyValue ([PSCustomObject]@{})
    }
    if (-not $Manifest.step_details.PSObject.Properties[$StepName]) {
        $Manifest.step_details | Add-Member -NotePropertyName $StepName -NotePropertyValue ([PSCustomObject]@{
            status      = 'pending'
            attempts    = 0
            started_at  = $null
            finished_at = $null
            error       = $null
        })
    }
    return $Manifest.step_details.$StepName
}

switch ($Action) {
    'list' {
        $files = @(Get-ChildItem -Path $RunsDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        if (-not $files -or $files.Count -eq 0) {
            Write-Output "No existing run manifests found in $RunsDir."
            break
        }
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($f in $files) {
            try {
                $m = Read-Manifest $f.FullName
                if (-not $m.PSObject.Properties['run_id'] -or -not $m.PSObject.Properties['steps'] -or $null -eq $m.steps) {
                    continue
                }
                $done = @($m.steps.PSObject.Properties | Where-Object { $_.Value -eq 'done' }).Count
                $total = @($m.steps.PSObject.Properties).Count
                $interrupted = @($m.steps.PSObject.Properties | Where-Object { $_.Value -in @('in_progress','interrupted','failed') }).Count
                [void]$rows.Add([PSCustomObject]@{
                    RunId       = $m.run_id
                    Mode        = $m.mode
                    Target      = $m.target
                    Host        = if ($m.machine_id) { $m.machine_id.hostname } else { '' }
                    Status      = $m.status
                    Progress    = "$done/$total"
                    Alerts      = $interrupted
                    Updated     = $m.updated_at
                    File        = $f.FullName
                })
            } catch {
                Write-Warning "Skipping unreadable manifest '$($f.FullName)': $($_.Exception.Message)"
            }
        }
        if ($rows.Count -eq 0) {
            Write-Output "No existing run manifests found in $RunsDir."
            break
        }
        $rows | Format-Table -AutoSize | Out-String -Width 280
    }

    'new' {
        $baseRunId = Format-InvariantTime (Get-Date) 'yyyyMMdd_HHmmss'
        $safeTarget = ($Target -replace '[^a-zA-Z0-9._-]', '_')
        $runId = $baseRunId
        $path = Join-Path $RunsDir "${safeTarget}_${runId}.json"
        $suffix = 2
        while (Test-Path -LiteralPath $path) {
            $runId = "${baseRunId}_${suffix}"
            $path = Join-Path $RunsDir "${safeTarget}_${runId}.json"
            $suffix++
        }
        $now = (Get-Date).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        $sshState = if ($Mode -eq 'local') { 'skipped' } else { 'pending' }

        $machId = if ($Mode -eq 'local') {
            Get-LocalMachineIdentity
        } else {
            [ordered]@{
                hostname  = $Hostname
                bios_uuid = $MachineUuid
                user_sid  = $UserSid
            }
        }

        $manifest = [ordered]@{
            run_id       = $runId
            mode         = $Mode
            target       = $Target
            machine_id   = $machId
            status       = 'in_progress'
            created_at   = $now
            updated_at   = $now
            plan         = [ordered]@{
                approved    = $false
                plan_file   = (Join-Path $RunsDir "${safeTarget}_${runId}_plan.md")
                plan_sha256 = $null
                switches    = @()
                targets     = @()
                keep        = @()
            }
            steps        = [ordered]@{
                openssh_setup         = $sshState
                audit_system          = 'pending'
                audit_extended        = 'pending'
                audit_disk_space      = 'pending'
                audit_drivers         = 'pending'
                diagnose_disk         = 'pending'
                create_plan           = 'pending'
                backup_state          = 'pending'
                backup_browsers       = 'pending'
                cleanup_tier1_pups    = 'pending'
                cleanup_tier2_oem     = 'pending'
                cleanup_tier3_uwp     = 'pending'
                throttle_defender_hdd = 'pending'
                verify_health         = 'pending'
            }
            step_details = [ordered]@{}
            metrics      = [ordered]@{
                before = [ordered]@{ free_ram_mb = $null; c_free_gb = $null; health_score = $null; boot_time_s = $null }
                after  = [ordered]@{ free_ram_mb = $null; c_free_gb = $null; health_score = $null; boot_time_s = $null }
            }
            notes        = @()
        }

        Write-ManifestAtomic $manifest $path
        Write-Output "CREATED_MANIFEST: $path"
    }

    'show' {
        $null = Read-Manifest $ManifestPath
        Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8
    }

    'verify' {
        $m = Read-Manifest $ManifestPath
        Assert-MachineMatch $m
        Assert-PlanIntegrity $m
        $steps = Get-OrCreateProperty $m 'steps' ([PSCustomObject]@{})
        $plan = Get-OrCreateProperty $m 'plan' ([PSCustomObject]@{ approved = $false })
        $stale = @($steps.PSObject.Properties | Where-Object { $_.Value -eq 'in_progress' } | Select-Object -ExpandProperty Name)
        $failed = @($steps.PSObject.Properties | Where-Object { $_.Value -eq 'failed' } | Select-Object -ExpandProperty Name)
        Write-Output ("VERIFY_OK: {0} | Approved={1} | InProgress={2} | Failed={3}" -f $ManifestPath, $plan.approved, ($stale -join ','), ($failed -join ','))
    }

    'resume' {
        if (-not $ManifestPath -or -not (Test-Path -LiteralPath $ManifestPath)) {
            throw "Manifest not found: $ManifestPath"
        }
        Invoke-WithFileLock -Path $ManifestPath -Body {
            $m = Read-Manifest $ManifestPath
            Assert-MachineMatch $m
            Assert-PlanIntegrity $m

            $steps = Get-OrCreateProperty $m 'steps' ([PSCustomObject]@{})
            $plan = Get-OrCreateProperty $m 'plan' ([PSCustomObject]@{ approved = $false })
            $now = (Get-Date).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
            $interrupted = New-Object System.Collections.Generic.List[string]
            foreach ($prop in $steps.PSObject.Properties) {
                if ($prop.Value -eq 'in_progress') {
                    $prop.Value = 'interrupted'
                    $det = Initialize-StepDetail $m $prop.Name
                    $det.status = 'interrupted'
                    $det.error  = 'Detected in_progress across session/reboot boundary'
                    [void]$interrupted.Add($prop.Name)
                }
            }
            if ($interrupted.Count -gt 0) {
                Add-ManifestNote $m "Interrupted step(s) detected on resume: $($interrupted -join ', ')"
                $m.updated_at = $now
                Write-ManifestAtomic $m $ManifestPath
            }
            $pending = @($steps.PSObject.Properties | Where-Object { $_.Value -in @('interrupted','failed','pending') } | Select-Object -ExpandProperty Name)
            $hostName = if ($m.PSObject.Properties['machine_id'] -and $m.machine_id) { $m.machine_id.hostname } else { '' }
            Write-Output ("RESUME_READY: {0} | Host={1} | PlanApproved={2}" -f $ManifestPath, $hostName, $plan.approved)
            if ($interrupted.Count -gt 0) { Write-Output ("INTERRUPTED_STEPS: {0}" -f ($interrupted -join ', ')) }
            Write-Output ("REMAINING_STEPS: {0}" -f ($pending -join ', '))
        }
    }

    'update' {
        if (-not $ManifestPath -or -not (Test-Path -LiteralPath $ManifestPath)) {
            throw "Manifest not found: $ManifestPath"
        }
        Invoke-WithFileLock -Path $ManifestPath -Body {
            $m = Read-Manifest $ManifestPath
            Assert-MachineMatch $m
            if (-not $ApprovePlan) { Assert-PlanIntegrity $m }

            $steps = Get-OrCreateProperty $m 'steps' ([PSCustomObject]@{})
            $plan = Get-OrCreateProperty $m 'plan' ([PSCustomObject]@{
                approved    = $false
                plan_file   = $null
                plan_sha256 = $null
                switches    = @()
                targets     = @()
                keep        = @()
            })
            $metrics = Get-OrCreateProperty $m 'metrics' ([PSCustomObject]@{})
            $mBefore = Get-OrCreateProperty $metrics 'before' ([PSCustomObject]@{ free_ram_mb = $null; c_free_gb = $null; health_score = $null; boot_time_s = $null })
            $mAfter  = Get-OrCreateProperty $metrics 'after'  ([PSCustomObject]@{ free_ram_mb = $null; c_free_gb = $null; health_score = $null; boot_time_s = $null })

            $now = (Get-Date).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)

            # Record machine_id if discovered during audit (e.g., Remote Mode after Step 2)
            if ($Hostname -or $MachineUuid -or $UserSid) {
                $mid = Get-OrCreateProperty $m 'machine_id' ([PSCustomObject]@{ hostname=$null; bios_uuid=$null; user_sid=$null })
                if ($Hostname -and -not $mid.hostname) { Get-OrCreateProperty $mid 'hostname' $Hostname | Out-Null; $mid.hostname = $Hostname }
                if ($MachineUuid -and -not $mid.bios_uuid) { Get-OrCreateProperty $mid 'bios_uuid' $MachineUuid | Out-Null; $mid.bios_uuid = $MachineUuid }
                if ($UserSid -and -not $mid.user_sid) { Get-OrCreateProperty $mid 'user_sid' $UserSid | Out-Null; $mid.user_sid = $UserSid }
            }

            if ($Step) {
                $prevState = if ($steps.PSObject.Properties[$Step]) { $steps.$Step } else { $null }
                # Idempotency guard: re-marking an already-done step as done preserves original completion timestamp
                if ($prevState -eq 'done' -and $StepStatus -eq 'done') {
                    Write-Output "IDEMPOTENT_SKIP: $Step is already done."
                } else {
                    if ($null -eq $steps.PSObject.Properties[$Step]) {
                        $steps | Add-Member -NotePropertyName $Step -NotePropertyValue $StepStatus
                    } else {
                        $steps.$Step = $StepStatus
                    }
                    $det = Initialize-StepDetail $m $Step
                    $det.status = $StepStatus
                    if ($StepStatus -eq 'in_progress') {
                        $det.attempts = [int]$det.attempts + 1
                        $det.started_at = $now
                        $det.error = $null
                    } elseif ($StepStatus -in @('done','failed','skipped','interrupted')) {
                        $det.finished_at = $now
                        if ($ErrorMessage) { $det.error = $ErrorMessage }
                    }
                }
            }
            if ($PlanSwitches -or $PlanTargets -or $PlanKeep) {
                if ($plan.approved -and -not $ApprovePlan) {
                    throw "PLAN_APPROVAL_INVALIDATED: Modifying plan switches/targets/keep on an approved plan requires re-approval (pass -ApprovePlan)."
                }
                if ($PlanSwitches) { Get-OrCreateProperty $plan 'switches' @() | Out-Null; $plan.switches = @($PlanSwitches) }
                if ($PlanTargets)  { Get-OrCreateProperty $plan 'targets' @()  | Out-Null; $plan.targets  = @($PlanTargets) }
                if ($PlanKeep)     { Get-OrCreateProperty $plan 'keep' @()     | Out-Null; $plan.keep     = @($PlanKeep) }
            }
            if ($null -ne $BeforeFreeRamMb)   { Get-OrCreateProperty $mBefore 'free_ram_mb' $null | Out-Null; $mBefore.free_ram_mb  = $BeforeFreeRamMb }
            if ($null -ne $BeforeCFreeGb)     { Get-OrCreateProperty $mBefore 'c_free_gb' $null | Out-Null; $mBefore.c_free_gb    = $BeforeCFreeGb }
            if ($null -ne $BeforeHealthScore) { Get-OrCreateProperty $mBefore 'health_score' $null | Out-Null; $mBefore.health_score = $BeforeHealthScore }
            if ($null -ne $AfterFreeRamMb)    { Get-OrCreateProperty $mAfter 'free_ram_mb' $null | Out-Null; $mAfter.free_ram_mb   = $AfterFreeRamMb }
            if ($null -ne $AfterCFreeGb)      { Get-OrCreateProperty $mAfter 'c_free_gb' $null | Out-Null; $mAfter.c_free_gb     = $AfterCFreeGb }
            if ($null -ne $AfterHealthScore)  { Get-OrCreateProperty $mAfter 'health_score' $null | Out-Null; $mAfter.health_score  = $AfterHealthScore }
            if ($RunStatus) {
                if ($RunStatus -eq 'completed') {
                    $blocking = @($steps.PSObject.Properties | Where-Object { $_.Value -in @('failed','interrupted','in_progress') } | ForEach-Object { "$($_.Name)=$($_.Value)" })
                    if ($blocking.Count -gt 0) {
                        throw "COMPLETION_GATE_FAILED: Cannot mark manifest completed with unresolved step(s): $($blocking -join ', ')"
                    }
                }
                if ($m.PSObject.Properties['status']) {
                    $m.status = $RunStatus
                } else {
                    $m | Add-Member -NotePropertyName 'status' -NotePropertyValue $RunStatus
                }
            }
            if ($ApprovePlan) {
                if ($plan.PSObject.Properties['approved']) {
                    $plan.approved = $true
                } else {
                    $plan | Add-Member -NotePropertyName 'approved' -NotePropertyValue $true
                }
                $hash = Get-PlanSha256 $m
                if (-not $plan.PSObject.Properties['plan_sha256']) {
                    $plan | Add-Member -NotePropertyName 'plan_sha256' -NotePropertyValue $hash
                } else {
                    $plan.plan_sha256 = $hash
                }
            }
            if ($Note) { Add-ManifestNote $m $Note }
            if ($m.PSObject.Properties['updated_at']) {
                $m.updated_at = $now
            } else {
                $m | Add-Member -NotePropertyName 'updated_at' -NotePropertyValue $now
            }
            Write-ManifestAtomic $m $ManifestPath
            Write-Output "UPDATED_MANIFEST: $ManifestPath ($Step=$StepStatus)"
        }
    }
}
