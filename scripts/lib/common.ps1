#Requires -Version 5.1
<#
.SYNOPSIS
    Shared helper functions for winspect PowerShell scripts (pure ASCII, PS 5.1 safe).
#>

function Resolve-FsPath {
    param([string]$Path)
    if (-not $Path) { return $Path }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Read-JsonFile {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    return ($raw | ConvertFrom-Json)
}

function Write-Utf8Json {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()]$InputObject,
        [int]$Depth = 7
    )
    $resolved = Resolve-FsPath $Path
    $parent = Split-Path -Parent $resolved
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $json = ConvertTo-Json -InputObject $InputObject -Depth $Depth -ErrorAction Stop
    [System.IO.File]::WriteAllText($resolved, [string]$json, (New-Object System.Text.UTF8Encoding($false)))
    return $resolved
}

function Write-AtomicJson {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()]$InputObject,
        [int]$Depth = 8
    )
    $resolved = Resolve-FsPath $Path
    $parent = Split-Path -Parent $resolved
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $tmp = "$resolved.tmp.$PID"
    $bak = "$resolved.bak"
    try {
        $json = ConvertTo-Json -InputObject $InputObject -Depth $Depth -ErrorAction Stop
        [System.IO.File]::WriteAllText($tmp, [string]$json, (New-Object System.Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $resolved) {
            [System.IO.File]::Replace($tmp, $resolved, $bak, $true)
            if (Test-Path -LiteralPath $bak) {
                Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue
            }
        } else {
            [System.IO.File]::Move($tmp, $resolved)
        }
    } catch {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    return $resolved
}

function Test-AuditOnlyMode {
    param([string]$Value = $env:WINSPECT_AUDIT_ONLY)
    if ($null -eq $Value) { return $false }
    $norm = $Value.Trim().ToLowerInvariant()
    if ($norm -eq '') { return $false }
    if ($norm -in @('0', 'false', 'no', 'off')) { return $false }
    return $true
}

function Assert-NotAuditOnly {
    param([string]$Action = 'this action')
    if (Test-AuditOnlyMode) {
        throw "Blocked by WINSPECT_AUDIT_ONLY guard: $Action is not permitted in audit-only mode."
    }
}

function Import-SectionJson {
    param(
        [string]$Path,
        $FallbackObj,
        [string]$FallbackProp,
        [string]$Label = 'JSON'
    )
    if ($Path) {
        $resolved = Resolve-FsPath $Path
        if (-not (Test-Path -LiteralPath $resolved)) {
            throw "$Label not found: $resolved"
        }
        return Read-JsonFile -Path $resolved
    }
    if ($FallbackObj -and $FallbackProp) {
        $prop = $FallbackObj.PSObject.Properties[$FallbackProp]
        if ($prop -and $null -ne $prop.Value) { return $prop.Value }
    }
    return $null
}

function Get-LocalMachineIdentity {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
    $sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    $uuid = $null
    if ($cs -and $cs.UUID) {
        $rawUuid = ([string]$cs.UUID).Trim()
        $stripped = ($rawUuid -replace '[-\s{}]', '').ToUpperInvariant()
        if ($stripped -and $stripped -notmatch '^(0+|F+)$') {
            $uuid = $rawUuid
        }
    }
    return [PSCustomObject]@{
        hostname  = $env:COMPUTERNAME
        bios_uuid = $uuid
        user_sid  = [string]$sid
    }
}

function Get-ChromiumBrowserPaths {
    $localApp = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
    $roamingApp = if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) { $env:APPDATA } else { [Environment]::GetFolderPath('ApplicationData') }
    $paths = @()
    if (-not [string]::IsNullOrWhiteSpace($localApp)) {
        $paths += @(
            [PSCustomObject]@{ Name = 'Chrome';  Root = (Join-Path $localApp 'Google\Chrome\User Data') }
            [PSCustomObject]@{ Name = 'Edge';    Root = (Join-Path $localApp 'Microsoft\Edge\User Data') }
            [PSCustomObject]@{ Name = 'Brave';   Root = (Join-Path $localApp 'BraveSoftware\Brave-Browser\User Data') }
            [PSCustomObject]@{ Name = 'Vivaldi'; Root = (Join-Path $localApp 'Vivaldi\User Data') }
        )
    }
    if (-not [string]::IsNullOrWhiteSpace($roamingApp)) {
        $paths += @(
            [PSCustomObject]@{ Name = 'Opera';   Root = (Join-Path $roamingApp 'Opera Software\Opera Stable') }
            [PSCustomObject]@{ Name = 'OperaGX'; Root = (Join-Path $roamingApp 'Opera Software\Opera GX Stable') }
        )
    }
    return $paths
}

function Get-RunKeyLocations {
    param([switch]$IncludeRunOnce)
    $locs = @(
        [PSCustomObject]@{ Label = 'HKCU\Run';   Hive = 'HKCU';   Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' }
        [PSCustomObject]@{ Label = 'HKLM\Run';   Hive = 'HKLM';   Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' }
        [PSCustomObject]@{ Label = 'HKLM32\Run'; Hive = 'HKLM32'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' }
    )
    if ($IncludeRunOnce) {
        $locs += @(
            [PSCustomObject]@{ Label = 'HKCU\RunOnce';   Hive = 'HKCU';   Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' }
            [PSCustomObject]@{ Label = 'HKLM\RunOnce';   Hive = 'HKLM';   Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' }
            [PSCustomObject]@{ Label = 'HKLM32\RunOnce'; Hive = 'HKLM32'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce' }
        )
    }
    return $locs
}
