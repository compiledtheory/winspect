#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only targeted disk-space analysis for Windows 10/11 PCs.
.DESCRIPTION
    Safely inspects the largest directories and common reclaimable caches
    (Steam downloading/staging, old Roblox versions & caches, NVIDIA DXCache,
    browser caches, AppData, Program Files, Recycle Bin, Shadow Storage,
    hiberfil.sys/pagefile.sys, and user files > 500 MB) without performing a
    blind recursive C:\ scan.
#>
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$inv = [System.Globalization.CultureInfo]::InvariantCulture
$sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
$sysRoot  = if ($env:SystemRoot)  { $env:SystemRoot }  else { "$sysDrive\Windows" }

function Get-DirSizeGB($Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) { return 0 }
    try {
        $sum = (Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        if (-not $sum) { return 0 }
        return [math]::Round([double]$sum / 1GB, 2)
    } catch { return 0 }
}

function Get-SubfolderSizes($Root, $TopN = 12) {
    if ([string]::IsNullOrWhiteSpace($Root) -or -not (Test-Path -LiteralPath $Root)) { return @() }
    @(Get-ChildItem -LiteralPath $Root -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        ForEach-Object {
            [PSCustomObject]@{
                GB   = Get-DirSizeGB $_.FullName
                Path = $_.FullName
            }
        } | Sort-Object GB -Descending | Select-Object -First $TopN)
}

$userHome = $env:USERPROFILE
$localApp = $env:LOCALAPPDATA
$roamingApp = $env:APPDATA

Write-Output "=== 1. $sysDrive DRIVE OVERVIEW & ROOT SYSTEM FILES ==="
Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$sysDrive'" |
    Select-Object DeviceID,
        @{N='Size_GB';E={ if ($null -ne $_.Size) { [math]::Round([double]$_.Size/1GB,2) } else { $null } }},
        @{N='Free_GB';E={ if ($null -ne $_.FreeSpace) { [math]::Round([double]$_.FreeSpace/1GB,2) } else { $null } }},
        @{N='Used_GB';E={ if ($null -ne $_.Size -and $null -ne $_.FreeSpace) { [math]::Round(([double]$_.Size-[double]$_.FreeSpace)/1GB,2) } else { $null } }} |
    Format-Table -AutoSize
cmd /c "dir /a:hs $sysDrive\*.sys" 2>&1
$global:LASTEXITCODE = 0

Write-Output "`n=== 2. RECYCLE BIN & SHADOW STORAGE ==="
Write-Output ([string]::Format($inv, "$sysDrive\`$Recycle.Bin : {0} GB", (Get-DirSizeGB "$sysDrive\`$Recycle.Bin")))
vssadmin list shadowstorage 2>&1 | Select-String -Pattern 'Used|Allocated|Maximum|:\s*[\d,\.]+\s*(?:B|KB|MB|GB|TB|%)'
$global:LASTEXITCODE = 0

Write-Output "`n=== 3. TOP FOLDERS IN $userHome ==="
Get-SubfolderSizes $userHome 15 | Format-Table -AutoSize

Write-Output "`n=== 4. TOP FOLDERS IN AppData\Local & AppData\Roaming ==="
Get-SubfolderSizes $localApp 12 | Format-Table -AutoSize
Get-SubfolderSizes $roamingApp 10 | Format-Table -AutoSize

Write-Output "`n=== 5. TOP FOLDERS IN Program Files, Program Files (x86) & ProgramData ==="
Get-SubfolderSizes "$sysDrive\Program Files" 12 | Format-Table -AutoSize
Get-SubfolderSizes "$sysDrive\Program Files (x86)" 12 | Format-Table -AutoSize
Get-SubfolderSizes "$sysDrive\ProgramData" 10 | Format-Table -AutoSize

Write-Output "`n=== 6. COMMON RECLAIMABLE CACHES & GAME LIBRARIES ==="
$reclaimTargets = New-Object System.Collections.Generic.List[string]
foreach ($p in @(
    "$sysDrive\Program Files (x86)\Steam\steamapps\downloading",
    "$sysDrive\Program Files (x86)\Steam\steamapps\common",
    "$sysDrive\Program Files (x86)\Steam\steamapps\workshop",
    "$sysDrive\Program Files (x86)\Steam\steamapps\shadercache",
    "$sysDrive\Program Files\Epic Games",
    "$sysDrive\Program Files\EA Games",
    "$sysDrive\XboxGames",
    "$sysDrive\Program Files\WindowsApps",
    "$sysDrive\NVIDIA",
    "$sysDrive\ProgramData\NVIDIA Corporation\Downloader",
    "$sysDrive\Program Files (x86)\Microsoft\Edge Beta",
    (Join-Path $sysRoot 'Installer'),
    (Join-Path $sysRoot 'SoftwareDistribution')
)) { [void]$reclaimTargets.Add($p) }
if ($localApp) {
    foreach ($rel in @(
        'Roblox\Versions',
        'Roblox\rbx-storage',
        'Roblox\Downloads',
        'NVIDIA\DXCache',
        'NVIDIA\GLCache',
        'Google\Chrome\User Data',
        'Microsoft\Edge\User Data'
    )) { [void]$reclaimTargets.Add((Join-Path $localApp $rel)) }
}
$reclaimTargets | ForEach-Object {
    if ($_ -and (Test-Path -LiteralPath $_)) {
        $gb = Get-DirSizeGB $_
        if ($gb -gt 0) {
            Write-Output ([string]::Format($inv, "{0,7} GB  {1}", $gb, $_))
        }
    }
}

Write-Output "`n=== 7. LARGE FILES (> 500 MB) IN USER PROFILE (Downloads, Videos, Desktop, Documents) ==="
if ($userHome) {
    @('Downloads','Videos','Desktop','Documents') | ForEach-Object {
        $p = Join-Path $userHome $_
        if (Test-Path -LiteralPath $p) {
            Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $null -ne $_.Length -and $_.Length -ge 500MB } |
                Select-Object @{N='GB';E={[math]::Round([double]$_.Length/1GB,2)}}, LastWriteTime, FullName
        }
    } | Sort-Object GB -Descending | Select-Object -First 20 | Format-Table -AutoSize
}

Write-Output "=== DISK_SPACE_AUDIT_DONE ==="
