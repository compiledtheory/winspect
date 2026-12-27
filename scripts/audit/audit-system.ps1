#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only Windows 10/11 system, bloatware, startup, and UWP audit.
.DESCRIPTION
    Lightweight and safe for constrained hardware (Celeron, 4 GB RAM, 5400 RPM HDD).
    Avoids Win32_Product, recursive C:\ scans, and slow winget source syncs.
#>
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$inv = [System.Globalization.CultureInfo]::InvariantCulture

Write-Output "=== SYSTEM INFO ==="
$os  = Get-CimInstance Win32_OperatingSystem
$cs  = Get-CimInstance Win32_ComputerSystem
$cpus = @(Get-CimInstance Win32_Processor)
$cpuName = if ($cpus.Count -gt 0) { (@($cpus | ForEach-Object { [string]$_.Name } | Where-Object { $_ } | Select-Object -Unique) -join ' / ') } else { 'N/A' }
$csp = Get-CimInstance Win32_ComputerSystemProduct
$sid = 'N/A'
$isAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id -and $id.User) { $sid = $id.User.Value }
    if ($id) { $isAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
} catch {}
$osCaption = if ($os -and $os.Caption) { $os.Caption } else { 'N/A' }
$osVersion = if ($os -and $os.Version) { $os.Version } else { 'N/A' }
$machineUuid = if ($csp -and $csp.UUID) { $csp.UUID } else { 'N/A' }
$totalRamGb = if ($cs -and $null -ne $cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 2) } else { 'N/A' }
$freeRamMb = if ($os -and $null -ne $os.FreePhysicalMemory) { [math]::Round([double]$os.FreePhysicalMemory / 1KB, 0) } else { 'N/A' }
Write-Output ("Host: {0} | User: {1} | OS: {2} ({3}) | Admin: {4}" -f $env:COMPUTERNAME, $env:USERNAME, $osCaption, $osVersion, $isAdmin)
Write-Output ("MachineUUID: {0} | UserSID: {1}" -f $machineUuid, $sid)
Write-Output ([string]::Format($inv, "CPU: {0} | TotalRAM_GB: {1} | FreeRAM_MB: {2}", $cpuName, $totalRamGb, $freeRamMb))

Write-Output "`n=== 1A. TOP 15 PROCESSES BY CPU ==="
Get-Process | Sort-Object CPU -Descending | Select-Object -First 15 Name, Id,
    @{N='CPU_s';E={ if ($null -ne $_.CPU) { [math]::Round([double]$_.CPU,1) } else { $null } }},
    @{N='RAM_MB';E={[math]::Round([double]$_.WorkingSet64/1MB,1)}}, Path |
    Format-Table -AutoSize | Out-String -Width 300

Write-Output "=== 1B. TOP 15 PROCESSES BY RAM ==="
Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 Name, Id,
    @{N='RAM_MB';E={[math]::Round([double]$_.WorkingSet64/1MB,1)}},
    @{N='CPU_s';E={ if ($null -ne $_.CPU) { [math]::Round([double]$_.CPU,1) } else { $null } }}, Path |
    Format-Table -AutoSize | Out-String -Width 300

Write-Output "=== 2. DISK HEALTH AND PARTITIONS ==="
if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
    Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, @{N='GB';E={[math]::Round([double]$_.Size/1GB,1)}} |
        Format-Table -AutoSize | Out-String -Width 250
} else {
    Write-Output "(Get-PhysicalDisk unavailable on this Windows version)"
}
Get-CimInstance Win32_DiskDrive | Select-Object Model, MediaType, InterfaceType, Status, @{N='GB';E={[math]::Round([double]$_.Size/1GB,1)}} |
    Format-Table -AutoSize | Out-String -Width 250
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, VolumeName,
    @{N='GB';E={ if ($null -ne $_.Size) { [math]::Round([double]$_.Size/1GB,1) } else { $null } }},
    @{N='Free_GB';E={ if ($null -ne $_.FreeSpace) { [math]::Round([double]$_.FreeSpace/1GB,1) } else { $null } }} |
    Format-Table -AutoSize | Out-String -Width 250

Write-Output "=== 3. INSTALLED PROGRAMS (REGISTRY HKLM64 + HKLM32 + HKCU) ==="
$regPaths = @(
    @{Scope='HKLM64'; Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'},
    @{Scope='HKLM32'; Path='HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'},
    @{Scope='HKCU';   Path='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'}
)
$regPaths | ForEach-Object {
    $s = $_.Scope
    Get-ItemProperty $_.Path | Where-Object { $_.DisplayName } | ForEach-Object {
        [PSCustomObject]@{
            Scope     = $s
            Name      = $_.DisplayName
            Version   = $_.DisplayVersion
            Publisher = $_.Publisher
            Date      = $_.InstallDate
        }
    }
} | Sort-Object Name, Scope | Format-Table -AutoSize | Out-String -Width 300

Write-Output "=== 4A. STARTUP COMMANDS & RUN KEYS ==="
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User |
    Format-Table -Wrap -AutoSize | Out-String -Width 300

@('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') | ForEach-Object {
    $k = $_
    if (Test-Path -LiteralPath $k) {
        $o = Get-ItemProperty -LiteralPath $k
        if ($o) {
            $o.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                "[$k] $($_.Name) = $($_.Value)"
            }
        }
    }
}

Write-Output "`n=== 4B. UWP STARTUP TASKS & BACKGROUND APPS ==="
$uwpBase = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
if (Test-Path -LiteralPath $uwpBase) {
    Get-ChildItem -LiteralPath $uwpBase | ForEach-Object {
        $pkg = $_.PSChildName
        Get-ChildItem -LiteralPath $_.PSPath | ForEach-Object {
            $p = Get-ItemProperty -LiteralPath $_.PSPath
            if ($p -and $null -ne $p.State) {
                $st = switch ($p.State) { 0 {'Disabled'} 1 {'DisabledByUser'} 2 {'Enabled'} 3 {'DisabledByPolicy'} 4 {'EnabledByPolicy'} default {$p.State} }
                [PSCustomObject]@{ Package = $pkg; Task = $_.PSChildName; State = $st }
            }
        }
    } | Sort-Object State, Package | Format-Table -AutoSize | Out-String -Width 250
}
$bg    = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'
$feeds = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Feeds'
Write-Output ("BackgroundApps.GlobalUserDisabled = {0} | Feeds.ShellFeedsTaskbarViewMode = {1}" -f $(if ($bg) { $bg.GlobalUserDisabled } else { $null }), $(if ($feeds) { $feeds.ShellFeedsTaskbarViewMode } else { $null }))

Write-Output "`n=== 5. NON-MICROSOFT SCHEDULED TASKS ==="
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
    Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft*' } |
        Select-Object TaskPath, TaskName, State, @{N='Action';E={(@($_.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '}} |
        Format-Table -Wrap -AutoSize | Out-String -Width 300
} else {
    Write-Output "(Get-ScheduledTask unavailable on this Windows version)"
}

Write-Output "=== 6. RUNNING SERVICES ==="
Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' } | Sort-Object Name |
    Select-Object Name, DisplayName, StartMode, PathName |
    Format-Table -Wrap -AutoSize | Out-String -Width 300

Write-Output "=== 7. TEMP (DEPTH 2) & STARTUP FOLDERS ==="
$suspExt = @('.exe','.bat','.cmd','.ps1','.vbs','.vbe','.js','.jse','.wsf','.hta','.msi','.scr','.pif','.com','.lnk')
@($env:TEMP, $(if ($env:LOCALAPPDATA) { "$env:LOCALAPPDATA\Temp" })) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object {
    Write-Output "--- TEMP: $_ ---"
    if (Test-Path -LiteralPath $_) {
        Get-ChildItem -LiteralPath $_ -Depth 2 -File | Where-Object { $_.Extension -in $suspExt } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 40 LastWriteTime, @{N='KB';E={[math]::Round([double]$_.Length/1KB,1)}}, FullName |
            Format-Table -AutoSize | Out-String -Width 300
    }
}
$wsh = $null
try {
    try { $wsh = New-Object -ComObject WScript.Shell } catch { $wsh = $null }
    @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object {
        Write-Output "--- STARTUP: $_ ---"
        if (Test-Path -LiteralPath $_) {
            Get-ChildItem -LiteralPath $_ -Force | ForEach-Object {
                $t = ''
                if ($wsh -and $_.Extension -ieq '.lnk') { try { $sc = $wsh.CreateShortcut($_.FullName); $t = "$($sc.TargetPath) $($sc.Arguments)".Trim() } catch {} }
                [PSCustomObject]@{ Name = $_.Name; Date = $_.LastWriteTime; Target = $t }
            } | Format-Table -Wrap -AutoSize | Out-String -Width 300
        }
    }
} finally {
    if ($wsh) {
        try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) } catch {}
    }
}

Write-Output "=== 8. REMOVABLE UWP APPS ==="
if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
    Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable } |
        Select-Object -ExpandProperty Name | Sort-Object
} else {
    Write-Output "(Get-AppxPackage unavailable on this Windows version)"
}

Write-Output "`n=== 9. LAST BOOT TIME (DIAGNOSTICS-PERFORMANCE EVENT 100) ==="
try {
    $bootEvt = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100 } -MaxEvents 1 -ErrorAction Stop
    $xml = [xml]$bootEvt.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }
    $btVal = 0.0
    if ($data.ContainsKey('BootTime') -and [double]::TryParse([string]$data['BootTime'], [System.Globalization.NumberStyles]::Float, $inv, [ref]$btVal)) {
        $totalS = [math]::Round($btVal / 1000, 1)
        $mainVal = 0.0
        $postVal = 0.0
        $mainS  = if ($data.ContainsKey('MainPathBootTime') -and [double]::TryParse([string]$data['MainPathBootTime'], [System.Globalization.NumberStyles]::Float, $inv, [ref]$mainVal)) { [math]::Round($mainVal / 1000, 1) } else { $null }
        $postS  = if ($data.ContainsKey('BootPostBootTime') -and [double]::TryParse([string]$data['BootPostBootTime'], [System.Globalization.NumberStyles]::Float, $inv, [ref]$postVal)) { [math]::Round($postVal / 1000, 1) } else { $null }
        $recStr = if ($null -ne $bootEvt.TimeCreated) { ([datetime]$bootEvt.TimeCreated).ToString('o') } else { 'N/A' }
        Write-Output ([string]::Format($inv, "BootTime_s: {0} | MainPathBootTime_s: {1} | PostBootTime_s: {2} | Recorded: {3}", $totalS, $mainS, $postS, $recStr))
    } else {
        Write-Output "(BootTime field not present in Event ID 100)"
    }
} catch {
    Write-Output "(Unavailable - requires Administrator or Diagnostics-Performance log enabled)"
}

Write-Output "`n=== AUDIT_DONE ==="
