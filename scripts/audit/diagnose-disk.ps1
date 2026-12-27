#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only 100% disk usage, pagefile, Defender, and SMART diagnostic.
.DESCRIPTION
    Uses locale-independent WMI/CIM performance classes so it works reliably
    on both English and non-English Windows installations.
#>
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'

Write-Output "=== 1. TOP 15 PROCESSES BY LIVE DISK IO ==="
Get-CimInstance Win32_PerfFormattedData_PerfProc_Process |
    Where-Object { $_.Name -notin @('_Total','Idle') -and ($_.IODataBytesPersec -gt 0 -or $_.IODataOperationsPersec -gt 0) } |
    Sort-Object IODataBytesPersec -Descending |
    Select-Object -First 15 Name, IDProcess,
        @{N='Read_KB_s';E={[math]::Round([double]$_.IOReadBytesPersec/1KB,1)}},
        @{N='Write_KB_s';E={[math]::Round([double]$_.IOWriteBytesPersec/1KB,1)}},
        IODataOperationsPersec |
    Format-Table -AutoSize | Out-String -Width 200

Write-Output "=== 2. KEY DISK-HEAVY WINDOWS SERVICES ==="
Get-Service -Name SysMain,WSearch,wuauserv,TrustedInstaller,DoSvc,DiagTrack,WinDefend,ClickToRunSvc,BITS |
    Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String -Width 200

Write-Output "=== 3. PAGEFILE & MEMORY PRESSURE ==="
$os = Get-CimInstance Win32_OperatingSystem
$freeRamMb = if ($os -and $null -ne $os.FreePhysicalMemory) { [math]::Round([double]$os.FreePhysicalMemory/1KB, 0) } else { 'N/A' }
Write-Output ("FreeRAM_MB: {0}" -f $freeRamMb)
Get-CimInstance Win32_PageFileUsage | Select-Object Name, AllocatedBaseSize, CurrentUsage, PeakUsage |
    Format-Table -AutoSize | Out-String -Width 200

Write-Output "=== 4. WINDOWS DEFENDER STATUS ==="
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    Get-MpComputerStatus | Select-Object QuickScanStartTime, FullScanStartTime, AntivirusSignatureLastUpdated, RealTimeProtectionEnabled |
        Format-Table -AutoSize | Out-String -Width 200
} else {
    Write-Output "(Get-MpComputerStatus unavailable - older Windows or Defender absent)"
}
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    Get-MpPreference | Select-Object ScanAvgCPULoadFactor, ScanOnlyIfIdleEnabled, DisableCatchupQuickScan, DisableCatchupFullScan |
        Format-Table -AutoSize | Out-String -Width 200
} else {
    Write-Output "(Get-MpPreference unavailable - older Windows or Defender absent)"
}

Write-Output "=== 5. SMART / STORAGE RELIABILITY & RECENT DISK ERRORS ==="
if ((Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) -and (Get-Command Get-StorageReliabilityCounter -ErrorAction SilentlyContinue)) {
    Get-PhysicalDisk | Get-StorageReliabilityCounter |
        Select-Object ReadErrorsTotal, ReadErrorsUncorrected, WriteErrorsTotal, Wear, Temperature, PowerOnHours |
        Format-Table -AutoSize | Out-String -Width 200
} else {
    Write-Output "(Get-PhysicalDisk / Get-StorageReliabilityCounter unavailable on this Windows version)"
}
$diskEvents = @()
try {
    $diskEvents = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName=@('disk','storahci','atapi','Ntfs'); Level=1,2,3} -MaxEvents 10 -ErrorAction Stop)
} catch {}
if ($diskEvents.Count -gt 0) {
    $diskEvents | Select-Object TimeCreated, ProviderName, Id, Message | Format-Table -Wrap -AutoSize | Out-String -Width 200
} else {
    Write-Output "(No disk/storahci/atapi/Ntfs warnings or errors found in System Event Log)"
}

Write-Output "=== DISK_DIAG_DONE ==="
