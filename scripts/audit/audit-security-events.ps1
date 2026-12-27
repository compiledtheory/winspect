#Requires -Version 5.1
<#
.SYNOPSIS
    Opt-in, time-bounded, read-only event-based Windows security monitoring audit.
.DESCRIPTION
    Inspects Security, Windows Defender Operational, and Windows Firewall logs over
    a bounded window (-DaysBack, default 30) for:
    - Failed logons (4625)
    - Successful remote logons (4624, LogonType 3 or 10)
    - Account lockouts (4740)
    - New local account creation (4720)
    - Special privilege assignments (4672)
    - Defender detections (1006, 1007, 1008, 1015, 1116, 1117)
    - Firewall configuration changes (2004, 2005, 2006, 2033, 2052)

    Explicitly records which event logs and exact time ranges were inspected, and
    reports Unavailable when a log is disabled or requires elevation (never false 0).
.EXAMPLE
    .\audit-security-events.ps1 -DaysBack 14
.EXAMPLE
    .\audit-security-events.ps1 -DaysBack 30 -JsonOut .\security_events.json
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)]
    [int]$DaysBack = 30,
    [ValidateRange(10, 200)]
    [int]$MaxPerCategory = 25,
    [string]$JsonOut
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
. (Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) 'lib') 'common.ps1')

$endTime   = Get-Date
$startTime = $endTime.AddDays(-$DaysBack)
$inspectedLogs = New-Object System.Collections.Generic.List[object]
$categories    = New-Object System.Collections.Generic.List[object]
$recentEvents  = New-Object System.Collections.Generic.List[object]

function Get-LogEventResult {
    param(
        [string]$LogName,
        [int[]]$Ids,
        [string]$FilterXPath,
        [int]$MaxEvents = 200
    )
    $meta = [PSCustomObject]@{
        log_name    = $LogName
        start_time  = $startTime.ToString('yyyy-MM-dd HH:mm')
        end_time    = $endTime.ToString('yyyy-MM-dd HH:mm')
        status      = 'Inspected'
        events_read = 0
        capped      = $false
        error       = ''
    }
    $logInfo = Get-WinEvent -ListLog $LogName -ErrorAction SilentlyContinue
    if ($logInfo -and -not $logInfo.IsEnabled) {
        $meta.status = 'Unavailable'
        $meta.error  = 'Event log is disabled'
        [void]$inspectedLogs.Add($meta)
        return [PSCustomObject]@{ ok = $false; events = @(); capped = $false; error = $meta.error }
    }
    try {
        if ($FilterXPath) {
            $evts = @(Get-WinEvent -LogName $LogName -FilterXPath $FilterXPath -MaxEvents $MaxEvents -ErrorAction Stop)
        } else {
            $evts = @(Get-WinEvent -FilterHashtable @{
                LogName   = $LogName
                Id        = $Ids
                StartTime = $startTime
                EndTime   = $endTime
            } -MaxEvents $MaxEvents -ErrorAction Stop)
        }
        $isCapped = ($evts.Count -ge $MaxEvents)
        $meta.events_read = $evts.Count
        $meta.capped = $isCapped
        if ($isCapped) { $meta.status = 'Inspected (capped)' }
        [void]$inspectedLogs.Add($meta)
        return [PSCustomObject]@{ ok = $true; events = $evts; capped = $isCapped; error = '' }
    } catch {
        $fqid = [string]$_.FullyQualifiedErrorId
        $msg = $_.Exception.Message.Trim()
        if ($fqid -like 'NoMatchingEventsFound*' -or $msg -match 'No events were found|Nie znaleziono') {
            $meta.status = 'Inspected (0 matches)'
            [void]$inspectedLogs.Add($meta)
            return [PSCustomObject]@{ ok = $true; events = @(); capped = $false; error = '' }
        }
        $meta.status = 'Unavailable'
        $meta.error  = $msg
        [void]$inspectedLogs.Add($meta)
        return [PSCustomObject]@{ ok = $false; events = @(); capped = $false; error = $msg }
    }
}

function Get-XmlDataField($Event, [string]$FieldName) {
    try {
        $xml = [xml]$Event.ToXml()
        $node = $xml.Event.EventData.Data | Where-Object { $_.Name -eq $FieldName } | Select-Object -First 1
        if ($node) { return [string]$node.'#text' }
    } catch { }
    return ''
}

function Format-EventDetail([string]$BaseDetail, [int]$Count, [bool]$Capped) {
    $d = $BaseDetail
    if ($Capped) { $d += ' [capped at query limit]' }
    if ($Count -eq 0) { $d += ' (0 events cannot distinguish audit policy off vs none occurred)' }
    return $d
}

function Add-SecCategory([string]$Name, [string]$LogName, [string]$Status, [Nullable[int]]$Count, [string]$Detail = '') {
    [void]$categories.Add([PSCustomObject]@{
        category = $Name
        log_name = $LogName
        status   = $Status
        count    = $Count
        detail   = $Detail
    })
}

# --- 1. Security Log Events (queried per ID so high-volume 4624/4672 do not drown out 4625/4740/4720) ---
$secLog = 'Security'
$startUtc = $startTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$endUtc   = $endTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$remoteXPath = "*[System[(EventID=4624) and TimeCreated[@SystemTime>='$startUtc' and @SystemTime<='$endUtc']] and EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]"

$res4625 = Get-LogEventResult -LogName $secLog -Ids @(4625) -MaxEvents 200
$res4624 = Get-LogEventResult -LogName $secLog -FilterXPath $remoteXPath -MaxEvents 200
$res4740 = Get-LogEventResult -LogName $secLog -Ids @(4740) -MaxEvents 100
$res4720 = Get-LogEventResult -LogName $secLog -Ids @(4720) -MaxEvents 100
$res4672 = Get-LogEventResult -LogName $secLog -Ids @(4672) -MaxEvents 100

if (-not $res4625.ok) {
    Add-SecCategory 'Failed Logons (4625)' $secLog 'Unavailable' $null $res4625.error
} else {
    $c = $res4625.events.Count
    Add-SecCategory 'Failed Logons (4625)' $secLog ($(if ($c -ge 5) { 'Warn' } else { 'OK' })) $c (Format-EventDetail 'Check for brute-force or mistyped creds' $c $res4625.capped)
    foreach ($e in ($res4625.events | Select-Object -First $MaxPerCategory)) {
        [void]$recentEvents.Add([PSCustomObject]@{ time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); log = $secLog; id = 4625; type = 'Failed Logon'; detail = "User=$(Get-XmlDataField $e 'TargetUserName') IP=$(Get-XmlDataField $e 'IpAddress')" })
    }
}

if (-not $res4624.ok) {
    Add-SecCategory 'Successful Remote Logons (4624)' $secLog 'Unavailable' $null $res4624.error
} else {
    $c = $res4624.events.Count
    Add-SecCategory 'Successful Remote Logons (4624)' $secLog ($(if ($c -gt 0) { 'Info' } else { 'OK' })) $c (Format-EventDetail 'LogonType 3 (Network) or 10 (RDP)' $c $res4624.capped)
    foreach ($e in ($res4624.events | Select-Object -First $MaxPerCategory)) {
        [void]$recentEvents.Add([PSCustomObject]@{ time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); log = $secLog; id = 4624; type = 'Remote Logon'; detail = "User=$(Get-XmlDataField $e 'TargetUserName') Type=$(Get-XmlDataField $e 'LogonType') IP=$(Get-XmlDataField $e 'IpAddress')" })
    }
}

if (-not $res4740.ok) {
    Add-SecCategory 'Account Lockouts (4740)' $secLog 'Unavailable' $null $res4740.error
} else {
    $c = $res4740.events.Count
    Add-SecCategory 'Account Lockouts (4740)' $secLog ($(if ($c -gt 0) { 'Warn' } else { 'OK' })) $c (Format-EventDetail 'Locked out user accounts' $c $res4740.capped)
    foreach ($e in ($res4740.events | Select-Object -First $MaxPerCategory)) {
        [void]$recentEvents.Add([PSCustomObject]@{ time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); log = $secLog; id = 4740; type = 'Lockout'; detail = "User=$(Get-XmlDataField $e 'TargetUserName')" })
    }
}

if (-not $res4720.ok) {
    Add-SecCategory 'New Local Accounts (4720)' $secLog 'Unavailable' $null $res4720.error
} else {
    $c = $res4720.events.Count
    Add-SecCategory 'New Local Accounts (4720)' $secLog ($(if ($c -gt 0) { 'Warn' } else { 'OK' })) $c (Format-EventDetail 'Newly created local user accounts' $c $res4720.capped)
    foreach ($e in ($res4720.events | Select-Object -First $MaxPerCategory)) {
        [void]$recentEvents.Add([PSCustomObject]@{ time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); log = $secLog; id = 4720; type = 'New Account'; detail = "User=$(Get-XmlDataField $e 'TargetUserName') By=$(Get-XmlDataField $e 'SubjectUserName')" })
    }
}

if (-not $res4672.ok) {
    Add-SecCategory 'Privilege Assignments (4672)' $secLog 'Unavailable' $null $res4672.error
} else {
    $c = $res4672.events.Count
    Add-SecCategory 'Privilege Assignments (4672)' $secLog 'Info' $c (Format-EventDetail 'Special privileges assigned at logon (includes normal admin/SYSTEM)' $c $res4672.capped)
}

# --- 2. Windows Defender Detections ---
$defLog = 'Microsoft-Windows-Windows Defender/Operational'
$defRes = Get-LogEventResult -LogName $defLog -Ids @(1006, 1007, 1008, 1015, 1116, 1117) -MaxEvents 100
if (-not $defRes.ok) {
    Add-SecCategory 'Defender Detections' $defLog 'Unavailable' $null $defRes.error
} else {
    $c = $defRes.events.Count
    Add-SecCategory 'Defender Detections' $defLog ($(if ($c -gt 0) { 'Warn' } else { 'OK' })) $c (Format-EventDetail 'IDs 1006/1007/1008/1015/1116/1117' $c $defRes.capped)
    foreach ($e in ($defRes.events | Select-Object -First $MaxPerCategory)) {
        $msg = (([string]$e.Message) -replace '\s+', ' ').Trim()
        if ($msg.Length -gt 140) { $msg = $msg.Substring(0, 140) + '...' }
        [void]$recentEvents.Add([PSCustomObject]@{ time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); log = 'Defender'; id = [int]$e.Id; type = 'Detection'; detail = $msg })
    }
}

# --- 3. Firewall Configuration Changes ---
$fwLog = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
$fwRes = Get-LogEventResult -LogName $fwLog -Ids @(2004, 2005, 2006, 2033, 2052) -MaxEvents 100
if (-not $fwRes.ok) {
    Add-SecCategory 'Firewall Changes' $fwLog 'Unavailable' $null $fwRes.error
} else {
    $c = $fwRes.events.Count
    Add-SecCategory 'Firewall Changes' $fwLog ($(if ($c -gt 0) { 'Info' } else { 'OK' })) $c (Format-EventDetail 'Rule add/modify/delete events (2004-2006, 2033, 2052)' $c $fwRes.capped)
    foreach ($e in ($fwRes.events | Select-Object -First $MaxPerCategory)) {
        $msg = (([string]$e.Message) -replace '\s+', ' ').Trim()
        if ($msg.Length -gt 140) { $msg = $msg.Substring(0, 140) + '...' }
        [void]$recentEvents.Add([PSCustomObject]@{ time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); log = 'Firewall'; id = [int]$e.Id; type = 'FW Change'; detail = $msg })
    }
}

$warnCount = @($categories | Where-Object { $_.status -eq 'Warn' }).Count
$unavCount = @($categories | Where-Object { $_.status -eq 'Unavailable' }).Count

$result = [PSCustomObject]@{
    timestamp      = (Get-Date).ToString('o')
    hostname       = $env:COMPUTERNAME
    days_back      = $DaysBack
    start_time     = $startTime.ToString('yyyy-MM-dd HH:mm')
    end_time       = $endTime.ToString('yyyy-MM-dd HH:mm')
    summary        = [PSCustomObject]@{
        warn_count        = $warnCount
        unavailable_count = $unavCount
        logs_inspected    = $inspectedLogs.Count
        events_captured   = $recentEvents.Count
    }
    inspected_logs = $inspectedLogs.ToArray()
    categories     = $categories.ToArray()
    events         = @($recentEvents.ToArray() | Sort-Object time -Descending | Select-Object -First 100)
}

Write-Output '=== EVENT-BASED SECURITY MONITORING (READ-ONLY) ==='
Write-Output ("Window: {0} -> {1} ({2}d) | Warn={3} | Unavailable={4} | Events={5}" -f `
    $result.start_time, $result.end_time, $DaysBack, $warnCount, $unavCount, $recentEvents.Count)
$categories | Format-Table category, status, count, log_name -AutoSize

if ($JsonOut) {
    $resolvedOut = Write-Utf8Json -Path $JsonOut -InputObject $result -Depth 7
    Write-Output "[OK] Security events JSON saved to: $resolvedOut"
}

Write-Output '=== SECURITY_EVENTS_AUDIT_DONE ==='
