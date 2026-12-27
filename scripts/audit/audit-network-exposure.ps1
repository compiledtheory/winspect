#Requires -Version 5.1
<#
.SYNOPSIS
    Opt-in, read-only network exposure & inbound firewall security audit.
.DESCRIPTION
    Inspects listening TCP ports, observable UDP endpoints, owning process/PID,
    executable path, Windows service ownership, binding scope (Localhost vs.
    LAN-Bound vs. All-Interfaces), enabled inbound Allow firewall rules,
    port-to-service hints, and potentially exposed management/unexpected listeners.

    Note: A listening port is NOT automatically externally accessible. Firewall
    rules, network interface profiles, routing, and NAT determine actual exposure.
.EXAMPLE
    .\audit-network-exposure.ps1
.EXAMPLE
    .\audit-network-exposure.ps1 -JsonOut .\network_exposure.json
#>
[CmdletBinding()]
param(
    [string]$JsonOut
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'

$knownPorts = @{
    21    = 'FTP'
    22    = 'SSH'
    23    = 'Telnet'
    25    = 'SMTP'
    53    = 'DNS'
    80    = 'HTTP'
    110   = 'POP3'
    123   = 'NTP'
    135   = 'MS-RPC'
    137   = 'NetBIOS-NS'
    138   = 'NetBIOS-DGM'
    139   = 'NetBIOS-SSN'
    143   = 'IMAP'
    443   = 'HTTPS'
    445   = 'SMB'
    1433  = 'MSSQL'
    1900  = 'SSDP/UPnP'
    2375  = 'Docker-API (Unencrypted)'
    2376  = 'Docker-API (TLS)'
    3306  = 'MySQL'
    3389  = 'RDP'
    5040  = 'Windows Delivery/CDP'
    5353  = 'mDNS'
    5355  = 'LLMNR'
    5432  = 'PostgreSQL'
    5900  = 'VNC'
    5985  = 'WinRM-HTTP'
    5986  = 'WinRM-HTTPS'
    6379  = 'Redis'
    7680  = 'Delivery Optimization'
    8080  = 'HTTP-Alt'
    8443  = 'HTTPS-Alt'
    27017 = 'MongoDB'
}

$mgmtPorts = @(21, 22, 23, 139, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 27017)

function Get-BindingScope([string]$Address) {
    if ([string]::IsNullOrWhiteSpace($Address)) { return 'Unknown' }
    $clean = $Address.Trim()
    if ($clean -eq '*') { return 'All-Interfaces' }
    if ($clean.StartsWith('[') -and $clean.EndsWith(']') -and $clean.Length -ge 2) {
        $clean = $clean.Substring(1, $clean.Length - 2)
    }
    $pctIdx = $clean.IndexOf('%')
    if ($pctIdx -ge 0) { $clean = $clean.Substring(0, $pctIdx) }
    if ([string]::IsNullOrWhiteSpace($clean)) { return 'Unknown' }
    [System.Net.IPAddress]$ip = $null
    if (-not [System.Net.IPAddress]::TryParse($clean, [ref]$ip)) {
        return 'Unknown'
    }
    if ($ip.IsIPv4MappedToIPv6) {
        $ip = $ip.MapToIPv4()
    }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return 'Localhost' }
    if ($ip.Equals([System.Net.IPAddress]::Any) -or $ip.Equals([System.Net.IPAddress]::IPv6Any)) {
        return 'All-Interfaces'
    }
    return 'LAN-Bound'
}

function ConvertFrom-NetstatOutput([string[]]$Lines) {
    $tcp = New-Object System.Collections.Generic.List[object]
    $udp = New-Object System.Collections.Generic.List[object]
    if (-not $Lines) {
        return [PSCustomObject]@{ tcp = @(); udp = @() }
    }
    foreach ($raw in $Lines) {
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $cols = $raw.Trim() -split '\s+'
        if ($cols.Count -lt 4) { continue }
        $proto = $cols[0].ToUpperInvariant()
        if ($proto -eq 'TCP' -and $cols.Count -ge 5) {
            $localEp = $cols[1]
            $foreignEp = $cols[2]
            $pidStr = $cols[4]
            if ($foreignEp -notmatch ':0$') { continue }
            $epIdx = $localEp.LastIndexOf(':')
            if ($epIdx -le 0) { continue }
            $addr = $localEp.Substring(0, $epIdx).Trim('[', ']')
            $port = 0; $procId = 0
            if (-not [int]::TryParse($localEp.Substring($epIdx + 1), [ref]$port)) { continue }
            [void][int]::TryParse($pidStr, [ref]$procId)
            [void]$tcp.Add([PSCustomObject]@{ LocalAddress = $addr; LocalPort = $port; OwningProcess = $procId })
        } elseif ($proto -eq 'UDP' -and $cols.Count -ge 4) {
            $localEp = $cols[1]
            $pidStr = $cols[3]
            $epIdx = $localEp.LastIndexOf(':')
            if ($epIdx -le 0) { continue }
            $addr = $localEp.Substring(0, $epIdx).Trim('[', ']')
            $port = 0; $procId = 0
            if (-not [int]::TryParse($localEp.Substring($epIdx + 1), [ref]$port)) { continue }
            [void][int]::TryParse($pidStr, [ref]$procId)
            [void]$udp.Add([PSCustomObject]@{ LocalAddress = $addr; LocalPort = $port; OwningProcess = $procId })
        }
    }
    return [PSCustomObject]@{ tcp = $tcp.ToArray(); udp = $udp.ToArray() }
}

# Build PID -> Process & Service maps
$procMap = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $pPath = $null
    try { $pPath = $_.Path } catch { }
    $procMap[[int]$_.Id] = @{ name = $_.Name; path = $pPath }
}

$svcMap = @{}
Get-CimInstance -ClassName Win32_Service -Filter 'State = "Running"' -ErrorAction SilentlyContinue | ForEach-Object {
    $spid = [int]$_.ProcessId
    if ($spid -gt 0) {
        if (-not $svcMap.ContainsKey($spid)) { $svcMap[$spid] = New-Object System.Collections.Generic.List[string] }
        [void]$svcMap[$spid].Add([string]$_.Name)
    }
}

# Collect active network profiles for context
$netProfiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{
        interface = [string]$_.InterfaceAlias
        category  = [string]$_.NetworkCategory
        name      = [string]$_.Name
    }
})

function ConvertTo-EndpointRecord([string]$Protocol, [string]$Address, [int]$Port, [int]$OwningProcess) {
    $pInfo = if ($procMap.ContainsKey($OwningProcess)) { $procMap[$OwningProcess] } else { @{ name = 'Unknown'; path = $null } }
    $svcs = if ($svcMap.ContainsKey($OwningProcess)) { ($svcMap[$OwningProcess] | Sort-Object -Unique) -join ', ' } else { '' }
    $scope = Get-BindingScope $Address
    $hint = if ($knownPorts.ContainsKey($Port)) { $knownPorts[$Port] } else { '' }
    $flags = New-Object System.Collections.Generic.List[string]
    if ($scope -ne 'Localhost' -and $mgmtPorts -contains $Port) { [void]$flags.Add('ExposedMgmtPort') }
    if ($Protocol -eq 'TCP') {
        $normPath = if ($pInfo.path) { ([string]$pInfo.path) -replace '/', '\' } else { '' }
        if ($scope -ne 'Localhost' -and $normPath -and $normPath -match '(?i)\\(Temp|Downloads|AppData\\Local\\Temp)(\\|$)') {
            [void]$flags.Add('SuspiciousPath')
        }
        if ($scope -ne 'Localhost' -and $pInfo.name -eq 'Unknown' -and $OwningProcess -notin @(0, 4)) {
            [void]$flags.Add('UnknownOwner')
        }
    }
    return [PSCustomObject]@{
        protocol     = $Protocol
        address      = $Address
        port         = $Port
        scope        = $scope
        service_hint = $hint
        pid          = $OwningProcess
        process      = [string]$pInfo.name
        service      = $svcs
        path         = if ($pInfo.path) { [string]$pInfo.path } else { '' }
        flags        = $flags.ToArray()
    }
}

# --- 1. Listening TCP Ports & 2. UDP Endpoints ---
$fallbackNote = $null
$hasNetTcp = $null -ne (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)
$hasNetUdp = $null -ne (Get-Command Get-NetUDPEndpoint -ErrorAction SilentlyContinue)
$netstatParsed = $null
if (-not $hasNetTcp -or -not $hasNetUdp) {
    $nsLines = @(& netstat.exe -ano 2>$null)
    $netstatParsed = ConvertFrom-NetstatOutput $nsLines
    $fallbackNote = 'Used netstat -ano structural fallback for missing NetTCPIP cmdlet(s).'
}

if ($hasNetTcp) {
    $tcpListeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort, LocalAddress |
        ForEach-Object { ConvertTo-EndpointRecord 'TCP' ([string]$_.LocalAddress) ([int]$_.LocalPort) ([int]$_.OwningProcess) })
} else {
    $tcpListeners = @($netstatParsed.tcp |
        Sort-Object LocalPort, LocalAddress |
        ForEach-Object { ConvertTo-EndpointRecord 'TCP' ([string]$_.LocalAddress) ([int]$_.LocalPort) ([int]$_.OwningProcess) })
}

if ($hasNetUdp) {
    $udpEndpoints = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
        Sort-Object LocalPort, LocalAddress |
        ForEach-Object { ConvertTo-EndpointRecord 'UDP' ([string]$_.LocalAddress) ([int]$_.LocalPort) ([int]$_.OwningProcess) })
} else {
    $udpEndpoints = @($netstatParsed.udp |
        Sort-Object LocalPort, LocalAddress |
        ForEach-Object { ConvertTo-EndpointRecord 'UDP' ([string]$_.LocalAddress) ([int]$_.LocalPort) ([int]$_.OwningProcess) })
}

# --- 3. Enabled Inbound Allow Firewall Rules ---
$fwError = $null
$fwRules = @()
$fwTruncated = $false
$fwTotal = $null
try {
    $fwAll = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)
    $fwTotal = $fwAll.Count
    $fwTruncated = ($fwTotal -gt 250)
    $fwRaw = @($fwAll | Select-Object -First 250)
    $fwSw = [System.Diagnostics.Stopwatch]::StartNew()
    $fwBudgetMs = 15000
    $fwList = New-Object System.Collections.Generic.List[object]
    foreach ($rule in $fwRaw) {
        if ($fwSw.ElapsedMilliseconds -ge $fwBudgetMs) {
            $fwTruncated = $true
            break
        }
        $pf = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
        $af = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        [void]$fwList.Add([PSCustomObject]@{
            name           = [string]$rule.DisplayName
            profile        = [string]$rule.Profile
            protocol       = if ($pf) { [string]$pf.Protocol } else { 'Any' }
            local_port     = if ($pf) { ([string]($pf.LocalPort -join ',')) } else { 'Any' }
            remote_address = if ($af) { ([string]($af.RemoteAddress -join ',')) } else { 'Any' }
        })
    }
    $fwSw.Stop()
    $fwRules = @($fwList.ToArray() | Sort-Object local_port, name)
} catch {
    $fwError = "Unavailable ($($_.Exception.Message.Trim()))"
}

$flagged = @(@($tcpListeners) + @($udpEndpoints) | Where-Object { @($_.flags).Count -gt 0 })
$nonLocalTcp = @($tcpListeners | Where-Object { $_.scope -ne 'Localhost' })

$result = [PSCustomObject]@{
    timestamp        = (Get-Date).ToString('o')
    hostname         = $env:COMPUTERNAME
    note             = 'A listening port is not automatically externally accessible. Firewall rules, network profiles, routing, and NAT affect actual exposure.'
    fallback_note    = $fallbackNote
    fw_error         = $fwError
    fw_truncated     = $fwTruncated
    fw_total         = $fwTotal
    network_profiles = $netProfiles
    summary          = [PSCustomObject]@{
        tcp_listen_count    = $tcpListeners.Count
        udp_endpoint_count  = $udpEndpoints.Count
        non_localhost_tcp   = $nonLocalTcp.Count
        flagged_count       = $flagged.Count
        inbound_allow_rules = if ($fwError) { $null } else { $fwRules.Count }
    }
    flagged_listeners = $flagged
    tcp_listeners     = $tcpListeners
    udp_endpoints     = $udpEndpoints
    inbound_fw_rules  = $fwRules
}

Write-Output '=== NETWORK EXPOSURE AUDIT (READ-ONLY) ==='
Write-Output ("Note: " + $result.note)
$fwDisplay = if ($fwError) { 'Unavailable' } elseif ($fwTruncated) { "$($fwRules.Count)/$fwTotal (truncated)" } else { "$($fwRules.Count)" }
Write-Output ("TCP Listeners: {0} ({1} non-localhost) | UDP Endpoints: {2} | Flagged: {3} | Inbound Allow Rules: {4}" -f `
    $result.summary.tcp_listen_count, $result.summary.non_localhost_tcp,
    $result.summary.udp_endpoint_count, $result.summary.flagged_count,
    $fwDisplay)

Write-Output "`n=== FLAGGED LISTENERS (MANAGEMENT / UNEXPECTED) ==="
if ($flagged.Count -gt 0) {
    $flagged | ForEach-Object {
        [PSCustomObject]@{
            Proto   = $_.protocol
            Port    = $_.port
            Hint    = $_.service_hint
            Scope   = $_.scope
            Address = $_.address
            PID     = $_.pid
            Process = $_.process
            Service = $_.service
            Flags   = ($_.flags -join ',')
        }
    } | Format-Table -AutoSize
} else {
    Write-Output 'None flagged.'
}

Write-Output '=== LISTENING TCP PORTS ==='
$tcpListeners | ForEach-Object {
    [PSCustomObject]@{
        Port    = $_.port
        Hint    = $_.service_hint
        Scope   = $_.scope
        Address = $_.address
        PID     = $_.pid
        Process = $_.process
        Service = $_.service
    }
} | Format-Table -AutoSize

if ($JsonOut) {
    $resolvedOut = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonOut)
    $parent = Split-Path -Parent $resolvedOut
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    [IO.File]::WriteAllText($resolvedOut, ($result | ConvertTo-Json -Depth 7), (New-Object Text.UTF8Encoding($false)))
    Write-Output "[OK] Network exposure JSON saved to: $resolvedOut"
}

Write-Output '=== NETWORK_EXPOSURE_AUDIT_DONE ==='
