#Requires -Version 5.1
<#
.SYNOPSIS
    Default, read-only network diagnostics check (local vs. DNS vs. external).
.DESCRIPTION
    Checks active network adapters, default gateway connectivity & packet loss,
    external IP connectivity & packet loss, DNS resolution & latency, TCP connection
    state inventory, WinINET proxy settings, Wi-Fi signal info (where available),
    and configuration anomalies. Produces a diagnostic summary distinguishing
    local network problems from DNS or external connectivity problems.
.EXAMPLE
    .\audit-network-diag.ps1
.EXAMPLE
    .\audit-network-diag.ps1 -JsonOut .\network_diag.json
#>
[CmdletBinding()]
param(
    [string]$JsonOut,
    [string]$ExternalHost = '1.1.1.1',
    [string[]]$DnsTestNames = @('microsoft.com', 'google.com'),
    [ValidateRange(1, 10)]
    [int]$PingCount = 4
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$inv = [System.Globalization.CultureInfo]::InvariantCulture

function Test-IcmpTarget([string]$Target, [int]$Count = 4, [int]$TimeoutMs = 1500) {
    if (-not $Target -or $Count -le 0) {
        return [PSCustomObject]@{ target = [string]$Target; sent = 0; received = 0; loss_pct = 100; avg_ms = $null; max_ms = $null; ok = $false }
    }
    $ping = $null
    $rtts = New-Object System.Collections.Generic.List[long]
    $received = 0
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $rep = $ping.Send($Target, $TimeoutMs)
                if ($rep -and $rep.Status -eq 'Success') {
                    $received++
                    [void]$rtts.Add([long]$rep.RoundtripTime)
                }
            } catch { }
        }
    } finally {
        if ($ping) { try { $ping.Dispose() } catch {} }
    }
    $lossPct = [math]::Round((($Count - $received) / [double]$Count) * 100, 1)
    $avgMs = if ($rtts.Count -gt 0) { [math]::Round(($rtts | Measure-Object -Average).Average, 1) } else { $null }
    $maxMs = if ($rtts.Count -gt 0) { [long]($rtts | Measure-Object -Maximum).Maximum } else { $null }
    return [PSCustomObject]@{
        target   = $Target
        sent     = $Count
        received = $received
        loss_pct = $lossPct
        avg_ms   = $avgMs
        max_ms   = $maxMs
        ok       = ($received -gt 0)
    }
}

# --- 1. Active Network Adapters & Configuration ---
$adaptersList = New-Object System.Collections.Generic.List[object]
$anomalies = New-Object System.Collections.Generic.List[string]
$primaryGw = $null
$fallbackGw = $null

if (Get-Command Get-NetIPConfiguration -ErrorAction SilentlyContinue) {
    $ipConfigs = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.NetAdapter -and $_.NetAdapter.Status -eq 'Up' })
    foreach ($cfg in $ipConfigs) {
        $alias = [string]$cfg.InterfaceAlias
        $desc  = [string]$cfg.InterfaceDescription
        $speed = [string]$cfg.NetAdapter.LinkSpeed
        $ipv4  = @($cfg.IPv4Address | ForEach-Object { [string]$_.IPAddress }) -join ', '
        $gwArr = @($cfg.IPv4DefaultGateway)
        $gw    = if ($gwArr.Count -gt 0 -and $gwArr[0].NextHop) { [string]$gwArr[0].NextHop } else { '' }
        $dns   = @($cfg.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses }) -join ', '
        $prof  = if ($cfg.NetProfile) { [string]$cfg.NetProfile.NetworkCategory } else { '' }

        $isVirtual = ($alias -match 'Loopback|vEthernet|VirtualBox|ZeroTier|WSL|Tailscale|WireGuard|TAP|TUN') -or ($desc -match 'Virtual|Hyper-V|ZeroTier|TAP|TUN')
        if (-not $primaryGw -and $gw -and -not $isVirtual) { $primaryGw = $gw }
        if (-not $fallbackGw -and $gw) { $fallbackGw = $gw }

        if ($ipv4 -match '169\.254\.') {
            [void]$anomalies.Add("Adapter '$alias' has APIPA address ($ipv4) - DHCP likely failed.")
        }
        if ($ipv4 -and -not $gw -and -not $isVirtual) {
            [void]$anomalies.Add("Adapter '$alias' has IPv4 ($ipv4) but no default gateway.")
        }
        if ($gw -and -not $dns -and -not $isVirtual) {
            [void]$anomalies.Add("Adapter '$alias' has gateway ($gw) but no IPv4 DNS servers configured.")
        }

        [void]$adaptersList.Add([PSCustomObject]@{
            alias       = $alias
            description = $desc
            status      = [string]$cfg.NetAdapter.Status
            link_speed  = $speed
            ipv4        = $ipv4
            gateway     = $gw
            dns         = $dns
            profile     = $prof
        })
    }
} else {
    # Fallback for older Windows (e.g., Windows 7) lacking NetTCPIP module
    $wmiConfigs = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)
    foreach ($cfg in $wmiConfigs) {
        $alias = [string]$cfg.Description
        $desc  = [string]$cfg.Description
        $ipv4  = (@($cfg.IPAddress) | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) -join ', '
        $gwArr = @($cfg.DefaultIPGateway | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
        $gw    = if ($gwArr.Count -gt 0) { [string]$gwArr[0] } else { '' }
        $dns   = (@($cfg.DNSServerSearchOrder) | Where-Object { $_ }) -join ', '

        $isVirtual = ($desc -match 'Loopback|Virtual|Hyper-V|ZeroTier|WSL|Tailscale|WireGuard|TAP|TUN')
        if (-not $primaryGw -and $gw -and -not $isVirtual) { $primaryGw = $gw }
        if (-not $fallbackGw -and $gw) { $fallbackGw = $gw }

        if ($ipv4 -match '169\.254\.') {
            [void]$anomalies.Add("Adapter '$alias' has APIPA address ($ipv4) - DHCP likely failed.")
        }
        if ($ipv4 -and -not $gw -and -not $isVirtual) {
            [void]$anomalies.Add("Adapter '$alias' has IPv4 ($ipv4) but no default gateway.")
        }
        if ($gw -and -not $dns -and -not $isVirtual) {
            [void]$anomalies.Add("Adapter '$alias' has gateway ($gw) but no IPv4 DNS servers configured.")
        }

        [void]$adaptersList.Add([PSCustomObject]@{
            alias       = $alias
            description = $desc
            status      = 'Up'
            link_speed  = ''
            ipv4        = $ipv4
            gateway     = $gw
            dns         = $dns
            profile     = ''
        })
    }
}
if (-not $primaryGw -and $fallbackGw) { $primaryGw = $fallbackGw }

# --- 2. Gateway & External Connectivity + Packet Loss ---
$gwPing  = Test-IcmpTarget -Target $primaryGw -Count $PingCount
$extPing = Test-IcmpTarget -Target $ExternalHost -Count $PingCount

if ($primaryGw -and $gwPing.loss_pct -ge 25 -and $gwPing.loss_pct -lt 100) {
    [void]$anomalies.Add([string]::Format($inv, "High gateway packet loss ({0}%) to {1}.", $gwPing.loss_pct, $primaryGw))
}
if ($extPing.loss_pct -ge 25 -and $extPing.loss_pct -lt 100) {
    [void]$anomalies.Add([string]::Format($inv, "High external packet loss ({0}%) to {1}.", $extPing.loss_pct, $ExternalHost))
}

# --- 3. DNS Resolution & Latency ---
$dnsList = New-Object System.Collections.Generic.List[object]
$dnsOkCount = 0
$hasResolveDns = [bool](Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)
foreach ($hn in $DnsTestNames) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $resolvedIp = ''
    $ok = $false
    try {
        if ($hasResolveDns) {
            $ans = @(Resolve-DnsName -Name $hn -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.IPAddress })
            $sw.Stop()
            if ($ans.Count -gt 0) {
                $ok = $true
                $dnsOkCount++
                $resolvedIp = [string]$ans[0].IPAddress
            }
        } else {
            $addrs = @([System.Net.Dns]::GetHostAddresses($hn) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
            $sw.Stop()
            if ($addrs.Count -gt 0) {
                $ok = $true
                $dnsOkCount++
                $resolvedIp = $addrs[0].IPAddressToString
            }
        }
    } catch {
        $sw.Stop()
    }
    [void]$dnsList.Add([PSCustomObject]@{
        name       = $hn
        ok         = $ok
        latency_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        ip         = $resolvedIp
    })
}
$dnsAvgMs = if ($dnsList.Count -gt 0) {
    $okTimes = @($dnsList | Where-Object { $_.ok } | ForEach-Object { $_.latency_ms })
    if ($okTimes.Count -gt 0) { [math]::Round(($okTimes | Measure-Object -Average).Average, 1) } else { $null }
} else { $null }
if ($null -ne $dnsAvgMs -and $dnsAvgMs -gt 250) {
    [void]$anomalies.Add([string]::Format($inv, "Slow DNS resolution average ({0} ms).", $dnsAvgMs))
}

# --- 4. TCP Connection Inventory (Counts by State) ---
$tcpCounts = if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Group-Object -Property State |
        Sort-Object Count -Descending |
        ForEach-Object {
            [PSCustomObject]@{ state = [string]$_.Name; count = [int]$_.Count }
        })
} else { @() }

# --- 5. Proxy Configuration (WinINET) ---
$inetPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$inet = Get-ItemProperty -LiteralPath $inetPath -ErrorAction SilentlyContinue
$proxyEnabled = ($inet -and $null -ne $inet.ProxyEnable -and ([string]$inet.ProxyEnable -eq '1'))
$proxyServer  = if ($inet -and $inet.ProxyServer) { [string]$inet.ProxyServer } else { '' }
$proxyPac     = if ($inet -and $inet.AutoConfigURL) { [string]$inet.AutoConfigURL } else { '' }
if ($proxyEnabled -or $proxyPac) {
    [void]$anomalies.Add("Proxy configured (ProxyEnable=$([int]$proxyEnabled), Server='$proxyServer', AutoConfigURL='$proxyPac').")
}
$proxyObj = [PSCustomObject]@{
    enabled         = $proxyEnabled
    server          = $proxyServer
    auto_config_url = $proxyPac
}

# --- 6. Wi-Fi Signal Information (where available) ---
$wifiObj = $null
try {
    $wlanOut = if (Get-Command netsh.exe -ErrorAction SilentlyContinue) { netsh.exe wlan show interfaces 2>$null } else { $null }
    $global:LASTEXITCODE = 0
    if ($wlanOut) {
        $text = $wlanOut -join "`n"
        # Match numeric % regardless of OS language (Signal/Sygnal)
        $sigMatch = [regex]::Match($text, ':\s*(\d{1,3})\s*%')
        if ($sigMatch.Success) {
            $sigPct = [int]$sigMatch.Groups[1].Value
            $ssidM  = [regex]::Match($text, '(?m)^\s*SSID\s*:\s*(.+)$')
            $chanM  = [regex]::Match($text, '(?m)^\s*(?:Channel|Kana.)\s*:\s*(\d+)')
            $radM   = [regex]::Match($text, '(?m)^\s*(?:Radio type|Typ radia)\s*:\s*(.+)$')
            $wifiObj = [PSCustomObject]@{
                connected  = $true
                ssid       = if ($ssidM.Success) { $ssidM.Groups[1].Value.Trim() } else { 'N/A' }
                signal_pct = $sigPct
                channel    = if ($chanM.Success) { $chanM.Groups[1].Value.Trim() } else { 'N/A' }
                radio_type = if ($radM.Success) { $radM.Groups[1].Value.Trim() } else { 'N/A' }
            }
            if ($sigPct -lt 40) {
                [void]$anomalies.Add("Weak Wi-Fi signal (${sigPct}%).")
            }
        }
    }
} catch { }

# --- 7. Diagnostic Summary (Root-Cause Classification) ---
$diagStatus = 'Healthy'
$diagDetail = 'Local gateway, external connectivity, and DNS resolution all succeeded.'
if ($adaptersList.Count -eq 0) {
    $diagStatus = 'No Active Adapter'
    $diagDetail = 'No network adapters are currently reporting an Up status.'
} elseif ($primaryGw -and -not $gwPing.ok -and -not $extPing.ok) {
    $diagStatus = 'Local Network Issue'
    $diagDetail = "Default gateway ($primaryGw) is unreachable (100% packet loss). Check cable/Wi-Fi, router, or DHCP."
} elseif ($primaryGw -and -not $gwPing.ok -and $extPing.ok) {
    $diagStatus = 'Healthy'
    $diagDetail = "External connectivity ($ExternalHost) and DNS succeed; gateway ($primaryGw) did not answer ICMP (common on filtered routers)."
} elseif (-not $primaryGw) {
    $diagStatus = 'Local Network Issue'
    $diagDetail = 'No IPv4 default gateway is configured on any active adapter.'
} elseif (-not $extPing.ok -and $dnsOkCount -eq 0) {
    $diagStatus = 'External / ISP Connectivity Issue'
    $diagDetail = "Gateway ($primaryGw) responds, but external IP ($ExternalHost) and DNS both failed. Check ISP/WAN or firewall."
} elseif (-not $extPing.ok -and $dnsOkCount -gt 0) {
    $diagStatus = 'ICMP Blocked / Partial External'
    $diagDetail = "Gateway and DNS work, but ICMP ping to $ExternalHost failed (may be blocked by firewall/ISP)."
} elseif ($extPing.ok -and $dnsOkCount -eq 0) {
    $diagStatus = 'DNS Issue'
    $diagDetail = "Gateway ($primaryGw) and external IP ($ExternalHost) are reachable, but DNS resolution failed."
} elseif ($gwPing.loss_pct -ge 25) {
    $diagStatus = 'Local Network Degradation'
    $diagDetail = [string]::Format($inv, "High packet loss ({0}%) to local gateway ({1}).", $gwPing.loss_pct, $primaryGw)
} elseif ($extPing.loss_pct -ge 25) {
    $diagStatus = 'External Network Degradation'
    $diagDetail = [string]::Format($inv, "Gateway is clean, but high packet loss ({0}%) to {1}.", $extPing.loss_pct, $ExternalHost)
}

$result = [PSCustomObject]@{
    timestamp = (Get-Date).ToString('o')
    hostname  = $env:COMPUTERNAME
    diagnosis = [PSCustomObject]@{
        status = $diagStatus
        detail = $diagDetail
    }
    gateway_ping  = $gwPing
    external_ping = $extPing
    dns_avg_ms    = $dnsAvgMs
    dns_tests     = $dnsList.ToArray()
    adapters      = $adaptersList.ToArray()
    tcp_states    = $tcpCounts
    proxy         = $proxyObj
    wifi          = $wifiObj
    anomalies     = $anomalies.ToArray()
}

Write-Output '=== NETWORK DIAGNOSTICS (READ-ONLY) ==='
Write-Output ("Diagnosis: {0} - {1}" -f $diagStatus, $diagDetail)
Write-Output ([string]::Format($inv, "Gateway ({0}): loss={1}% avg={2}ms | External ({3}): loss={4}% avg={5}ms | DNS avg={6}ms",
    $primaryGw, $gwPing.loss_pct, $gwPing.avg_ms,
    $ExternalHost, $extPing.loss_pct, $extPing.avg_ms, $dnsAvgMs))
if ($wifiObj) {
    Write-Output ("Wi-Fi: SSID={0} | Signal={1}% | Channel={2} | Radio={3}" -f $wifiObj.ssid, $wifiObj.signal_pct, $wifiObj.channel, $wifiObj.radio_type)
}
if ($anomalies.Count -gt 0) {
    Write-Output 'Anomalies:'
    $anomalies | ForEach-Object { Write-Output "  - $_" }
}

if ($JsonOut) {
    $resolvedOut = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonOut)
    $parent = Split-Path -Parent $resolvedOut
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $jsonText = $result | ConvertTo-Json -Depth 7 -ErrorAction Stop
    [System.IO.File]::WriteAllText($resolvedOut, [string]$jsonText, (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "[OK] Network diagnostics JSON saved to: $resolvedOut"
}

Write-Output '=== NETWORK_DIAG_DONE ==='
