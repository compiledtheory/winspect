#Requires -Version 5.1
<#
.SYNOPSIS
    Extended read-only audit: browser extensions, proxy/hosts/DNS hygiene,
    targeted disk-space breakdown, power plan/visual FX, and RAM/SSD upgrade specs.
.DESCRIPTION
    100% read-only and fast on slow mechanical HDDs (no recursive C:\ scan).
#>
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$inv = [System.Globalization.CultureInfo]::InvariantCulture
$sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
$sysRoot  = if ($env:SystemRoot)  { $env:SystemRoot }  else { "$sysDrive\Windows" }

Write-Output "=== 1. BROWSER EXTENSIONS AUDIT ==="
$chromiumUserData = @()
if ($env:LOCALAPPDATA) {
    $chromiumUserData += @(
        @{ Browser='Chrome';  Path="$env:LOCALAPPDATA\Google\Chrome\User Data" },
        @{ Browser='Edge';    Path="$env:LOCALAPPDATA\Microsoft\Edge\User Data" },
        @{ Browser='Brave';   Path="$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" },
        @{ Browser='Vivaldi'; Path="$env:LOCALAPPDATA\Vivaldi\User Data" }
    )
}
if ($env:APPDATA) {
    $chromiumUserData += @(
        @{ Browser='Opera';   Path="$env:APPDATA\Opera Software\Opera Stable" },
        @{ Browser='OperaGX'; Path="$env:APPDATA\Opera Software\Opera GX Stable" }
    )
}
$extResults = New-Object System.Collections.Generic.List[object]
foreach ($cr in $chromiumUserData) {
    if (-not $cr.Path -or -not (Test-Path -LiteralPath $cr.Path)) { continue }
    $profiles = @(
        if (Test-Path -LiteralPath (Join-Path $cr.Path 'Extensions')) { @{ Name='Default'; ExtPath=(Join-Path $cr.Path 'Extensions') } }
        Get-ChildItem -LiteralPath $cr.Path -Directory | Where-Object { $_.Name -match '^(Default|Profile \d+)$' } | ForEach-Object {
            $ep = Join-Path $_.FullName 'Extensions'
            if (Test-Path -LiteralPath $ep) { @{ Name=$_.Name; ExtPath=$ep } }
        }
    )
    foreach ($pr in $profiles) {
        Get-ChildItem -LiteralPath $pr.ExtPath -Directory | ForEach-Object {
            $extId = $_.Name
            $verDir = Get-ChildItem -LiteralPath $_.FullName -Directory | Sort-Object Name -Descending | Select-Object -First 1
            if ($verDir) {
                $mfPath = Join-Path $verDir.FullName 'manifest.json'
                $name = '(unknown)'
                if (Test-Path -LiteralPath $mfPath) {
                    try {
                        $mf = [IO.File]::ReadAllText($mfPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                        if ($mf -and $mf.name) { $name = [string]$mf.name }
                        if ($name -like '__MSG_*__') {
                            $key = $name -replace '^__|__$','' -replace '^MSG_',''
                            foreach ($loc in @('en','en_US','pl')) {
                                $msgFile = Join-Path $verDir.FullName "_locales\$loc\messages.json"
                                if (Test-Path -LiteralPath $msgFile) {
                                    try {
                                        $mj = [IO.File]::ReadAllText($msgFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
                                        if ($mj) {
                                            $prop = $mj.PSObject.Properties | Where-Object { $_.Name -ieq $key } | Select-Object -First 1
                                            if ($prop -and $prop.Value -and $prop.Value.message) { $name = [string]$prop.Value.message; break }
                                        }
                                    } catch {}
                                }
                            }
                        }
                    } catch {}
                }
                [void]$extResults.Add([PSCustomObject]@{ Browser=$cr.Browser; Profile=$pr.Name; Id=$extId; Version=$verDir.Name; Name=$name })
            }
        }
    }
}
$ffRoot = if ($env:APPDATA) { "$env:APPDATA\Mozilla\Firefox\Profiles" } else { $null }
if ($ffRoot -and (Test-Path -LiteralPath $ffRoot)) {
    Get-ChildItem -LiteralPath $ffRoot -Directory | ForEach-Object {
        $profName = $_.Name
        $ej = Join-Path $_.FullName 'extensions.json'
        if (Test-Path -LiteralPath $ej) {
            try {
                $j = [IO.File]::ReadAllText($ej, [Text.Encoding]::UTF8) | ConvertFrom-Json
                if ($j -and $j.addons) {
                    @($j.addons) | Where-Object { $_.type -eq 'extension' -and $_.location -ne 'app-builtin' } | ForEach-Object {
                        [void]$extResults.Add([PSCustomObject]@{ Browser='Firefox'; Profile=$profName; Id=$_.id; Version=$_.version; Name=$_.defaultLocale.name })
                    }
                }
            } catch {}
        }
    }
}
if ($extResults.Count -gt 0) {
    $extResults | Format-Table -AutoSize | Out-String -Width 250
} else {
    Write-Output "(No third-party browser extensions found)"
}

Write-Output "=== 2. NETWORK, PROXY & HOSTS HYGIENE ==="
$inet = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
Write-Output ("WinINET ProxyEnable={0} | ProxyServer='{1}' | AutoConfigURL='{2}'" -f $(if ($inet) { $inet.ProxyEnable } else { $null }), $(if ($inet) { $inet.ProxyServer } else { '' }), $(if ($inet) { $inet.AutoConfigURL } else { '' }))
$hostsPath = Join-Path $sysRoot 'System32\drivers\etc\hosts'
$hostsLines = if (Test-Path -LiteralPath $hostsPath) {
    @(Get-Content -LiteralPath $hostsPath | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' })
} else { @() }
if ($hostsLines.Count -gt 0) {
    Write-Output "Custom hosts entries:"
    $hostsLines
} else {
    Write-Output "hosts file: Clean (no custom entries)"
}
if (Get-Command Get-DnsClientServerAddress -ErrorAction SilentlyContinue) {
    Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 } |
        Select-Object InterfaceAlias, @{N='DNS';E={$_.ServerAddresses -join ', '}} | Format-Table -AutoSize | Out-String -Width 200
} else {
    Write-Output "(Get-DnsClientServerAddress unavailable on this Windows version)"
}

Write-Output "=== 3. TARGETED DISK-SPACE BREAKDOWN ==="
function Get-FolderMB($p) {
    if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p)) { return $null }
    try {
        $sum = (Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        if ($null -eq $sum) { return 0.0 }
        return [math]::Round([double]$sum / 1MB, 1)
    } catch { return $null }
}
$targets = @(
    @{ Name="$sysDrive\Windows.old"; Path="$sysDrive\Windows.old" },
    @{ Name='SoftwareDistribution\Download'; Path=(Join-Path $sysRoot 'SoftwareDistribution\Download') },
    @{ Name="$sysRoot\Temp"; Path=(Join-Path $sysRoot 'Temp') },
    @{ Name='User %TEMP%'; Path=$env:TEMP }
)
foreach ($t in $targets) {
    $mb = Get-FolderMB $t.Path
    if ($null -ne $mb) { Write-Output ([string]::Format($inv, "{0,-32}: {1} MB", $t.Name, $mb)) }
    else { Write-Output ("{0,-32}: (not present)" -f $t.Name) }
}
Get-ChildItem -LiteralPath "$sysDrive\" -Force -File |
    Where-Object { $_.Name -in @('hiberfil.sys','pagefile.sys','swapfile.sys') } |
    ForEach-Object {
        Write-Output ([string]::Format($inv, "{0,-32}: {1} MB", $_.FullName, [math]::Round([double]$_.Length/1MB, 1)))
    }

Write-Output "`n=== 4. POWER PLAN & VISUAL EFFECTS ==="
$scheme = if (Get-Command powercfg.exe -ErrorAction SilentlyContinue) { @(powercfg.exe /getactivescheme 2>$null) -join ' ' } else { '(powercfg unavailable)' }
$global:LASTEXITCODE = 0
Write-Output "Active Power Scheme: $scheme"
$vfx = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'
$adv = Get-ItemProperty -LiteralPath 'HKCU:\Control Panel\Desktop'
Write-Output ("VisualFXSetting={0} (0=LetWindowsChoose,1=BestAppearance,2=BestPerformance,3=Custom) | FontSmoothing={1}" -f $(if ($vfx) { $vfx.VisualFXSetting } else { $null }), $(if ($adv) { $adv.FontSmoothing } else { $null }))

Write-Output "`n=== 5. HARDWARE UPGRADE READINESS (RAM & STORAGE) ==="
$memArr = Get-CimInstance Win32_PhysicalMemoryArray
$memArr | Select-Object MemoryDevices, @{N='MaxCapacity_GB';E={ if ($null -ne $_.MaxCapacity) { [math]::Round([double]$_.MaxCapacity/1MB, 1) } else { $null } }} | Format-Table -AutoSize | Out-String -Width 200
$ddrMap = @{ 20='DDR'; 21='DDR2'; 24='DDR3'; 26='DDR4'; 34='DDR5' }
$ffMap  = @{ 8='DIMM'; 12='SO-DIMM' }
Get-CimInstance Win32_PhysicalMemory | Select-Object DeviceLocator,
    @{N='GB';E={ if ($null -ne $_.Capacity) { [math]::Round([double]$_.Capacity/1GB,1) } else { $null } }},
    Speed, ConfiguredVoltage,
    @{N='Type';E={ if ($null -ne $_.SMBIOSMemoryType -and $ddrMap.ContainsKey([int]$_.SMBIOSMemoryType)) { $ddrMap[[int]$_.SMBIOSMemoryType] } else { $_.SMBIOSMemoryType } }},
    @{N='Form';E={ if ($null -ne $_.FormFactor -and $ffMap.ContainsKey([int]$_.FormFactor)) { $ffMap[[int]$_.FormFactor] } else { $_.FormFactor } }},
    Manufacturer, PartNumber | Format-Table -AutoSize | Out-String -Width 250

if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
    Get-PhysicalDisk | Select-Object FriendlyName, MediaType, BusType, @{N='GB';E={[math]::Round([double]$_.Size/1GB,1)}}, HealthStatus |
        Format-Table -AutoSize | Out-String -Width 250
} else {
    Write-Output "(Get-PhysicalDisk unavailable on this Windows version)"
}

Write-Output "=== EXTENDED_AUDIT_DONE ==="
