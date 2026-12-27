#Requires -Version 5.1
<#
.SYNOPSIS
    Opt-in, read-only application, browser extension, PUP, and vulnerability hygiene audit.
.DESCRIPTION
    Collects installed software from Registry Uninstall keys (never Win32_Product),
    flags remote access software, PUPs, EOL/known-vulnerable legacy versions (offline
    heuristic - not a full live CVE database scan), checks Authenticode signatures of
    executables in sensitive top-level directories (%TEMP%, Downloads, Public), inventories
    Chromium browser extensions, and optionally checks outdated apps via winget when
    -CheckUpdates is explicitly passed.
.EXAMPLE
    .\audit-app-hygiene.ps1
.EXAMPLE
    .\audit-app-hygiene.ps1 -CheckUpdates -JsonOut .\app_hygiene.json
#>
[CmdletBinding()]
param(
    [string]$JsonOut,
    [switch]$CheckUpdates,
    [ValidateRange(5, 80)]
    [int]$MaxSignatureChecks = 30
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'

$note = 'Vulnerability checks use an offline EOL/legacy version heuristic and are NOT a complete live CVE database scan. Pass -CheckUpdates to query winget for available upgrades.'

# --- 1. Installed Software Inventory (Registry only, never Win32_Product) ---
$uninstallPaths = @(
    @{ Scope = 'HKLM64'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' }
    @{ Scope = 'HKLM32'; Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' }
    @{ Scope = 'HKCU';   Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' }
)

$apps = New-Object System.Collections.Generic.List[object]
$seen = @{}
foreach ($up in $uninstallPaths) {
    Get-ItemProperty -Path $up.Path -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 } |
        ForEach-Object {
            $nm  = ([string]$_.DisplayName).Trim()
            $ver = ([string]$_.DisplayVersion).Trim()
            $pub = ([string]$_.Publisher).Trim()
            $dt  = ([string]$_.InstallDate).Trim()
            $key = "$nm|$ver".ToLowerInvariant()
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $true
                [void]$apps.Add([PSCustomObject]@{
                    scope     = $up.Scope
                    name      = $nm
                    version   = $ver
                    publisher = $pub
                    date      = $dt
                })
            }
        }
}
$sortedApps = @($apps.ToArray() | Sort-Object name)

function ConvertTo-ComparableVersion([string]$Ver) {
    if ([string]::IsNullOrWhiteSpace($Ver)) { return $null }
    if ($Ver.Trim() -notmatch '(\d+(?:\.\d+)*)') { return $null }
    $parts = $Matches[1] -split '\.'
    $nums = @()
    foreach ($p in $parts) {
        $n = 0
        if ([int]::TryParse($p, [ref]$n)) { $nums += $n } else { break }
        if ($nums.Count -ge 4) { break }
    }
    if ($nums.Count -eq 0) { return $null }
    while ($nums.Count -lt 4) { $nums += 0 }
    return ([version]::new($nums[0], $nums[1], $nums[2], $nums[3]))
}

function Compare-AppVersion([string]$Actual, [string]$Threshold) {
    $va = ConvertTo-ComparableVersion $Actual
    $vt = ConvertTo-ComparableVersion $Threshold
    if ($null -eq $va -or $null -eq $vt) { return $null }
    return $va.CompareTo($vt)
}

function ConvertFrom-WingetUpgradeLines([string[]]$Lines) {
    $rows = New-Object System.Collections.Generic.List[object]
    if (-not $Lines) { return $rows.ToArray() }
    $seenSep = $false
    foreach ($ln in $Lines) {
        if (-not $ln) { continue }
        $t = $ln.Trim()
        if (-not $seenSep) {
            if ($t -match '^-{3,}$') { $seenSep = $true }
            continue
        }
        $cols = @($t -split '\s{2,}' | Where-Object { $_ -ne '' })
        if ($cols.Count -ge 3) {
            [void]$rows.Add([PSCustomObject]@{ raw = $t })
        }
        if ($rows.Count -ge 40) { break }
    }
    return $rows.ToArray()
}

# --- 2. Remote Access Tools, PUPs & Offline EOL/Legacy Risk Heuristics ---
$remotePattern = '(?i)\b(AnyDesk|TeamViewer|RustDesk|RealVNC|TightVNC|UltraVNC|VNC Server|VNC Viewer|Splashtop|ScreenConnect|ConnectWise|Chrome Remote Desktop|Parsec|LogMeIn|GoToMyPC|Ammyy|Supremo|NoMachine|ZeroTier|Tailscale|OpenSSH)\b'
$pupPattern    = '(?i)\b(Restoro|CCleaner|Avast|AVG |McAfee WebAdvisor|Pokki|SweetLabs|Driver Booster|Driver Easy|Advanced SystemCare|Reimage|PC Speed Maximizer|OneBrowser|WebDiscover|Conduit|Ask Toolbar|ByteFence|Segurazo|SAntivirus|Freemake)\b'

$remoteApps = New-Object System.Collections.Generic.List[object]
$pupApps    = New-Object System.Collections.Generic.List[object]
$riskApps   = New-Object System.Collections.Generic.List[object]

foreach ($a in $sortedApps) {
    $n = $a.name
    $v = $a.version

    if ($n -match $remotePattern) {
        [void]$remoteApps.Add([PSCustomObject]@{ category = 'RemoteAccess'; name = $n; version = $v; publisher = $a.publisher; reason = 'Remote access / VPN / SSH software installed' })
    }
    if ($n -match $pupPattern) {
        [void]$pupApps.Add([PSCustomObject]@{ category = 'PUP'; name = $n; version = $v; publisher = $a.publisher; reason = 'Matches PUP / adware / optimizer list' })
    }

    # Offline EOL / legacy known-risk checks (numeric version comparisons)
    if ($n -match '(?i)Adobe Flash|Adobe AIR|Microsoft Silverlight|Internet Explorer 9|Internet Explorer 10') {
        [void]$riskApps.Add([PSCustomObject]@{ category = 'EOL'; name = $n; version = $v; publisher = $a.publisher; reason = 'End-of-life software (no security patches)' })
    } elseif ($n -match '(?i)^Java Auto Updater$' -and (Compare-AppVersion $v '3.0') -eq -1) {
        [void]$riskApps.Add([PSCustomObject]@{ category = 'LegacyRisk'; name = $n; version = $v; publisher = $a.publisher; reason = 'Legacy Java updater; verify JRE version/necessity' })
    } elseif ($n -match '(?i)WinRAR' -and (Compare-AppVersion $v '6.23') -eq -1) {
        [void]$riskApps.Add([PSCustomObject]@{ category = 'KnownCVE'; name = $n; version = $v; publisher = $a.publisher; reason = 'WinRAR < 6.23 (CVE-2023-38831 class risk)' })
    } elseif ($n -match '(?i)7-Zip' -and (Compare-AppVersion $v '24.0') -eq -1) {
        [void]$riskApps.Add([PSCustomObject]@{ category = 'KnownCVE'; name = $n; version = $v; publisher = $a.publisher; reason = '7-Zip < 24.x (update recommended for CVE fixes)' })
    } elseif ($n -match '(?i)\bPython\b' -and ((Compare-AppVersion $v '3.9') -eq -1 -or ($n -match '(?i)Python\s+(\d+(?:\.\d+)*)' -and (Compare-AppVersion $Matches[1] '3.9') -eq -1))) {
        [void]$riskApps.Add([PSCustomObject]@{ category = 'LegacyRisk'; name = $n; version = $v; publisher = $a.publisher; reason = 'EOL Python branch (< 3.9); upgrade recommended' })
    } elseif ($n -match '(?i)\bOpenSSL\b' -and ((Compare-AppVersion $v '3.0') -eq -1 -or ($n -match '(?i)OpenSSL\s+(\d+(?:\.\d+)*)' -and (Compare-AppVersion $Matches[1] '3.0') -eq -1))) {
        [void]$riskApps.Add([PSCustomObject]@{ category = 'LegacyRisk'; name = $n; version = $v; publisher = $a.publisher; reason = 'EOL OpenSSL branch (1.0.x/1.1.x); upgrade recommended' })
    }
}

# --- 3. Optional Outdated Apps Check (winget, only with -CheckUpdates, 60s timeout) ---
$outdatedStatus = 'Skipped (pass -CheckUpdates to query winget)'
$outdatedList = New-Object System.Collections.Generic.List[object]
if ($CheckUpdates) {
    $wg = Get-Command winget -ErrorAction SilentlyContinue
    if ($wg) {
        $wgTmpOut = Join-Path ([IO.Path]::GetTempPath()) ("winspect_wg_out_" + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
        $wgTmpErr = Join-Path ([IO.Path]::GetTempPath()) ("winspect_wg_err_" + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
        try {
            $proc = Start-Process -FilePath $wg.Source -ArgumentList @('upgrade', '--accept-source-agreements', '--disable-interactivity') -RedirectStandardOutput $wgTmpOut -RedirectStandardError $wgTmpErr -NoNewWindow -PassThru -ErrorAction Stop
            if (-not $proc.WaitForExit(60000)) {
                try { $proc.Kill() } catch { }
                $outdatedStatus = 'Timed out after 60s'
            } else {
                $wgLines = if (Test-Path -LiteralPath $wgTmpOut) { [IO.File]::ReadAllLines($wgTmpOut, [Text.Encoding]::UTF8) } else { @() }
                foreach ($row in (ConvertFrom-WingetUpgradeLines $wgLines)) {
                    [void]$outdatedList.Add($row)
                }
                $outdatedStatus = "$($outdatedList.Count) upgrade line(s) returned by winget"
            }
        } catch {
            $outdatedStatus = "winget error: $($_.Exception.Message.Trim())"
        } finally {
            Remove-Item -LiteralPath $wgTmpOut -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $wgTmpErr -Force -ErrorAction SilentlyContinue
        }
    } else {
        $outdatedStatus = 'Unavailable (winget not installed)'
    }
}

# --- 4. Unsigned Executables in Sensitive Locations (top-level only, newest first) ---
$unsignedList = New-Object System.Collections.Generic.List[object]
$userProfile = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { $env:USERPROFILE } else { [Environment]::GetFolderPath('UserProfile') }
$downloadsPath = $null
try {
    $usf = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name '{374DE290-123F-4565-9164-39C4925E467B}' -ErrorAction SilentlyContinue
    if ($usf -and $usf.'{374DE290-123F-4565-9164-39C4925E467B}') {
        $downloadsPath = [Environment]::ExpandEnvironmentVariables([string]$usf.'{374DE290-123F-4565-9164-39C4925E467B}')
    }
} catch { }
if (-not $downloadsPath -and -not [string]::IsNullOrWhiteSpace($userProfile)) {
    $downloadsPath = Join-Path $userProfile 'Downloads'
}
$publicPath = if (-not [string]::IsNullOrWhiteSpace($env:PUBLIC)) { $env:PUBLIC } else { 'C:\Users\Public' }

$sensitiveDirs = @(
    @{ Label = 'UserTemp';  Path = $env:TEMP }
    @{ Label = 'Downloads'; Path = $downloadsPath }
    @{ Label = 'Public';    Path = $publicPath }
)
$sigCount = 0
:outerSig foreach ($sd in $sensitiveDirs) {
    if ($sd.Path -and (Test-Path -LiteralPath $sd.Path)) {
        $files = @(Get-ChildItem -LiteralPath $sd.Path -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension.ToLowerInvariant() -in @('.exe', '.dll', '.msi', '.ps1') } |
            Sort-Object LastWriteTime -Descending)
        foreach ($f in $files) {
            if ($sigCount -ge $MaxSignatureChecks) { break outerSig }
            $sigCount++
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop
                if ($sig.Status -ne 'Valid') {
                    [void]$unsignedList.Add([PSCustomObject]@{
                        location  = $sd.Label
                        name      = $f.Name
                        path      = $f.FullName
                        signature = [string]$sig.Status
                        size_mb   = [math]::Round($f.Length / 1MB, 2)
                    })
                }
            } catch { }
        }
    }
}

# --- 5. Browser Extensions (Chromium profiles) ---
$extList = New-Object System.Collections.Generic.List[object]
$localApp = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
$roamingApp = if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) { $env:APPDATA } else { [Environment]::GetFolderPath('ApplicationData') }
$browsers = @(
    @{ Name = 'Chrome';  Root = (if ($localApp) { Join-Path $localApp 'Google\Chrome\User Data' } else { '' }) }
    @{ Name = 'Edge';    Root = (if ($localApp) { Join-Path $localApp 'Microsoft\Edge\User Data' } else { '' }) }
    @{ Name = 'Brave';   Root = (if ($localApp) { Join-Path $localApp 'BraveSoftware\Brave-Browser\User Data' } else { '' }) }
    @{ Name = 'Vivaldi'; Root = (if ($localApp) { Join-Path $localApp 'Vivaldi\User Data' } else { '' }) }
    @{ Name = 'Opera';   Root = (if ($roamingApp) { Join-Path $roamingApp 'Opera Software\Opera Stable' } else { '' }) }
    @{ Name = 'OperaGX'; Root = (if ($roamingApp) { Join-Path $roamingApp 'Opera Software\Opera GX Stable' } else { '' }) }
)
foreach ($b in $browsers) {
    if (-not $b.Root -or -not (Test-Path -LiteralPath $b.Root)) { continue }
    $profiles = @(Get-ChildItem -LiteralPath $b.Root -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })
    # Opera / Opera GX store Extensions directly in the root profile folder
    if ($b.Name -like 'Opera*' -and (Test-Path -LiteralPath (Join-Path $b.Root 'Extensions'))) {
        $profiles += Get-Item -LiteralPath $b.Root
    }
    foreach ($pr in $profiles) {
        $extDir = Join-Path $pr.FullName 'Extensions'
        if (-not (Test-Path -LiteralPath $extDir)) { continue }
        Get-ChildItem -LiteralPath $extDir -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'Temp' } |
            ForEach-Object {
                $eid = $_.Name
                $verDir = Get-ChildItem -LiteralPath $_.FullName -Directory -ErrorAction SilentlyContinue |
                    Sort-Object -Property @{ Expression = { $cv = ConvertTo-ComparableVersion $_.Name; if ($cv) { $cv } else { [version]::new(0, 0, 0, 0) } } } -Descending |
                    Select-Object -First 1
                if ($verDir) {
                    $mfPath = Join-Path $verDir.FullName 'manifest.json'
                    $ename = $eid
                    if (Test-Path -LiteralPath $mfPath) {
                        try {
                            $mf = [IO.File]::ReadAllText($mfPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                            if ($mf.name -and $mf.name -notlike '__MSG_*') { $ename = [string]$mf.name }
                        } catch { }
                    }
                    [void]$extList.Add([PSCustomObject]@{
                        browser = $b.Name
                        profile = $pr.Name
                        id      = $eid
                        version = $verDir.Name
                        name    = $ename
                    })
                }
            }
    }
}

$result = [PSCustomObject]@{
    timestamp       = (Get-Date).ToString('o')
    hostname        = $env:COMPUTERNAME
    note            = $note
    outdated_status = $outdatedStatus
    summary         = [PSCustomObject]@{
        installed_count    = $sortedApps.Count
        remote_access      = $remoteApps.Count
        pup_count          = $pupApps.Count
        risk_count         = $riskApps.Count
        unsigned_sensitive = $unsignedList.Count
        extensions_count   = $extList.Count
        outdated_count     = $outdatedList.Count
    }
    remote_access      = $remoteApps.ToArray()
    pups               = $pupApps.ToArray()
    known_risks        = $riskApps.ToArray()
    unsigned_sensitive = $unsignedList.ToArray()
    extensions         = $extList.ToArray()
    outdated           = $outdatedList.ToArray()
    installed_apps     = $sortedApps
}

Write-Output '=== APPLICATION & VULNERABILITY HYGIENE AUDIT (READ-ONLY) ==='
Write-Output "Note: $note"
Write-Output ("Apps: {0} | RemoteAccess: {1} | PUPs: {2} | EOL/KnownRisk: {3} | UnsignedSensitive: {4} | Extensions: {5} | Outdated: {6}" -f `
    $sortedApps.Count, $remoteApps.Count, $pupApps.Count, $riskApps.Count, $unsignedList.Count, $extList.Count, $outdatedStatus)

if ($JsonOut) {
    $resolvedOut = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonOut)
    $parent = Split-Path -Parent $resolvedOut
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $jsonText = $result | ConvertTo-Json -Depth 7 -ErrorAction Stop
    [System.IO.File]::WriteAllText($resolvedOut, [string]$jsonText, (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "[OK] App hygiene JSON saved to: $resolvedOut"
}

Write-Output '=== APP_HYGIENE_AUDIT_DONE ==='
