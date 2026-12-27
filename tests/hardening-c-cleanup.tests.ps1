# Hardening tests for cleanup-bloat, backup-state, backup-browsers, migrate-browser, update-drivers, and run-remote-ps1.sh
# Non-destructive: uses AST function extraction, child AuditOnly processes, and temp-dir fixtures only.

$cleanupDir = Join-Path $ScriptsDir 'cleanup'
$cleanupPath = Join-Path $cleanupDir 'cleanup-bloat.ps1'
$backupStatePath = Join-Path $cleanupDir 'backup-state.ps1'
$backupBrowsersPath = Join-Path $cleanupDir 'backup-browsers.ps1'
$migratePath = Join-Path $cleanupDir 'migrate-browser.ps1'
$updateDriversPath = Join-Path $cleanupDir 'update-drivers.ps1'
$remoteShPath = Join-Path (Join-Path $ScriptsDir 'remote') 'run-remote-ps1.sh'

$psExe = if (Get-Command powershell.exe -ErrorAction SilentlyContinue) { 'powershell.exe' } elseif (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { $null }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ==============================================================================
# 1. EXCLUSION MATCHING FUZZ & NORMALIZATION
# ==============================================================================
Import-ScriptFunctions -Path $cleanupPath -Names @(
    'Resolve-ExclusionList','Test-TokenMatchesExclusion','Test-IsExcluded',
    'Test-IsProtectedService','Test-IsProtectedUwp','Remove-UwpList'
)

$emptyRes = Resolve-ExclusionList -RawValues @('', '   ', "`t", ',,,')
Assert-Eq $emptyRes.Count 0 'HardeningC: Empty/whitespace-only exclusions yield empty array'

$fuzz1 = Resolve-ExclusionList -RawValues @('  hpprintercontrol  ', 'HPPRINTERCONTROL', '"OneNote, onenote"', "  'Xbox'  ")
Assert-Eq ($fuzz1 -join '|') 'hpprintercontrol|OneNote|Xbox' 'HardeningC: Case-insensitive dedup across mixed quotes and whitespace'

Assert-Throws { Resolve-ExclusionList -RawValues @('*') } 'HardeningC: Reject wildcard *' 'INVALID_EXCLUDE_INPUT'
Assert-Throws { Resolve-ExclusionList -RawValues @('?') } 'HardeningC: Reject wildcard ?' 'INVALID_EXCLUDE_INPUT'
Assert-Throws { Resolve-ExclusionList -RawValues @('***') } 'HardeningC: Reject wildcard ***' 'INVALID_EXCLUDE_INPUT'
Assert-Throws { Resolve-ExclusionList -RawValues @('???') } 'HardeningC: Reject wildcard ???' 'INVALID_EXCLUDE_INPUT'
Assert-Throws { Resolve-ExclusionList -RawValues @('...') } 'HardeningC: Reject dot-only ...' 'INVALID_EXCLUDE_INPUT'
Assert-Throws { Resolve-ExclusionList -RawValues @('*?. ') } 'HardeningC: Reject mixed wildcard-only *?.' 'INVALID_EXCLUDE_INPUT'
Assert-Throws { Resolve-ExclusionList -RawValues @("Good`nBad") } 'HardeningC: Reject embedded newline control char' 'INVALID_EXCLUDE_INPUT'
Assert-Throws { Resolve-ExclusionList -RawValues @("Good`0Bad") } 'HardeningC: Reject embedded NUL control char' 'INVALID_EXCLUDE_INPUT'

# Regex metacharacters in exclusion tokens must be matched literally, never crash or over-match
Assert-True (Test-TokenMatchesExclusion 'App (Beta) [v1]' 'App (Beta) [v1]' 'App') 'HardeningC: Regex chars exact match succeeds'
Assert-True (-not (Test-TokenMatchesExclusion 'App Beta v1' 'App (Beta) [v1]' 'App')) 'HardeningC: Regex chars do not over-match'
Assert-True (-not (Test-TokenMatchesExclusion 'fooXbar' 'foo.bar' 'Service')) 'HardeningC: Dot in service exclusion is literal'
Assert-True (Test-TokenMatchesExclusion 'foo.bar' 'foo.bar' 'Service') 'HardeningC: Literal dot service matches exactly'
Assert-True (-not (Test-TokenMatchesExclusion 'foobar' 'a+b' 'Generic')) 'HardeningC: Plus sign does not act as regex quantifier'
Assert-True (Test-TokenMatchesExclusion 'Microsoft.Office.OneNote' 'onenote' 'UWP') 'HardeningC: UWP segment match is case-insensitive'

# ==============================================================================
# 2. PROTECTED-LIST INVARIANTS
# ==============================================================================
# Note: Import-ScriptFunctions extracts functions only, so load protected arrays from AST
$tokens = $null; $errors = $null
$cleanupAst = [System.Management.Automation.Language.Parser]::ParseFile($cleanupPath, [ref]$tokens, [ref]$errors)
$assigns = $cleanupAst.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left.Extent.Text -in @('$script:ProtectedServices', '$script:ProtectedUwpPatterns')
}, $true)
foreach ($a in $assigns) {
    . ([scriptblock]::Create($a.Extent.Text))
}

foreach ($svc in @('WinDefend','WdNisSvc','Sense','wuauserv','BITS','CryptSvc','TrustedInstaller','RpcSs','EventLog','Schedule','BFE','MpsSvc','Dhcp','Dnscache')) {
    Assert-True (Test-IsProtectedService -Name $svc) "HardeningC: Protected service $svc"
}
Assert-True (Test-IsProtectedService -Name 'windefend') 'HardeningC: Protected service check is case-insensitive'
foreach ($svc in @('DiagTrack','SysMain','WSearch','MapsBroker','Fax','RestoroActiveProtection')) {
    Assert-True (-not (Test-IsProtectedService -Name $svc)) "HardeningC: Non-protected service $svc"
}

foreach ($uwp in @('Microsoft.WindowsStore','Microsoft.WindowsStore_8wekyb3d8bbwe','Microsoft.WindowsCalculator','Microsoft.Windows.Photos','Microsoft.Paint','Microsoft.ScreenSketch','Microsoft.WindowsCamera','Microsoft.MicrosoftStickyNotes','Microsoft.DesktopAppInstaller','Microsoft.VCLibs.140.00','Microsoft.WebView2Runtime','Microsoft.SecHealthUI')) {
    Assert-True (Test-IsProtectedUwp -Name $uwp) "HardeningC: Protected UWP $uwp"
}
foreach ($uwp in @('Microsoft.BingNews','AD2F1837.HPPrinterControl','Microsoft.Office.OneNote','king.com.CandyCrushSaga')) {
    Assert-True (-not (Test-IsProtectedUwp -Name $uwp)) "HardeningC: Non-protected UWP $uwp"
}

# ==============================================================================
# 3. Remove-UwpList STREAM CLEANLINESS & [KEEP] OUTPUT
# ==============================================================================
$script:NormalizedExclusions = @('HPPrinterControl')
$script:RemovedPackages = New-Object System.Collections.Generic.List[string]
$script:DryRun = $false
function Invoke-Step($Label, [scriptblock]$Action) { & $Action }
function Get-AppxPackage {
    param($Name, $ErrorAction)
    if ($Name -eq 'AD2F1837.HPPrinterControl') {
        return [PSCustomObject]@{ Name='AD2F1837.HPPrinterControl'; PackageFamilyName='AD2F1837.HPPrinterControl_v10z8vjag6ke6' }
    }
    if ($Name -eq 'Microsoft.WindowsStore') {
        return [PSCustomObject]@{ Name='Microsoft.WindowsStore'; PackageFamilyName='Microsoft.WindowsStore_8wekyb3d8bbwe' }
    }
    if ($Name -eq 'Contoso.Multi') {
        return @(
            [PSCustomObject]@{ Name='Contoso.Multi'; PackageFamilyName='Contoso.Multi_1111111111111' },
            [PSCustomObject]@{ Name='Contoso.Multi'; PackageFamilyName='Contoso.Multi_2222222222222' }
        )
    }
    if ($Name -eq 'Microsoft.BingNews') {
        return [PSCustomObject]@{ Name='Microsoft.BingNews'; PackageFamilyName='Microsoft.BingNews_8wekyb3d8bbwe' }
    }
    return $null
}
function Remove-AppxPackage {
    param([Parameter(ValueFromPipeline=$true)]$Package)
    process { [void]$script:RemovedPackages.Add($Package.PackageFamilyName) }
}

$script:NormalizedExclusions = @('HPPrinterControl', 'Contoso.Multi_2222222222222')
$uwpOut = @(Remove-UwpList @('AD2F1837.HPPrinterControl','Microsoft.WindowsStore','Contoso.Multi','Microsoft.BingNews'))
$uwpText = ($uwpOut | Out-String)
Assert-True ($uwpText -match '\[KEEP\] UWP AD2F1837\.HPPrinterControl \(excluded\)') 'HardeningC: Remove-UwpList emits [KEEP] for excluded app'
Assert-True ($uwpText -match '\[KEEP\] UWP Microsoft\.WindowsStore \(protected\)') 'HardeningC: Remove-UwpList emits [KEEP] for protected app'
Assert-True ($uwpText -match 'Contoso\.Multi_2222222222222.*\(excluded\)') 'HardeningC: Remove-UwpList checks multi-package arrays individually'
Assert-True ($script:RemovedPackages -contains 'Contoso.Multi_1111111111111') 'HardeningC: Remove-UwpList removes non-excluded sibling package'
Assert-True ($script:RemovedPackages -notcontains 'Contoso.Multi_2222222222222') 'HardeningC: Remove-UwpList preserves excluded sibling package'
Assert-True ($script:RemovedPackages -contains 'Microsoft.BingNews_8wekyb3d8bbwe') 'HardeningC: Remove-UwpList removes normal bloat package'
Assert-Eq $script:LastUwpRemovedCount 2 'HardeningC: LastUwpRemovedCount tracks exact count without polluting stdout'

# ==============================================================================
# 4. AUDIT-ONLY GUARD FOR EVERY MUTATING SCRIPT
# ==============================================================================
if (-not $psExe) {
    Write-TestSkip 'HardeningC: AuditOnly guards' 'no powershell.exe/pwsh found'
} else {
    $guardTmp = Join-Path $TmpRoot 'audit-guard-check'
    New-Item -Path $guardTmp -ItemType Directory -Force | Out-Null

    $prevAudit = $env:WINSPECT_AUDIT_ONLY
    try {
        $env:WINSPECT_AUDIT_ONLY = '1'
        $cases = @(
            @{ Name='cleanup-bloat';          Args=@('-File', $cleanupPath, '-Tier1PUPs', '-DryRun') },
            @{ Name='backup-state';           Args=@('-File', $backupStatePath, '-BackupRoot', $guardTmp) },
            @{ Name='backup-browsers';        Args=@('-File', $backupBrowsersPath, '-BackupRoot', $guardTmp) },
            @{ Name='migrate-browser Install';   Args=@('-File', $migratePath, '-Action', 'Install', '-TargetBrowser', 'Brave') },
            @{ Name='migrate-browser Migrate';   Args=@('-File', $migratePath, '-Action', 'Migrate', '-OldBrowser', 'Chrome', '-NewBrowser', 'Brave') },
            @{ Name='migrate-browser RemoveOld'; Args=@('-File', $migratePath, '-Action', 'RemoveOld', '-OldBrowser', 'Chrome', '-ConfirmMigrationComplete') },
            @{ Name='update-drivers';         Args=@('-File', $updateDriversPath, '-DryRun') }
        )
        foreach ($c in $cases) {
            $out = & $psExe -NoProfile -ExecutionPolicy Bypass @($c.Args) 2>&1
            $ec = $LASTEXITCODE
            $text = ($out | Out-String)
            Assert-True ($ec -ne 0) "HardeningC: AuditOnly blocks $($c.Name) (exit=$ec)" "stdout=$text"
            if ($isAdmin -or $c.Name -in @('backup-browsers','migrate-browser Install','migrate-browser Migrate','migrate-browser RemoveOld')) {
                Assert-True ($text -match 'AUDIT-ONLY-GUARD') "HardeningC: AuditOnly guard message emitted for $($c.Name)"
            }
        }
        $sideEffects = @(Get-ChildItem -LiteralPath $guardTmp -Force)
        Assert-Eq $sideEffects.Count 0 'HardeningC: AuditOnly guards produced zero files in temp dir'
    } finally {
        if ($null -eq $prevAudit) { Remove-Item Env:\WINSPECT_AUDIT_ONLY -ErrorAction SilentlyContinue }
        else { $env:WINSPECT_AUDIT_ONLY = $prevAudit }
    }
}

# ==============================================================================
# 5. BACKUP-BROWSERS FAKE PROFILE FIXTURE (CREDENTIALS EXCLUDED, CACHES SKIPPED)
# ==============================================================================
if (-not $psExe) {
    Write-TestSkip 'HardeningC: backup-browsers fixture' 'no powershell.exe/pwsh found'
} else {
    $fakeLocal = Join-Path $TmpRoot 'fake_localappdata'
    $fakeApp   = Join-Path $TmpRoot 'fake_appdata'
    $bakOut    = Join-Path $TmpRoot 'browser_backup_out'

    # Chrome fake profile
    $chromeDef = Join-Path $fakeLocal 'Google\Chrome\User Data\Default'
    $chromeCache = Join-Path $chromeDef 'Cache'
    $chromeCodeCache = Join-Path $chromeDef 'Code Cache'
    New-Item -Path $chromeCache, $chromeCodeCache -ItemType Directory -Force | Out-Null
    '{"roots":{"bookmark_bar":{"type":"folder","name":"Bar","date_added":"13300000000000000","date_modified":"13300000000000000","children":[{"type":"url","name":"Example & Test","url":"https://example.com","date_added":"13300000000000000"}]}}}' | Set-Content -LiteralPath (Join-Path $chromeDef 'Bookmarks') -Encoding UTF8
    '{}' | Set-Content -LiteralPath (Join-Path $chromeDef 'Preferences') -Encoding UTF8
    'SECRET_LOGIN_DATA' | Set-Content -LiteralPath (Join-Path $chromeDef 'Login Data') -Encoding UTF8
    'SECRET_LOGIN_ACCT' | Set-Content -LiteralPath (Join-Path $chromeDef 'Login Data For Account') -Encoding UTF8
    'SECRET_COOKIES' | Set-Content -LiteralPath (Join-Path $chromeDef 'Cookies') -Encoding UTF8
    'CACHE_JUNK' | Set-Content -LiteralPath (Join-Path $chromeCache 'data_0') -Encoding UTF8
    'CODECACHE_JUNK' | Set-Content -LiteralPath (Join-Path $chromeCodeCache 'js_0') -Encoding UTF8

    # Firefox fake profile
    $ffProf = Join-Path $fakeApp 'Mozilla\Firefox\Profiles\abc123.default'
    $ffBak  = Join-Path $ffProf 'bookmarkbackups'
    $ffCache = Join-Path $ffProf 'cache2'
    New-Item -Path $ffBak, $ffCache -ItemType Directory -Force | Out-Null
    'SQLITE_PLACES' | Set-Content -LiteralPath (Join-Path $ffProf 'places.sqlite') -Encoding UTF8
    'user_pref("a", 1);' | Set-Content -LiteralPath (Join-Path $ffProf 'prefs.js') -Encoding UTF8
    'SECRET_KEY4' | Set-Content -LiteralPath (Join-Path $ffProf 'key4.db') -Encoding UTF8
    'SECRET_LOGINS' | Set-Content -LiteralPath (Join-Path $ffProf 'logins.json') -Encoding UTF8
    'FF_CACHE' | Set-Content -LiteralPath (Join-Path $ffCache 'entry1') -Encoding UTF8
    'BM_BAK' | Set-Content -LiteralPath (Join-Path $ffBak 'bookmarks-2026.jsonlz4') -Encoding UTF8

    $prevLocal = $env:LOCALAPPDATA
    $prevApp   = $env:APPDATA
    $prevAudit = $env:WINSPECT_AUDIT_ONLY
    try {
        Remove-Item Env:\WINSPECT_AUDIT_ONLY -ErrorAction SilentlyContinue
        $env:LOCALAPPDATA = $fakeLocal
        $env:APPDATA      = $fakeApp
        $bbOut = & $psExe -NoProfile -ExecutionPolicy Bypass -File $backupBrowsersPath -BackupRoot $bakOut 2>&1
        $bbEc = $LASTEXITCODE
        Assert-Eq $bbEc 0 'HardeningC: backup-browsers exits 0 against fake profile fixture'
        $bbDir = Get-ChildItem -LiteralPath $bakOut -Directory -Filter 'BrowserBackup_*' | Select-Object -First 1
        Assert-True ($null -ne $bbDir) 'HardeningC: backup-browsers created BrowserBackup_* directory'
        if ($bbDir) {
            $allFiles = @(Get-ChildItem -LiteralPath $bbDir.FullName -Recurse -File | ForEach-Object { $_.Name })
            Assert-True ($allFiles -contains 'Bookmarks') 'HardeningC: Chrome Bookmarks backed up'
            Assert-True ($allFiles -contains 'Preferences') 'HardeningC: Chrome Preferences backed up'
            Assert-True ($allFiles -contains 'bookmarks_import.html') 'HardeningC: Chrome HTML bookmark export created'
            Assert-True ($allFiles -contains 'places.sqlite') 'HardeningC: Firefox places.sqlite backed up'
            Assert-True ($allFiles -contains 'prefs.js') 'HardeningC: Firefox prefs.js backed up'
            Assert-True ($allFiles -contains 'bookmarks-2026.jsonlz4') 'HardeningC: Firefox latest bookmark backup copied'

            # Verify credentials & caches NEVER copied by default
            foreach ($forbidden in @('Login Data','Login Data For Account','Cookies','key4.db','logins.json','data_0','js_0','entry1')) {
                Assert-True ($allFiles -notcontains $forbidden) "HardeningC: backup-browsers excluded forbidden file '$forbidden'"
            }

            $htmlContent = [IO.File]::ReadAllText((Join-Path $bbDir.FullName 'Chrome\Default\bookmarks_import.html'))
            Assert-True ($htmlContent -match 'Example &amp; Test') 'HardeningC: bookmark HTML export encodes & via WebUtility'
        }
    } finally {
        $env:LOCALAPPDATA = $prevLocal
        $env:APPDATA      = $prevApp
        if ($null -eq $prevAudit) { Remove-Item Env:\WINSPECT_AUDIT_ONLY -ErrorAction SilentlyContinue }
        else { $env:WINSPECT_AUDIT_ONLY = $prevAudit }
    }
}

# ==============================================================================
# 6. MIGRATE-BROWSER VALIDATION & SPOOFING TESTS
# ==============================================================================
Import-ScriptFunctions -Path $migratePath -Names @('Test-OwnedByBrowser','Test-SafeInstallDir')
$chromeDirs = @('C:\Program Files\Google\Chrome', 'C:\Program Files (x86)\Google\Chrome')
Assert-True (-not (Test-OwnedByBrowser 'C:\Evil\wrapper.exe --target="C:\Program Files\Google\Chrome\Application\chrome.exe"' $chromeDirs)) 'HardeningC: Test-OwnedByBrowser rejects spoofed path inside arguments'
Assert-True (Test-OwnedByBrowser '  "C:\Program Files\Google\Chrome\Application\chrome.exe" --flag' $chromeDirs) 'HardeningC: Test-OwnedByBrowser allows leading whitespace + quoted browser exe'
Assert-True (Test-OwnedByBrowser 'C:\Program Files\Google\Chrome\Application\chrome.exe' $chromeDirs) 'HardeningC: Test-OwnedByBrowser allows unquoted browser exe'
Assert-True (-not (Test-SafeInstallDir 'C:\')) 'HardeningC: Test-SafeInstallDir rejects drive root'
Assert-True (-not (Test-SafeInstallDir $env:ProgramFiles)) 'HardeningC: Test-SafeInstallDir rejects ProgramFiles root'
Assert-True (-not (Test-SafeInstallDir (Join-Path $env:ProgramFiles '..\Windows'))) 'HardeningC: Test-SafeInstallDir rejects path traversal'
Assert-True (Test-SafeInstallDir (Join-Path $env:ProgramFiles 'Google\Chrome')) 'HardeningC: Test-SafeInstallDir allows valid browser dir'

Assert-Throws { & $migratePath -Action Install } 'HardeningC: MigrateBrowser Install requires -TargetBrowser' 'TargetBrowser'
Assert-Throws { & $migratePath -Action Migrate -OldBrowser Chrome } 'HardeningC: MigrateBrowser Migrate requires -NewBrowser' 'NewBrowser'
Assert-Throws { & $migratePath -Action RemoveOld } 'HardeningC: MigrateBrowser RemoveOld requires -OldBrowser' 'OldBrowser'
Assert-Throws { & $migratePath -Action BogusAction } 'HardeningC: MigrateBrowser rejects invalid -Action' 'ValidateSet'

# ==============================================================================
# 7. RUN-REMOTE-PS1.SH SYNTAX & STATIC SAFETY CHECKS
# ==============================================================================
$shText = [IO.File]::ReadAllText($remoteShPath)
Assert-True ($shText -match 'set -euo pipefail') 'HardeningC: run-remote-ps1.sh sets -euo pipefail'
Assert-True ($shText -match 'trap cleanup EXIT INT TERM') 'HardeningC: run-remote-ps1.sh traps EXIT INT TERM for temp cleanup'
Assert-True ($shText -match '"\$TARGET" == -\*') 'HardeningC: run-remote-ps1.sh rejects target starting with dash'
Assert-True ($shText -match 'ssh .* -- "\$TARGET"') 'HardeningC: run-remote-ps1.sh passes -- before target to ssh'

$gitBash = 'C:\Program Files\Git\bin\bash.exe'
$bashCmd = if (Test-Path -LiteralPath $gitBash) { $gitBash } else { $null }
if (-not $bashCmd) {
    $cand = Get-Command bash -ErrorAction SilentlyContinue
    if ($cand -and $cand.Source -notmatch 'System32\\bash\.exe$') { $bashCmd = $cand.Source }
}
if ($bashCmd) {
    $shOut = & $bashCmd -n $remoteShPath 2>&1
    Assert-Eq $LASTEXITCODE 0 "HardeningC: bash -n syntax check passes for run-remote-ps1.sh ($($shOut | Out-String))"
} else {
    Write-TestSkip 'HardeningC: bash -n run-remote-ps1.sh' 'non-WSL bash not available'
}
