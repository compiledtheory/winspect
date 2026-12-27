#Requires -Version 5.1
<#
.SYNOPSIS
    Auto-detects installed browsers and saves a lightweight profile/bookmark snapshot.
.DESCRIPTION
    Safely backs up bookmarks, preferences, and bookmark HTML exports for Chromium-based
    browsers (Chrome, Edge, Brave, Opera, Opera GX, Vivaldi) and Gecko-based browsers
    (Firefox, LibreWolf, Waterfox) without copying large cache directories.
    Designed to run BEFORE any debloat, cleanup, or browser policy changes.
.EXAMPLE
    .\backup-browsers.ps1
.EXAMPLE
    .\backup-browsers.ps1 -BackupRoot "C:\Backups"
#>
[CmdletBinding()]
param(
    [string]$BackupRoot = ([Environment]::GetFolderPath('Desktop')),
    [switch]$IncludeCredentials
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
if ($env:WINSPECT_AUDIT_ONLY -eq '1') {
    Write-Output "[ERROR] [AUDIT-ONLY-GUARD] backup-browsers.ps1 refused to run while AuditOnly mode is active."
    exit 2
}
if (-not $BackupRoot -or -not $BackupRoot.Trim()) {
    Write-Output "[ERROR] BackupRoot could not be resolved (Desktop folder unavailable). Pass -BackupRoot explicitly."
    exit 1
}
if (-not (Test-Path -LiteralPath $BackupRoot)) {
    try {
        New-Item -Path $BackupRoot -ItemType Directory -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-Output "[ERROR] Failed to create BackupRoot '$BackupRoot': $($_.Exception.Message)"
        exit 1
    }
}

# Low disk space check (require at least 10 MB free on target drive)
try {
    $driveRoot = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($BackupRoot))
    if ($driveRoot -and $driveRoot -match '^[A-Za-z]:\\$') {
        $di = New-Object IO.DriveInfo($driveRoot)
        if ($di.IsReady -and $di.AvailableFreeSpace -lt 10MB) {
            Write-Output ("[ERROR] Insufficient free disk space on {0} ({1} MB available; need at least 10 MB)." -f $driveRoot, [math]::Round($di.AvailableFreeSpace/1MB, 1))
            exit 1
        }
    }
} catch {}

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$destRoot = Join-Path $BackupRoot "BrowserBackup_$stamp"
$backedUpCount = 0

function Copy-FileShared([string]$Src, [string]$DstDir) {
    if (-not (Test-Path -LiteralPath $Src)) { return $false }
    try {
        Copy-Item -LiteralPath $Src -Destination $DstDir -Force -ErrorAction Stop
        return $true
    } catch {
        # Fallback for locked files (e.g. open browser SQLite databases)
        try {
            $dstFile = Join-Path $DstDir ([IO.Path]::GetFileName($Src))
            $inStream = New-Object IO.FileStream($Src, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try {
                $outStream = New-Object IO.FileStream($dstFile, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    $inStream.CopyTo($outStream)
                } finally {
                    $outStream.Dispose()
                }
            } finally {
                $inStream.Dispose()
            }
            return $true
        } catch {
            Write-Output ("[WARN] Skipped locked/unreadable file '{0}': {1}" -f $Src, $_.Exception.Message)
            return $false
        }
    }
}

function Protect-BackupDir($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    # Restrict access to current user, SYSTEM, and local Administrators
    $userSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    & icacls.exe $Path /inheritance:r /grant:r "*${userSid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Output "[WARN] icacls failed to restrict ACLs on '$Path' (exit $LASTEXITCODE)."
    }
}

function Convert-ChromeTsToUnix($chromeTs) {
    if (-not $chromeTs) { return 0 }
    try {
        $v = [int64]$chromeTs
        if ($v -gt 11644473600000000) { return [int64](($v / 1000000) - 11644473600) }
        return 0
    } catch { return 0 }
}

function Export-ChromiumBookmarksHtml($BookmarksJsonPath, $OutHtmlPath) {
    try {
        $json = [IO.File]::ReadAllText($BookmarksJsonPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $sb = New-Object Text.StringBuilder
        [void]$sb.AppendLine('<!DOCTYPE NETSCAPE-Bookmark-file-1>')
        [void]$sb.AppendLine('<!-- Automatically exported before cleanup -->')
        [void]$sb.AppendLine('<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">')
        [void]$sb.AppendLine('<TITLE>Bookmarks</TITLE>')
        [void]$sb.AppendLine('<H1>Bookmarks</H1>')
        [void]$sb.AppendLine('<DL><p>')

        $script:urlCount = 0
        function ConvertTo-BookmarkHtmlNodes($node, $indent, $isBar = $false) {
            $pad = ' ' * ($indent * 4)
            if ($node.type -eq 'url') {
                $script:urlCount++
                $u  = [System.Net.WebUtility]::HtmlEncode([string]$node.url)
                $n  = [System.Net.WebUtility]::HtmlEncode([string]$node.name)
                $ts = Convert-ChromeTsToUnix $node.date_added
                [void]$sb.AppendLine("$pad<DT><A HREF=`"$u`" ADD_DATE=`"$ts`">$n</A>")
            } elseif ($node.type -eq 'folder') {
                $n   = [System.Net.WebUtility]::HtmlEncode([string]$node.name)
                $ts  = Convert-ChromeTsToUnix $node.date_added
                $mod = Convert-ChromeTsToUnix $node.date_modified
                $bar = if ($isBar) { ' PERSONAL_TOOLBAR_FOLDER="true"' } else { '' }
                [void]$sb.AppendLine("$pad<DT><H3 ADD_DATE=`"$ts`" LAST_MODIFIED=`"$mod`"$bar>$n</H3>")
                [void]$sb.AppendLine("$pad<DL><p>")
                if ($node.children) {
                    foreach ($c in $node.children) { ConvertTo-BookmarkHtmlNodes $c ($indent + 1) $false }
                }
                [void]$sb.AppendLine("$pad</DL><p>")
            }
        }

        if ($json.roots.bookmark_bar) { ConvertTo-BookmarkHtmlNodes $json.roots.bookmark_bar 1 $true }
        if ($json.roots.other -and @($json.roots.other.children).Count -gt 0) { ConvertTo-BookmarkHtmlNodes $json.roots.other 1 $false }
        if ($json.roots.synced -and @($json.roots.synced.children).Count -gt 0) { ConvertTo-BookmarkHtmlNodes $json.roots.synced 1 $false }
        [void]$sb.AppendLine('</DL><p>')

        [IO.File]::WriteAllText($OutHtmlPath, $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
        return $script:urlCount
    } catch {
        return -1
    }
}

# ==============================================================================
# 1. CHROMIUM-BASED BROWSERS
# ==============================================================================
$chromiumBrowsers = @(
    @{ Name='Chrome';   Path="$env:LOCALAPPDATA\Google\Chrome\User Data" },
    @{ Name='Edge';     Path="$env:LOCALAPPDATA\Microsoft\Edge\User Data" },
    @{ Name='Brave';    Path="$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" },
    @{ Name='Vivaldi';  Path="$env:LOCALAPPDATA\Vivaldi\User Data" },
    @{ Name='Opera';    Path="$env:APPDATA\Opera Software\Opera Stable" },
    @{ Name='OperaGX';  Path="$env:APPDATA\Opera Software\Opera GX Stable" }
)

$chromiumFiles = @('Bookmarks','Bookmarks.bak','Preferences','Secure Preferences')

foreach ($b in $chromiumBrowsers) {
    if (-not (Test-Path -LiteralPath $b.Path)) { continue }

    # Opera stores profile files directly in root; others use Default / Profile N subfolders
    $profileDirs = @(
        if (Test-Path -LiteralPath (Join-Path $b.Path 'Bookmarks')) { Get-Item -LiteralPath $b.Path }
        Get-ChildItem -LiteralPath $b.Path -Directory | Where-Object { $_.Name -match '^(Default|Profile \d+)$' }
    )

    if ($profileDirs.Count -eq 0) { continue }

    $bDest = Join-Path $destRoot $b.Name
    New-Item -Path $bDest -ItemType Directory -Force | Out-Null

    $localState = Join-Path $b.Path 'Local State'
    if (Test-Path -LiteralPath $localState) { [void](Copy-FileShared $localState $bDest) }

    foreach ($pd in $profileDirs) {
        $pName = if ($pd.FullName -eq $b.Path) { 'Default' } else { $pd.Name }
        $pDest = Join-Path $bDest $pName
        New-Item -Path $pDest -ItemType Directory -Force | Out-Null

        foreach ($fn in $chromiumFiles) {
            $srcFile = Join-Path $pd.FullName $fn
            if (Test-Path -LiteralPath $srcFile) { [void](Copy-FileShared $srcFile $pDest) }
        }

        $bmPath = Join-Path $pd.FullName 'Bookmarks'
        $bmCount = 0
        if (Test-Path -LiteralPath $bmPath) {
            $htmlOut = Join-Path $pDest 'bookmarks_import.html'
            $bmCount = Export-ChromiumBookmarksHtml $bmPath $htmlOut
        }
        $backedUpCount++
        Write-Output ("[OK] {0} ({1}) -> {2} | Bookmarks exported: {3}" -f $b.Name, $pName, $pDest, $bmCount)
    }
}

# ==============================================================================
# 2. GECKO-BASED BROWSERS (Firefox, LibreWolf, Waterfox)
# ==============================================================================
$geckoBrowsers = @(
    @{ Name='Firefox';   Path="$env:APPDATA\Mozilla\Firefox\Profiles" },
    @{ Name='LibreWolf'; Path="$env:APPDATA\librewolf\Profiles" },
    @{ Name='Waterfox';  Path="$env:APPDATA\Waterfox\Profiles" }
)

$geckoFiles = New-Object System.Collections.Generic.List[string]
@('places.sqlite','favicons.sqlite','prefs.js','user.js') | ForEach-Object { [void]$geckoFiles.Add($_) }
if ($IncludeCredentials) {
    # Authentication-related files are opt-in only
    @('key4.db','logins.json') | ForEach-Object { [void]$geckoFiles.Add($_) }
}

foreach ($g in $geckoBrowsers) {
    if (-not (Test-Path -LiteralPath $g.Path)) { continue }
    $profiles = Get-ChildItem -LiteralPath $g.Path -Directory
    foreach ($pd in $profiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $pd.FullName 'places.sqlite'))) { continue }
        $pDest = Join-Path (Join-Path $destRoot $g.Name) $pd.Name
        New-Item -Path $pDest -ItemType Directory -Force | Out-Null

        foreach ($fn in $geckoFiles) {
            $srcFile = Join-Path $pd.FullName $fn
            if (Test-Path -LiteralPath $srcFile) { [void](Copy-FileShared $srcFile $pDest) }
        }
        $bmBakDir = Join-Path $pd.FullName 'bookmarkbackups'
        if (Test-Path -LiteralPath $bmBakDir) {
            $latest = Get-ChildItem -LiteralPath $bmBakDir -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($latest) { [void](Copy-FileShared $latest.FullName $pDest) }
        }
        $backedUpCount++
        Write-Output ("[OK] {0} ({1}) -> {2}" -f $g.Name, $pd.Name, $pDest)
    }
}

if ($backedUpCount -eq 0) {
    Write-Output "No browser profiles found to back up."
} else {
    Protect-BackupDir $destRoot
    $credNote = if ($IncludeCredentials) { ' (INCLUDES credentials - delete promptly after verification!)' } else { ' (credentials excluded)' }
    Write-Output ("`n=== BROWSER_BACKUP_DONE: {0} profile(s) saved to {1}{2} ===" -f $backedUpCount, $destRoot, $credNote)
    Write-Output "Access restricted to current user, SYSTEM, and Administrators. Delete this folder once verified."
}
