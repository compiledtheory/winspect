# Winspect Hardening Report

**Date:** 2026-12-27  
**Scope:** All PowerShell scripts under `scripts/` (`audit/`, `cleanup/`, `report/`, `lib/`) and `scripts/remote/run-remote-ps1.sh`  
**Target environments:** Windows 7/8.1/10 Home, PowerShell 5.1, low-spec hardware (4 GB RAM, 5400 RPM HDD), non-English locales (`pl-PL` decimal comma, localized command output), non-elevated runs, missing WMI/CIM classes/cmdlets, hostile/corrupt JSON & HTML/XSS inputs.

## Verification Summary

| Suite | Result |
|---|---|
| Full test run (`tests/run-tests.ps1`) | **Modules=18 \| Passed=502 \| Failed=0 \| Skipped=0** |
| Encoding (`encoding.tests.ps1`) | **1/1 PASS** (all BOM-less `.ps1` files pure ASCII) |
| Syntax & approved verbs (`syntax.tests.ps1`) | **46/46 PASS** (all scripts clean) |
| Integration (`integration.tests.ps1`) | **4/4 PASS** (fixed pre-existing `[KEEP]` failure) |
| New hardening tests (`hardening-a/b/c/d`) | **380 assertions, 380 PASS, 0 FAIL, 0 SKIP** |

---

## Findings & Fixes by Area

### A. Core & Diagnostic Audit Scripts
Files: `audit-system.ps1`, `audit-extended.ps1`, `audit-health-metrics.ps1`, `audit-network-diag.ps1`, `audit-storage.ps1`, `audit-disk-space.ps1`, `audit-drivers.ps1`, `diagnose-disk.ps1`  
Tests: `tests/hardening-a-audit.tests.ps1` (**66 passed**)

- **HIGH — `-LiteralPath` vs `-Path`:** Fixed across `audit-system.ps1` and `audit-extended.ps1` so paths with `[` / `]` / special characters do not fail or glob.
- **HIGH — Safe XML/JSON parsing:** Event 100 boot-time XML parsing now uses `TryParse` with `InvariantCulture` (`audit-system.ps1`, `audit-health-metrics.ps1`); Chromium/Firefox extension JSON parsing wrapped in `try/catch` (`audit-extended.ps1`).
- **HIGH — Older Windows (Win 7/8.1) compatibility:** Added `Get-Command` guards and WMI fallbacks (`Get-PhysicalDisk` -> `Win32_DiskDrive`, `Get-Volume` -> `Win32_LogicalDisk`, `Get-NetIPConfiguration` -> `Win32_NetworkAdapterConfiguration`, `Resolve-DnsName` -> `[System.Net.Dns]::GetHostAddresses`, Defender cmdlets, `Get-ScheduledTask`, `Get-AppxPackage`).
- **HIGH — Polish/localized `vssadmin` parsing:** Updated `audit-disk-space.ps1` regex to match locale-independent numeric unit patterns (`:\s*[\d,\.]+\s*(?:B|KB|MB|GB|TB|%)`).
- **HIGH — False PnP error match (`$null -ne 0`):** Fixed `audit-drivers.ps1` filter to `$null -ne $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0`.
- **HIGH — Division-by-zero / null guards:** Added `$Count -le 0` guard and `Ping` disposal in `audit-network-diag.ps1`; null/empty path guards in `Get-DirSizeGB`, `Get-SubfolderSizes`, `Get-FolderMB`; `@(...)` wrapping for single-item results.
- **MED — `InvariantCulture` formatting & HDD bounds:** Replaced locale-dependent numeric formatting with `InvariantCulture` across text outputs; added `-MaxEvents 500` cap to `audit-drivers.ps1` Event Log query; switched `audit-health-metrics.ps1` idle CPU delta to match PID+Name, materialized `@($cpuSamples.ToArray())` outside `[ordered]@{}`, bumped `ConvertTo-Json -Depth 7`, and summed multi-process `Memory Compression`.
- **MED — Hardcoded paths & COM cleanup:** Replaced hardcoded `C:\` / `C:\Windows` with `$env:SystemDrive` / `$env:SystemRoot`; added `try/finally` + `ReleaseComObject` for `WScript.Shell`; avoided locale casing via `-in` comparison.

### B. Security Audit Scripts & Shared Library
Files: `common.ps1`, `audit-security-config.ps1`, `audit-network-exposure.ps1`, `audit-persistence.ps1`, `audit-app-hygiene.ps1`, `audit-security-events.ps1`  
Tests: `tests/hardening-b-helpers.tests.ps1` (**81 passed**), `tests/hardening-b-integration.tests.ps1` (**32 passed**)

- **HIGH — `common.ps1` JSON array unrolling:** Fixed `Write-Utf8Json` and `Write-AtomicJson` to use `[AllowEmptyCollection()]` + `ConvertTo-Json -InputObject` so empty and single-element arrays serialize correctly.
- **HIGH — Split Security event queries:** `audit-security-events.ps1` now queries `4625`, `4740`, `4720`, `4672` separately and remote `4624` via `-FilterXPath` (`LogonType=3|10`) so high-volume logon events cannot mask security alerts; flags capped queries and disabled logs.
- **HIGH — `audit-network-exposure.ps1` fallback & scope classification:** Added locale-independent `ConvertFrom-NetstatOutput` fallback when `Get-NetTCPConnection`/`Get-NetUDPEndpoint` are missing; rewrote `Get-BindingScope` with `[System.Net.IPAddress]::TryParse` (IPv6 loopback, `::ffff:127.x`, `::ffff:0.0.0.0`, zone IDs); excluded PID `0` from `UnknownOwner`; added 15s `Stopwatch` budget for per-rule firewall queries.
- **HIGH — `audit-persistence.ps1` path/service accuracy:** Fixed `Resolve-ExePath` for NT `\??\` prefix and unquoted paths with spaces; Run/RunOnce loop skips only the 5 real provider properties; narrowed `svchost.exe` exclusion to exact System32/SysWOW64 paths; added `ConvertFrom-SchtasksCsvRow` fallback, `-Force` Startup scan, `.lnk` argument checks, and UNC/access-denied safety.
- **MED — `audit-security-config.ps1`:** Fixed `GpoBoolean::NotConfigured` check (`-eq 'True'`), added registry fallbacks for Firewall profiles and Secure Boot, handled missing hotfix `InstalledOn` (`Info`), and guarded null Defender/BitLocker/SMBv1/UAC properties.
- **MED — `audit-app-hygiene.ps1`:** Added numeric `ConvertTo-ComparableVersion` / `Compare-AppVersion` helpers (fixing regex false positives like Python `3.11`), `ConvertFrom-WingetUpgradeLines` with 60s timeout, and User Shell Folders lookup for `Downloads`.
- **MED — `common.ps1` audit-only guard:** Added fail-safe `Test-AuditOnlyMode` and `Assert-NotAuditOnly` (any non-empty value except `0`/`false`/`no`/`off` is treated as audit-only).

### C. Cleanup, Backup, Migrate, Driver Update & Remote SSH Helper
Files: `cleanup-bloat.ps1`, `backup-state.ps1`, `backup-browsers.ps1`, `migrate-browser.ps1`, `update-drivers.ps1`, `scripts/remote/run-remote-ps1.sh`  
Tests: `tests/hardening-c-cleanup.tests.ps1` (**108 passed**)

- **HIGH — Root cause of `[KEEP]` integration failure (`cleanup-bloat.ps1`):** `Remove-UwpList` emitted `[KEEP]`/`[DRYRUN]` lines and `return $count` on stdout; Tier 1/2 wrapped calls in `[void](...)`, silently discarding all `[KEEP]` lines. Switched to `$script:LastUwpRemovedCount` and removed `[void](...)`.
- **HIGH — `update-drivers.ps1` SYSTEM worker EoP:** Restricted `$workDir` ACLs via SID-based `icacls.exe` before writing `worker.ps1` executed as `NT AUTHORITY\SYSTEM`, wrapped task/dir lifecycle in `try/finally`, moved off hardcoded `C:\Windows\Temp`, and exited non-zero on failure/timeout.
- **HIGH — `run-remote-ps1.sh` injection & cleanup:** Quoted extra arguments (rejecting newlines and unsafe `cmd.exe` metacharacters), added leading-dash check + `--` before `$TARGET`, guarded `python3` availability, added `RANDOM` entropy to temp filenames, and added `trap cleanup EXIT INT TERM`.
- **HIGH — `cleanup-bloat.ps1` uninstaller & exclusion safety:** Fixed `Resolve-ExclusionList` regex to reject CR/LF/NUL (`[\x00-\x08\x0A-\x1F]`); added `Invoke-UninstallerWithTimeout` optional `ArgumentList`, `try/catch`, `$Sec >= 1` guard, and `taskkill /T /F` tree kill; iterated `@($pkg)` individually; added `$script:ProtectedServices` / `$script:ProtectedUwpPatterns` hard guards.
- **MED — `backup-state.ps1` / `backup-browsers.ps1`:** Guarded/created `$BackupRoot`, added minimum free disk space checks (5 MB / 10 MB), added `Copy-FileShared` fallback for locked browser files, replaced `System.Web` dependency with `[System.Net.WebUtility]::HtmlEncode`, switched to `-LiteralPath`.
- **MED — `migrate-browser.ps1`:** Anchored `Test-OwnedByBrowser` regex to command-line start (prevents spoofed `--target=...chrome.exe`) and hardened `RemoveOld` process launch/tree-kill.

### D. Report, History, Manifest & Audit-Only Orchestrator
Files: `generate-report.ps1`, `manage-history.ps1`, `manage-manifest.ps1`, `run-audit-only.ps1`  
Tests: `tests/hardening-d-manifest.tests.ps1` (**21 passed**), `tests/hardening-d-history.tests.ps1` (**22 passed**), `tests/hardening-d-report.tests.ps1` (**20 passed**), `tests/hardening-d-audit.tests.ps1` (**30 passed**)

- **HIGH — `generate-report.ps1` XSS & culture hardening:** Fixed unescaped network-diag/thermal/KPI/compare interpolations; added `ToD`/`ToI`/`FmtNum`/`ClampPct`/`FmtDate` (`InvariantCulture`, NaN/Inf safe, `0..100` clamped CSS/SVG widths); added fallback to `%TEMP%\winspect-reports` if output path is unwritable.
- **HIGH — `run-audit-only.ps1` process isolation & timeout:** Executed child scripts via `System.Diagnostics.Process` with async stdout/stderr, `-StepTimeoutSeconds` (default 900), and `taskkill /T /F` on timeout; added `ConvertFrom-NoisyJson`; marked exit-0 missing/empty/corrupt JSON as `failed`; moved `WINSPECT_AUDIT_ONLY` set inside `try/finally` with GUID temp cleanup.
- **HIGH — `manage-manifest.ps1` / `manage-history.ps1` PS 5.1 & integrity fixes:** Moved `$RunsDir` default resolution out of `param()` (PS 5.1 leaves `$PSScriptRoot` empty there under `-File`); blocked approved-plan hash deletion in `Assert-PlanIntegrity`; added named `Mutex` locks for concurrent updates; added run-id collision suffixing; added corrupt history recovery (`.corrupt.*` quarantine) and `-MaxSnapshots` cap (default 200); renamed `Ensure-ObjectProperty` to approved verb `Get-OrCreateProperty`.

---

## Remaining Minor Follow-Ups (Future Work)
- **Adopt `Test-AuditOnlyMode` / `Assert-NotAuditOnly` in cleanup scripts:** `cleanup-bloat.ps1`, `backup-state.ps1`, `backup-browsers.ps1`, `migrate-browser.ps1`, and `update-drivers.ps1` currently check `$env:WINSPECT_AUDIT_ONLY -eq '1'` inline; switching to the new helpers in `common.ps1` will also block values like `' 1'` or `'true'`.
- **Harden `common.ps1` JSON IO helpers:** Use GUID temp filenames and higher default `-Depth` in `Write-AtomicJson`, and add BOM/corrupt-file tolerance in `Read-JsonFile` / `Import-SectionJson` so a corrupt standalone section JSON cannot abort `generate-report.ps1`.
