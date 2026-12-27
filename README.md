# winspect

A read-first agent skill and PowerShell toolkit for auditing, diagnosing 100% disk usage, and safely debloating Windows 7/8.1/10/11 PCs **locally** or **over plain SSH** — hardened for low-spec hardware (dual-core CPUs, 4 GB RAM, 5400 RPM HDDs), non-English locales, and hostile inputs.

## Quick Start

### Audit-Only Mode (Zero System Changes)

`run-audit-only.ps1` sets `WINSPECT_AUDIT_ONLY=1` to block all backup/cleanup/driver-install scripts and generates a consolidated standalone HTML report (up to **6 tabs**: Overview with Checks & Posture, Performance with CPU/GPU thermals, Findings, System & Network, Security, and Compare) in `Documents\winspect-reports\`.

```powershell
.\scripts\audit\run-audit-only.ps1 -AuditOnly -IncludeDiskSpace -IncludeDrivers -IncludeDiskDiag -CpuSampleSeconds 30 -DaysBack 30
# Security audits are opt-in:
#   -IncludeNetworkExposure -IncludeSecurityConfig -IncludePersistence -IncludeAppHygiene -IncludeSecurityEvents
```

![Sample HTML report — System Health Metrics preview](docs/report-preview.png)

### Local Debloat (Elevated PowerShell)

```powershell
.\scripts\audit\audit-system.ps1
.\scripts\audit\audit-extended.ps1
.\scripts\cleanup\backup-state.ps1
.\scripts\cleanup\backup-browsers.ps1

# Preview first, then run approved switches with exclusions
.\scripts\cleanup\cleanup-bloat.ps1 -Tier1PUPs -Tier2OEM -Tier3UWPAndTelemetry -ThrottleDefenderAndHDD -ClearTemp -Exclude HPPrinterControl,OneNote -DryRun
```

### Remote SSH (Linux/macOS → Windows)

After enabling OpenSSH Server on the target (see [references/ssh-setup.md](./references/ssh-setup.md)):

```bash
ssh -MNf -o ControlPath=/tmp/ssh-win-audit.sock <user>@<host>
./scripts/remote/run-remote-ps1.sh <user>@<host> ./scripts/audit/audit-system.ps1
ssh -O exit -o ControlPath=/tmp/ssh-win-audit.sock <user>@<host>
```

*(On a Windows controller, follow the `-EncodedCommand` key setup in [references/ssh-setup.md](./references/ssh-setup.md).)*

### As an Agent Skill

Clone into your skills directory (e.g., `~/.gemini/config/skills/winspect`). The agent follows [SKILL.md](./SKILL.md): asks **local or remote**, whether to run **audit-only**, audits before changing anything, saves a resumable manifest, and waits for approval.

## Safety Boundaries & Hardening

- **Never touched:** Windows Defender real-time protection, Windows Update core, browser profiles/passwords/bookmarks, OneDrive files, Spotlight/lock screen backgrounds, essential Store apps, personal files, and working hardware drivers.
- **Hardened execution:** No recursive `C:\` scans or `Win32_Product` queries; bounded Event Log queries; child-process and uninstaller timeouts with tree kill; Win 7/8.1 `Get-Command` guards and WMI/CLI fallbacks; locale-independent (`InvariantCulture`) parsing/formatting for non-English Windows (e.g. `pl-PL`); ACL-locked SYSTEM temp dirs; named `Mutex` locking on manifests/history; XSS-escaped HTML reports; SHA-256 checked run manifests. See [docs/hardening/hardening-report.md](./docs/hardening/hardening-report.md).
- **Opt-in only:** Disk-space deletions, Microsoft Update driver installs (`update-drivers.ps1`), and browser migration (`migrate-browser.ps1`).

## Layout

| Path | Purpose |
|---|---|
| `SKILL.md` | Agent runbook (pre-flight, safety rules, 6-step workflow) |
| `references/` | On-demand docs: `audits-catalog.md`, `plan-and-scoring.md`, `cleanup-reference.md`, `verify-and-report.md`, `manifest-schema.md`, `ssh-setup.md`, `browser-migration.md` |
| `scripts/audit/` | `run-audit-only.ps1` orchestrator plus `audit-*.ps1` (system, extended, health metrics with CPU/GPU temps, network/storage diagnostics, disk space, drivers, network exposure, security config/events, persistence, app hygiene) and `diagnose-disk.ps1` |
| `scripts/cleanup/` | `cleanup-bloat.ps1` (tiered cleanup with `-DryRun` and verified `-Exclude`), `backup-state.ps1`, `backup-browsers.ps1`, `update-drivers.ps1`, `migrate-browser.ps1` |
| `scripts/report/` | `generate-report.ps1` (consolidated 6-tab HTML report), `manage-manifest.ps1` (atomic, resumable `runs/*.json`), `manage-history.ps1` (`runs/history_<host>.json` snapshots) |
| `scripts/lib/` | Shared helpers (`common.ps1`: JSON I/O, machine identity, audit-only guard) |
| `scripts/remote/` | `run-remote-ps1.sh` (SSH ControlMaster helper for Linux/macOS) |
| `docs/hardening/` | Detailed audit & hardening findings (`hardening-report.md`) |

## Tests

18 test modules / 502 assertions covering syntax, approved verbs, ASCII encoding, exclusions, manifests, history, XSS/report fuzzing, integration, and hardening (hostile inputs, `pl-PL` locale, non-elevated runs, timeouts, injection guards):

```powershell
.\tests\run-tests.ps1
.\tests\run-tests.ps1 -Filter hardening
```
