# Audit Catalog (Step 2 Reference)

All audits are **read-only**. Core audits always run; optional analyses run only when the user selects them (mark declined ones `skipped` in the manifest).

## Core Audits (Always Run)

1. [audit-system.ps1](../scripts/audit/audit-system.ps1) — Specs, top 15 CPU/RAM processes, disk health, Registry uninstall keys, startup/Run/UWP tasks, scheduled tasks, running services, temp/Startup folders, removable UWP apps, last boot time.
2. [audit-extended.ps1](../scripts/audit/audit-extended.ps1) — Browser extensions, proxy/`hosts`/DNS hygiene, targeted disk breakdown, Power Plan & Visual FX, RAM/SSD upgrade readiness.
3. [audit-health-metrics.ps1](../scripts/audit/audit-health-metrics.ps1) — **Always run in both normal and audit-only modes** so every run captures identical baseline metrics: memory pressure, commit %, idle CPU, 30-day reliability crashes, laptop battery health, boot duration, and **CPU/GPU temperatures** (LibreHardwareMonitor/OpenHardwareMonitor WMI → ACPI thermal zone → `nvidia-smi`; unavailable sensors are labeled, never guessed). Save `-JsonOut runs/<target>_<run_id>_metrics_before.json`.
4. [audit-network-diag.ps1](../scripts/audit/audit-network-diag.ps1) — Local gateway vs. DNS vs. external connectivity & packet loss, active adapters, TCP state inventory, proxy, Wi-Fi signal, anomalies. Save `-JsonOut runs/<target>_<run_id>_netdiag.json` to feed `generate-report.ps1 -NetworkDiagPath`.
5. [audit-storage.ps1](../scripts/audit/audit-storage.ps1) — Disk response times, R/W throughput, SMART attributes & SSD remaining life where supported, partitions/filesystems, NTFS/storage reliability events; unsupported metrics explicitly labeled. Save `-JsonOut runs/<target>_<run_id>_storage.json` to feed `generate-report.ps1 -StorageDiagPath`.

## Optional Analyses (Ask the User)

| Analysis | Script | Run-audit-only flag | Report feed (`generate-report.ps1`) |
|---|---|---|---|
| **Targeted Disk-Space Analysis** — largest folders, game/browser/GPU caches, `hiberfil.sys`, Recycle Bin, Shadow Storage, files > 500 MB (never recursive `C:\`) | [audit-disk-space.ps1](../scripts/audit/audit-disk-space.ps1) | `-IncludeDiskSpace` | — |
| **Driver Health & Age** — errored PnP devices (`ConfigManagerErrorCode != 0`), unsigned drivers, outdated key drivers (> 3 yrs), Event Log errors. Never auto-uninstall working drivers; install only official Microsoft Update drivers via [update-drivers.ps1](../scripts/cleanup/update-drivers.ps1) after `-DryRun` approval (checks `BatteryStatus.PowerOnline` before `-IncludeFirmware`). | [audit-drivers.ps1](../scripts/audit/audit-drivers.ps1) | `-IncludeDrivers` | — |
| **100% Disk Diagnostic** — locale-independent live per-process disk I/O, disk-heavy services, pagefile pressure, Defender state, SMART/NTFS errors | [diagnose-disk.ps1](../scripts/audit/diagnose-disk.ps1) | `-IncludeDiskDiag` | — |
| **Network Exposure Security Audit** — listening TCP/UDP sockets, owning process/PID/service/path, binding scope (Localhost / LAN-Bound / All-Interfaces), inbound Allow firewall rules, flagged management/unexpected listeners. *A listening port is not automatically externally accessible; firewall rules, profiles, routing, and NAT determine actual exposure.* | [audit-network-exposure.ps1](../scripts/audit/audit-network-exposure.ps1) | `-IncludeNetworkExposure` | `-NetworkExposurePath` |
| **Windows Security Configuration Audit** — Defender RTP/signatures, Firewall profiles, UAC, Secure Boot, BitLocker, recent Windows updates, SMBv1, RDP/NLA, Remote Assistance, PowerShell execution policy (informational only) | [audit-security-config.ps1](../scripts/audit/audit-security-config.ps1) | `-IncludeSecurityConfig` | `-SecurityConfigPath` |
| **Persistence Mechanisms Audit** — Registry Run/RunOnce, Startup folders, scheduled tasks, auto-start services, WMI event subscriptions, Winlogon configuration, executable signatures, unusual paths/LOLBins | [audit-persistence.ps1](../scripts/audit/audit-persistence.ps1) | `-IncludePersistence` | `-PersistencePath` |
| **Application & Vulnerability Hygiene** — installed software inventory, remote access tools, PUPs, offline EOL/known-risk version checks (optional `-CheckUpdates` via `winget`), unsigned executables in sensitive folders, browser extensions | [audit-app-hygiene.ps1](../scripts/audit/audit-app-hygiene.ps1) | `-IncludeAppHygiene` | `-AppHygienePath` |
| **Event-Based Security Monitoring** — time-bounded (`-DaysBack`) failed logons (`4625`), remote logons (`4624` type 3/10), lockouts (`4740`), new local accounts (`4720`), privilege assignments (`4672`), Defender detections, Firewall changes; reports exact inspected logs and time ranges | [audit-security-events.ps1](../scripts/audit/audit-security-events.ps1) | `-IncludeSecurityEvents` | `-SecurityEventsPath` |

## Audit-Only Shortcut

If the user chose Audit-Only, run `run-audit-only.ps1` appending **only** the optional flags the user selected, then skip directly to reporting (do **not** run Steps 3–5):

```powershell
.\scripts\audit\run-audit-only.ps1 -AuditOnly -CpuSampleSeconds 30 -DaysBack 30
# Add only user-selected flags, e.g.:
#   -IncludeDiskSpace -IncludeDrivers -IncludeDiskDiag -IncludeNetworkExposure `
#   -IncludeSecurityConfig -IncludePersistence -IncludeAppHygiene -IncludeSecurityEvents
```

Elevation note: without Administrator rights, Secure Boot, BitLocker, inbound firewall rules, boot-time history, some security event logs, and disk-space scans may be reported as `Unavailable`. Recommend an elevated re-run when coverage matters.

## Flag for Review

- **PUPs/scareware:** Restoro, CCleaner, Avast/AVG leftovers, McAfee WebAdvisor, Pokki, Candy Crush.
- **OEM bloat:** Lenovo/HP/Dell promo suites, CyberLink.
- **EOL / heavy startup:** Flash, AIR, legacy Skype, OneDrive auto-start, Edge Startup Boost.
- **Hidden UWP hogs:** Phone Link, Cortana, Bing/Xbox/3D/MixedReality/FeedbackHub/Maps/Copilot, `CompatTelRunner`.
