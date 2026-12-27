# Health Score & Cleanup Plan (Step 3 Reference)

## Health Score (Internal, Relative 0–100 Heuristic)

Start at 100 and deduct consistently **before and after** for:
- `C:` headroom < 15–20%
- Temp buildup
- Startup/task clutter
- Active PUP/OEM/telemetry hogs
- Errored PnP devices / Event Log errors

Record `metrics.before` in the manifest and save the comparable **before** snapshot:

```powershell
.\scripts\report\manage-history.ps1 -Action add -Kind debloat-before -ManifestPath .\runs\<file>.json -HealthMetricsPath .\runs\<target>_<run_id>_metrics_before.json -HealthScore <score> -CFreeGb <gb> -CFreePct <pct> -CaptureSystemState
```

## Plan File

Save the machine-specific plan to `runs/<target>_<run_id>_plan.md`, separating:

- **Universally Beneficial** — PUPs/scareware, telemetry/`DiagTrack`, Delivery Optimization P2P, temp cleanup.
- **Workload / Hardware-Dependent (Opt-In)** — `SysMain` only on HDDs, `WSearch` on struggling HDDs, `OneDrive` auto-start, Defender 15% idle-only throttling vs. defaults.
- **Explicitly Preserved (`plan.keep`)** — items that must never be touched (e.g. HP Printer Control, OneNote).

## Approval Gate

Present the plan to the user. **Do not modify the PC until approved.** Once approved, update the manifest with `-ApprovePlan`, `-PlanSwitches`, `-PlanKeep`, and `create_plan = done`. See [manifest-schema.md](./manifest-schema.md) for the schema and SHA-256 plan-integrity rules.

## Pre-Cleanup Snapshots (Step 4)

1. **System rollback:** [backup-state.ps1](../scripts/cleanup/backup-state.ps1) — System Restore Point + `Desktop\SystemStateBackup_<timestamp>.json` with original service `StartType`s, `Run` keys, and Defender preferences.
2. **Browser snapshot:** [backup-browsers.ps1](../scripts/cleanup/backup-browsers.ps1) — bookmarks + preferences + Chromium `bookmarks_import.html` in `Desktop\BrowserBackup_<timestamp>\`; skips caches; `Login Data` is **never** copied; Gecko credential files `key4.db`/`logins.json` are excluded unless `-IncludeCredentials` is explicitly requested. ACLs are restricted to current user, `SYSTEM`, and `Administrators`.
