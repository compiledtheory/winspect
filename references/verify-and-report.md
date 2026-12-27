# Verify, Report & Close Out (Step 6 Reference)

1. **Re-run metrics:** [audit-health-metrics.ps1](../scripts/audit/audit-health-metrics.ps1) with `-JsonOut runs/<target>_<run_id>_metrics_after.json`, and re-check free RAM, free `C:` space, Defender RTP, CPU/GPU temps, and remaining flagged services/tasks.
2. **Record & save the after snapshot** via [manage-history.ps1](../scripts/report/manage-history.ps1). Mark `verify_health = done` only if all checks passed; enforce completion semantics (`status = "completed"` only when zero non-skipped steps are `failed`, `interrupted`, or unresolved `in_progress`):
   ```powershell
   .\scripts\report\manage-history.ps1 -Action add -Kind debloat-after -ManifestPath .\runs\<file>.json -HealthMetricsPath .\runs\<target>_<run_id>_metrics_after.json -HealthScore <score> -CFreeGb <gb> -CFreePct <pct> -CaptureSystemState
   ```
3. **Generate the HTML report** via [generate-report.ps1](../scripts/report/generate-report.ps1) (auto-discovers `runs/history_<hostname>.json` to render the **Compare** tab across saved runs):
   - Standard debloat report: `.\scripts\report\generate-report.ps1 -ManifestPath <manifest.json> -HealthMetricsPath <metrics.json>`
   - Combined report (Before/After + audit tabs): add `-AuditPayloadPath <payload.json>` (without `-AuditOnly`).
   - Audit-only report: `-AuditPayloadPath <payload.json> -AuditOnly`.
   - Default output: `Documents\winspect-reports\<manifest_basename>_report.html` (collision-safe; `-OutPath` overrides).
   - **Report tabs:** Overview (KPIs, key findings, system snapshot incl. CPU/GPU temps, audit coverage, score breakdown, posture) · Performance · Findings · System & Network · Security · Compare.
4. Flag any timed-out uninstallers for 1-click removal in *Settings → Apps*.
5. Recommend a **reboot**. For filesystem checks, distinguish `chkdsk C:` (read-only), `chkdsk C: /scan` (online NTFS scan), and `chkdsk C: /f` (offline repair — **only** when corruption requiring offline repair is reported; see [cleanup-reference.md](./cleanup-reference.md)).
6. **Delete temporary sensitive backups** (`Desktop\BrowserBackup_*`) only after the user confirms all four checks: (1) Windows boots normally, (2) browsers work, (3) bookmarks are present, and (4) the filesystem is healthy.
7. *(Remote Mode only)* Close the ControlMaster socket and optionally disable temporary SSH (see [ssh-setup.md](./ssh-setup.md)).
