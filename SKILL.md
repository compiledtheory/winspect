---
name: winspect
description: >-
  Read-only auditing, 100% disk diagnostics, and safe tiered debloating of
  Windows 10/11 PCs (especially low-spec laptops with 4 GB RAM or mechanical
  HDDs) over plain SSH or locally via PowerShell. Use when the user asks to
  audit, speed up, diagnose 100% disk/CPU usage, remove PUPs/bloatware/telemetry,
  or clean startup items on a Windows machine.
---

# Windows PC Audit & Debloat Skill

A safe, read-first workflow for diagnosing and debloating Windows 7/8.1/10/11 machines
**either directly on the current PC (Local Mode) or over plain SSH (Remote Mode)**,
hardened for low-spec hardware (slow CPUs, 4 GB RAM, 5400 RPM mechanical HDDs),
non-English locales, and PowerShell 5.1.

## Core Safety Rules

1. **Audit first, never modify without approval:** Always run the read-only
   audit first, summarize findings and a health score, and get user confirmation
   before uninstalling or disabling anything.
2. **Protect constrained & older hardware:** Never run recursive `C:\` scans, never query
   `Win32_Product` (triggers MSI repair storms), never trigger full antivirus
   scans, and avoid `winget list` if its source index sync stalls on a slow HDD.
   Scripts include Win 7/8.1 `Get-Command` guards / WMI fallbacks, bounded Event Log
   reads, `InvariantCulture` parsing for non-English locales, and child-process
   timeouts (`-StepTimeoutSeconds` in `run-audit-only.ps1`).
3. **Safety boundaries:**
   - **Never touch:** Windows Defender real-time protection, Windows Update core, browser profiles/bookmarks/passwords, OneDrive files, lock screen / Windows Spotlight backgrounds (do **not** set `BackgroundAccessApplications\GlobalUserDisabled = 1`), or essential Store apps (Store, Calculator, Photos, Paint, Snipping Tool, Camera, Sticky Notes, Language Packs, codecs).
   - **Never touch during standard cleanup (opt-in with explicit approval only):** Personal files (only surface large files in `audit-disk-space.ps1` and delete only if explicitly approved) and hardware drivers (never uninstall working drivers; only install official Microsoft Update drivers via `update-drivers.ps1` or remove confirmed errored ghost devices when explicitly approved).
4. **Prevent SSH hangs & local mis-execution:**
   - Do **not** pipe scripts to `powershell -Command -` over Windows OpenSSH (can hang waiting for stdin EOF).
   - On a Windows controller, build remote PowerShell commands in a here-string and send them via UTF-16LE Base64 `-EncodedCommand` (see [references/ssh-setup.md](./references/ssh-setup.md)).
   - Always wrap uninstallers with a per-process timeout (`WaitForExit`) so hidden GUI prompts never hang Session 0.
   - Prefer `Disable-ScheduledTask` / `Unregister-ScheduledTask` over `schtasks.exe /Change`.

## References (Load Only When Needed)

| File | Load when |
|---|---|
| [references/audits-catalog.md](./references/audits-catalog.md) | Choosing audits (Step 2): core/optional audit list, scripts, flags, report feeds, audit-only shortcut, elevation notes, flag-for-review list. |
| [references/plan-and-scoring.md](./references/plan-and-scoring.md) | Drafting the cleanup plan (Steps 3–4): health score heuristic, plan file layout, approval gate, pre-cleanup snapshots. |
| [references/cleanup-reference.md](./references/cleanup-reference.md) | Running cleanup (Step 5): `cleanup-bloat.ps1` switch table, exclusion integrity gate, `chkdsk` modes. |
| [references/verify-and-report.md](./references/verify-and-report.md) | Closing out (Step 6): after-metrics, history snapshots, HTML report generation and tabs, reboot/chkdsk, backup deletion. |
| [references/manifest-schema.md](./references/manifest-schema.md) | Manifest JSON schema, resume checks, SHA-256 plan integrity, completion semantics. |
| [references/ssh-setup.md](./references/ssh-setup.md) | Remote Mode OpenSSH setup (Capability + verified MSI fallback), `-EncodedCommand` key setup, ControlMaster, teardown. |
| [references/browser-migration.md](./references/browser-migration.md) | Opt-in `migrate-browser.ps1` workflow (Brave, LibreWolf, Firefox). |
| [docs/hardening/hardening-report.md](./docs/hardening/hardening-report.md) | Detailed hardening audit, edge-case fixes, and test coverage (18 modules, 502 assertions). |

---

## Pre-Flight (Run Before Any Step)

### Pre-Flight A: Skill Update Check (Non-Blocking, Approval-Required)

Check whether the skill's local directory is a Git repository:

```bash
git -C "<skill-dir>" fetch --quiet origin
git -C "<skill-dir>" rev-list --left-right --count HEAD...origin/main   # prints: <ahead> <behind>
git -C "<skill-dir>" status --porcelain
```

- **Never automatically pull** and **never discard local changes**.
- If not a Git repo, `origin` is unreachable, or `git fetch` fails, **skip and continue**.
- **`0 0`** — up to date. **`0 >0`** (clean tree) — report incoming commit count and ask before running `pull --ff-only`. **`>0 0`** — local commits exist; do not pull. **`>0 >0`** — warn histories have diverged and ask how to reconcile. If `status --porcelain` is non-empty, warn about uncommitted edits and do not pull.

### Pre-Flight B: Ask Mode, Check Existing Runs, Then Create Manifest

**Ask the user first — do not create a manifest until the mode is confirmed:**

1. **Existing runs (`./runs/`):** If manifests (`runs/<target>_<run_id>.json`) exist, summarize target, mode, status, and completed/pending steps, and ask whether to **resume an existing run** or **start a new run**.
2. **Execution mode** (unless already specified by the user):
   - **Local Mode (Current PC):** Runs PowerShell scripts directly in elevated PowerShell on this machine. Skip **Step 1** (mark `openssh_setup` as `skipped`).
   - **Remote Mode (SSH):** Runs against another Windows PC over plain SSH. Follow **Step 1** and [references/ssh-setup.md](./references/ssh-setup.md).
3. **Audit-Only option (separate from Local/Remote):** Ask whether the user wants a **read-only Audit-Only run** (works in either mode via `run-audit-only.ps1 -AuditOnly`, which sets `WINSPECT_AUDIT_ONLY=1` to block all mutating/backup scripts).
4. **Optional analyses:** Ask which to include — disk space, drivers, 100% disk diagnostic, network exposure, security config, persistence, app hygiene, security events. Details, scripts, and flags: [references/audits-catalog.md](./references/audits-catalog.md). *(`audit-health-metrics.ps1`, including CPU/GPU temps, always runs.)*
5. **Create or resume the manifest** (using the chosen `-Mode`):
   - **Audit-Only runs:** Skip `manage-manifest.ps1 -Action new` — `run-audit-only.ps1` creates its own `audit-only` manifest automatically.
   - **Standard runs:**
     ```powershell
     # New run (replace 'local' with 'remote' for Remote Mode)
     .\scripts\report\manage-manifest.ps1 -Action new -Mode <local|remote> -Target <target>
     # Resume existing run
     .\scripts\report\manage-manifest.ps1 -Action resume -ManifestPath .\runs\<file>.json
     ```
   See [references/manifest-schema.md](./references/manifest-schema.md) for schema and completion rules.

---

## Step 1: Remote OpenSSH Setup & Connection (Remote Mode Only)

Skip in **Local Mode**. For **Remote Mode**, load and follow [references/ssh-setup.md](./references/ssh-setup.md):
- **Audit-Only rule:** Never install OpenSSH Server automatically during an audit-only run — only connect over SSH if OpenSSH Server is already configured on the target PC.
- Target PC bootstrap (standard debloat only): `Add-WindowsCapability` (preferred) or GitHub Win32-OpenSSH MSI (with mandatory Authenticode signature + SHA-256 check before install).
- Controller connection: Linux/macOS `ControlMaster` + [run-remote-ps1.sh](./scripts/remote/run-remote-ps1.sh), or Windows SSH key auth built in a here-string and sent with **`-EncodedCommand`**.

---

## Step 2: Read-Only Audits

Run the core audits first (`audit-system`, `audit-extended`, `audit-health-metrics`, `audit-network-diag`, `audit-storage`), then any user-selected optional analyses; mark declined optional steps as `skipped` in the manifest. Full script list, `-JsonOut` conventions, and report feeds: [references/audits-catalog.md](./references/audits-catalog.md).

**Audit-Only shortcut:** run `run-audit-only.ps1 -AuditOnly -CpuSampleSeconds 30 -DaysBack 30` plus **only** the `-Include*` flags the user selected, then skip directly to reporting (do **not** run Steps 3–5).

Flag PUPs/scareware, OEM bloat, EOL/heavy startup items, and hidden UWP hogs for review (lists in the catalog).

---

## Step 3: Draft & Approve the Cleanup Plan

Score the machine (relative 0–100 heuristic), save the **before** snapshot, write `runs/<target>_<run_id>_plan.md` (Universally Beneficial / Workload-Dependent Opt-In / Explicitly Preserved), and present it. **Do not modify the PC until approved.** Details: [references/plan-and-scoring.md](./references/plan-and-scoring.md).

## Step 4: Pre-Cleanup Snapshots

Run [backup-state.ps1](./scripts/cleanup/backup-state.ps1) (restore point + state JSON) and [backup-browsers.ps1](./scripts/cleanup/backup-browsers.ps1) (bookmarks/preferences only; `Login Data` never copied). Details: [references/plan-and-scoring.md](./references/plan-and-scoring.md).

---

## Step 5: Tiered Cleanup (After Approval)

Load [references/cleanup-reference.md](./references/cleanup-reference.md) for the full switch table and exclusion integrity gate. Preview with `-DryRun` first if desired, then run approved switches with `-Exclude` / `-ExcludeFile` for every protected item in `plan.keep`:

```powershell
.\scripts\cleanup\cleanup-bloat.ps1 -Tier1PUPs -Tier2OEM -Tier3UWPAndTelemetry -ThrottleDefenderAndHDD -ClearTemp -Exclude HPPrinterControl,OneNote
```

**Manifest rule:** Never mark a cleanup step `done` unless `cleanup-bloat.ps1` exited `0` and exclusion verification passed. Record `failed` or `interrupted` otherwise.

*(For optional browser migration/replacement with Brave, LibreWolf, or Firefox, load [references/browser-migration.md](./references/browser-migration.md). Never run browser migration as part of standard cleanup.)*

---

## Step 6: Verify, Report & Close Out

Re-run `audit-health-metrics.ps1` (after snapshot), record `metrics.after` via `manage-history.ps1`, enforce completion semantics, generate the HTML report with `generate-report.ps1`, recommend a reboot, and delete temporary browser backups only after the user confirms all four checks. Full procedure, commands, report tabs, and `chkdsk` guidance: [references/verify-and-report.md](./references/verify-and-report.md).
