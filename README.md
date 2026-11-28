# Endpoint Health Check

A PowerShell toolkit that audits Windows endpoints against 13 security and
health checks, then rolls the results up into a fleet compliance dashboard,
similar in spirit to Intune or SCCM compliance reporting.

**[View the live demo](https://maustin15.github.io/endpoint-health-check/)** Â· **[Download the app](https://github.com/maustin15/endpoint-health-check/releases/latest)**

![Fleet dashboard](docs/dashboard.png)

## Desktop app

The EXE scans the PC it runs on and shows the results in a native window,
with a Healthy / Unhealthy badge, a risk score, and a one-line reason.
You can rescan or export an HTML report.

![Endpoint Health Check app](docs/app.png)

## Try it

**Option 1: Live demo (nothing to install).**
Open the [live demo](https://maustin15.github.io/endpoint-health-check/) to explore a 6-device fleet: 5 simulated devices plus 1 real scan.

**Option 2: Run the app on your PC.**
1. Download the latest **EndpointHealthCheck** EXE from [Releases](https://github.com/maustin15/endpoint-health-check/releases/latest).
2. Double-click it and choose **Yes** when Windows asks for admin rights. Admin is needed to read BitLocker and TPM.
3. If SmartScreen warns you (the EXE isn't code-signed), click **More info**, then **Run anyway**.

All checks are read-only. Nothing on your PC is changed.

**Option 3: Run the PowerShell scripts.**
1. Click **Code**, then **Download ZIP**, and extract it.
2. Open PowerShell **as Administrator** and run:

```powershell
cd "$HOME\Downloads\endpoint-health-check-main"
Set-ExecutionPolicy -Scope Process Bypass -Force   # this window only
.\HealthCheck.ps1          # audit this PC, saves output\HOSTNAME.json
.\New-SampleFleet.ps1      # create 5 simulated devices with planted problems
.\New-FleetDashboard.ps1   # build dashboard.html from sample-data
```

## What it checks

| Check | Severity | Fails when |
|---|---|---|
| Last Windows Update | Critical | No update in 30 days |
| Windows Firewall | Critical | Any profile off |
| Windows Defender | Critical | Real-time off or definitions over 7 days old |
| BitLocker | Critical | C: not protected |
| TPM and Secure Boot | Critical | TPM missing or not ready, or Secure Boot off |
| Disk Space | High | Under 15% free |
| Critical Services | High | Defender, Firewall, EventLog, DNS Client or BFE stopped |
| Network | High | DNS or internet unreachable |
| Local Administrators | High | More than 1 enabled admin besides the built-in Administrator (counts only, no names) |
| Pending Reboot | Medium | Windows is waiting for a restart to finish installing updates |
| System Uptime | Medium | No restart in 14+ days |
| System Errors | Medium | More than 10 critical/error events in 24h |

Operating system and build are also reported for inventory, but not scored.

## How it works

Each device writes one JSON file. The dashboard reads every file and marks a
device **Unhealthy** if any check fails, **Unknown** if a check could not be
read, and **Healthy** otherwise. A failure outranks an unknown, just like a
compliance policy: one critical gap is enough to flag a device.

The risk score adds each failed check's weight (Critical 10, High 5,
Medium 2). A check that could not be read counts half.

## Rebuilding the EXE

```powershell
Install-Module ps2exe -Scope CurrentUser
.\Build-Exe.ps1 -Version 1.3.1
```
