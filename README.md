# Endpoint Health Check

A PowerShell toolkit that audits Windows endpoints against security and
health baselines, then rolls results up into a fleet compliance dashboard,
similar in spirit to Intune or SCCM compliance reporting.

## What it checks

| Check | Fails when |
|---|---|
| Last Windows Update | No update in 30 days |
| Disk Space | Under 15% free |
| Windows Firewall | Any profile off |
| Windows Defender | Real-time off or definitions over 7 days old |
| BitLocker | C: not protected |
| TPM and Secure Boot | TPM missing or not ready, or Secure Boot off |
| Local Administrators | More than 1 enabled admin account besides the built-in Administrator (counts only, no names) |
| System Uptime | No restart in 14+ days |
| Critical Services | Defender, Firewall, EventLog, DNS Client or BFE stopped |
| System Errors | More than 10 critical/error events in 24h |
| Network | DNS or internet unreachable |
| Pending Reboot | Windows is waiting for a restart to finish installing updates |

Operating system and build are also reported for inventory, but not scored.

## How to run

```powershell
.\HealthCheck.ps1          # audit this PC, saves output\HOSTNAME.json
.\New-SampleFleet.ps1      # create 5 simulated devices with planted problems
.\New-FleetDashboard.ps1   # build dashboard.html from sample-data
```

Run as Administrator for the BitLocker and TPM / Secure Boot checks.

## How it works

Each device writes one JSON file. The dashboard reads every file and marks a
device Unhealthy if any check fails, Unknown if a check could not be read,
and Healthy otherwise. A failure outranks an unknown.

## Dashboard

![Fleet dashboard](docs/dashboard.png)

### Desktop app

The EXE scans the PC it runs on and shows the results in a native window. You can rescan or export an HTML report.

![Endpoint Health Check app](docs/app.png)

**Live demo:** https://maustin15.github.io/endpoint-health-check/

## Try it on your PC

Download the latest **EndpointHealthCheck** EXE from [Releases](https://github.com/maustin15/endpoint-health-check/releases/latest) and double-click it. It asks for administrator rights (so BitLocker and TPM can be read; choose No to run without them), runs the 13 read-only checks on your PC, and shows the results in a small window with a Healthy / Unhealthy badge and a risk score. **Export HTML report** saves the full dashboard for your PC.

Windows shows a SmartScreen warning because the EXE isn't code-signed. Click **More info**, then **Run anyway**.

To rebuild the EXE: `Install-Module ps2exe -Scope CurrentUser`, then `.\Build-Exe.ps1 -Version 1.3.0`.
