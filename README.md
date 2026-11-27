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
| System Uptime | No restart in 14+ days |
| Critical Services | Defender, Firewall, EventLog, DNS Client or BFE stopped |
| System Errors | More than 10 critical/error events in 24h |
| Network | DNS or internet unreachable |

## How to run

```powershell
.\HealthCheck.ps1          # audit this PC, saves output\HOSTNAME.json
.\New-SampleFleet.ps1      # create 5 simulated devices with planted problems
.\New-FleetDashboard.ps1   # build dashboard.html from sample-data
```

Run as Administrator for the BitLocker check.

## How it works

Each device writes one JSON file. The dashboard reads every file and marks a
device Unhealthy if any check fails, Unknown if a check could not be read,
and Healthy otherwise. A failure outranks an unknown.

## Dashboard

![Fleet dashboard](docs/dashboard.png)

**Live demo:** https://maustin15.github.io/endpoint-health-check/

## Try it on your PC

Download **EndpointHealthCheck.exe** from the [latest release](https://github.com/maustin15/endpoint-health-check/releases/latest) and double-click it. It runs the 10 checks on your PC (read-only, no admin needed), adds the 5 sample devices, and opens the dashboard in your browser.

Windows shows a SmartScreen warning because the EXE isn't code-signed. Click **More info**, then **Run anyway**.

To rebuild the EXE: `Install-Module ps2exe -Scope CurrentUser`, then `.\Build-Exe.ps1`.
