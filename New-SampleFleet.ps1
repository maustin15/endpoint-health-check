# Creates 5 simulated devices with planted problems
# Same JSON shape as HealthCheck.ps1, with realistic results, so the dashboard can't tell fake from real
$root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$outDir = Join-Path $root "sample-data"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$now = Get-Date

$checkNames = "Operating System","Last Windows Update","Disk Space (C:)","Windows Firewall","Windows Defender",
              "BitLocker (C:)","System Uptime","Critical Services","System Errors (24h)","Network Connectivity",
              "Pending Reboot","TPM and Secure Boot","Local Administrators"

# Each device lists only its planted problems; everything else reports a healthy baseline
$fleet = @(
    @{ Hostname = "LAPTOP-HR01"; OS = "Windows 11 Enterprise"; Build = 22631; Uptime = 2; MinutesAgo = 6
       Disk = "141.8 GB free (59.6%)"; Problems = @{} }
    @{ Hostname = "LAPTOP-FIN02"; OS = "Windows 11 Enterprise"; Build = 22631; Uptime = 4; MinutesAgo = 11
       Disk = "96.3 GB free (40.5%)"; Problems = @{
           "Last Windows Update" = "KB5031356 installed 47 days ago", "FAIL"
           "BitLocker (C:)"      = "Protection Off, 0% encrypted", "FAIL"
           "TPM and Secure Boot" = "TPM ready, Secure Boot Off", "FAIL" } }
    @{ Hostname = "DESKTOP-OPS03"; OS = "Windows 10 Enterprise"; Build = 19045; Uptime = 38; MinutesAgo = 9
       Disk = ""; Problems = @{
           "Disk Space (C:)" = "8.2 GB free (3.4%)", "FAIL"
           "System Uptime"   = "38 days since last restart", "FAIL"
           "Pending Reboot"  = "Restart pending: Windows Update, Component servicing", "FAIL" } }
    @{ Hostname = "LAPTOP-DEV04"; OS = "Windows 11 Pro"; Build = 26100; Uptime = 1; MinutesAgo = 3
       Disk = "212.4 GB free (44.7%)"; Problems = @{
           "Windows Firewall"  = "Domain: On, Private: Off, Public: Off", "FAIL"
           "Windows Defender"  = "Real-time protection Off, definitions 12 days old", "FAIL"
           "Critical Services" = "Not running: WinDefend, mpssvc", "FAIL"
           "Local Administrators" = "3 enabled admin accounts besides the built-in Administrator", "FAIL" } }
    @{ Hostname = "KIOSK-LOB05"; OS = "Windows 10 Enterprise LTSC"; Build = 19044; Uptime = 6; MinutesAgo = 132
       Disk = "71.5 GB free (61.2%)"; Problems = @{
           "BitLocker (C:)"       = "Run PowerShell as Administrator to check", "UNKNOWN"
           "TPM and Secure Boot"  = "Run as Administrator on a UEFI PC to check", "UNKNOWN"
           "Network Connectivity" = "DNS Failed, Internet Failed", "FAIL" } }
)

foreach ($dev in $fleet) {
    $boot = $now.AddDays(-$dev.Uptime).AddHours(-3)
    $baseline = @{
        "Operating System"     = "Microsoft $($dev.OS) (build $($dev.Build)), last restart $boot", "INFO"
        "Last Windows Update"  = "KB5046617 installed 9 days ago", "PASS"
        "Disk Space (C:)"      = $dev.Disk, "PASS"
        "Windows Firewall"     = "Domain: On, Private: On, Public: On", "PASS"
        "Windows Defender"     = "Real-time protection On, definitions 0 days old", "PASS"
        "BitLocker (C:)"       = "Protection On, 100% encrypted", "PASS"
        "System Uptime"        = "$($dev.Uptime) days since last restart", "PASS"
        "Critical Services"    = "All 5 running", "PASS"
        "System Errors (24h)"  = "$($dev.Uptime % 4 + 1) critical or error events", "PASS"
        "Network Connectivity" = "DNS OK, Internet OK", "PASS"
        "Pending Reboot"       = "No restart pending", "PASS"
        "TPM and Secure Boot"  = "TPM ready, Secure Boot On", "PASS"
        "Local Administrators" = "1 enabled admin account besides the built-in Administrator", "PASS"
    }
    $checks = foreach ($c in $checkNames) {
        $r = if ($dev.Problems.ContainsKey($c)) { $dev.Problems[$c] } else { $baseline[$c] }
        [PSCustomObject]@{ Check = $c; Result = $r[0]; Status = $r[1] }
    }
    [PSCustomObject]@{
        Hostname  = $dev.Hostname
        Timestamp = $now.AddMinutes(-$dev.MinutesAgo).ToString("s")
        Checks    = $checks
    } | ConvertTo-Json -Depth 3 | Out-File (Join-Path $outDir "$($dev.Hostname).json") -Encoding utf8
}
Write-Host "Created $($fleet.Count) sample devices in $outDir"
