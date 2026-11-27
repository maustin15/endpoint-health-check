# Endpoint Health Check
# Audits a Windows machine and flags issues

$results = @()

# Check 1: Operating system and last restart
$os = Get-CimInstance Win32_OperatingSystem
$results += [PSCustomObject]@{
    Check  = "Operating System"
    Result = "$($os.Caption) (build $($os.BuildNumber)), last restart $($os.LastBootUpTime)"
    Status = "INFO"
}

# Check 2: Last Windows update (FAIL if older than 30 days)
try {
    $lastUpdate = Get-HotFix -ErrorAction Stop | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if (-not $lastUpdate) { throw "No hotfix dates found" }
    $daysSince = (New-TimeSpan -Start $lastUpdate.InstalledOn -End (Get-Date)).Days
    $results += [PSCustomObject]@{
        Check  = "Last Windows Update"
        Result = "$($lastUpdate.HotFixID) installed $daysSince days ago"
        Status = if ($daysSince -le 30) { "PASS" } else { "FAIL" }
    }
} catch {
    $results += [PSCustomObject]@{ Check = "Last Windows Update"; Result = "Could not read update history"; Status = "UNKNOWN" }
}

# Check 3: Disk space (FAIL if under 15% free)
$disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"
foreach ($disk in $disks) {
    $percentFree = [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1)
    $freeGB = [math]::Round($disk.FreeSpace / 1GB, 1)
    $results += [PSCustomObject]@{
        Check  = "Disk Space ($($disk.DeviceID))"
        Result = "$freeGB GB free ($percentFree%)"
        Status = if ($percentFree -ge 15) { "PASS" } else { "FAIL" }
    }
}

# Check 4: Windows Firewall (FAIL if any profile is off)
$profiles = Get-NetFirewallProfile
$offProfiles = $profiles | Where-Object { -not $_.Enabled }
$results += [PSCustomObject]@{
    Check  = "Windows Firewall"
    Result = ($profiles | ForEach-Object { "$($_.Name): $(if ($_.Enabled) { 'On' } else { 'Off' })" }) -join ", "
    Status = if ($offProfiles) { "FAIL" } else { "PASS" }
}

# Check 5: Windows Defender (FAIL if real-time protection is off or definitions are older than 7 days)
try {
    $defender = Get-MpComputerStatus -ErrorAction Stop
    $sigAge = (New-TimeSpan -Start $defender.AntivirusSignatureLastUpdated -End (Get-Date)).Days
    $results += [PSCustomObject]@{
        Check  = "Windows Defender"
        Result = "Real-time protection $(if ($defender.RealTimeProtectionEnabled) { 'On' } else { 'Off' }), definitions $sigAge days old"
        Status = if ($defender.RealTimeProtectionEnabled -and $sigAge -le 7) { "PASS" } else { "FAIL" }
    }
} catch {
    $results += [PSCustomObject]@{
        Check  = "Windows Defender"
        Result = "Could not read Defender status"
        Status = "UNKNOWN"
    }
}

# Check 6: BitLocker on C: (requires Administrator)
try {
    $bitlocker = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
    $results += [PSCustomObject]@{
        Check  = "BitLocker (C:)"
        Result = "Protection $($bitlocker.ProtectionStatus), $($bitlocker.EncryptionPercentage)% encrypted"
        Status = if ($bitlocker.ProtectionStatus -eq "On") { "PASS" } else { "FAIL" }
    }
} catch {
    $results += [PSCustomObject]@{
        Check  = "BitLocker (C:)"
        Result = "Run PowerShell as Administrator to check"
        Status = "UNKNOWN"
    }
}
# Check 7: Uptime (FAIL if not restarted in 14+ days, since updates often need a restart)
$uptimeDays = (New-TimeSpan -Start $os.LastBootUpTime -End (Get-Date)).Days
$results += [PSCustomObject]@{
    Check  = "System Uptime"
    Result = "$uptimeDays days since last restart"
    Status = if ($uptimeDays -lt 14) { "PASS" } else { "FAIL" }
}

# Check 8: Critical services (FAIL if any are not running)
$criticalServices = @("WinDefend", "mpssvc", "EventLog", "Dnscache", "BFE")
$stopped = foreach ($name in $criticalServices) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne "Running") { $name }
}
$results += [PSCustomObject]@{
    Check  = "Critical Services"
    Result = if ($stopped) { "Not running: $($stopped -join ', ')" } else { "All $($criticalServices.Count) running" }
    Status = if ($stopped) { "FAIL" } else { "PASS" }
}

# Check 9: System event log errors in the last 24 hours (FAIL if more than 10)
$errors = Get-WinEvent -FilterHashtable @{ LogName = "System"; Level = 1, 2; StartTime = (Get-Date).AddHours(-24) } -ErrorAction SilentlyContinue
$errorCount = @($errors).Count
$results += [PSCustomObject]@{
    Check  = "System Errors (24h)"
    Result = "$errorCount critical or error events"
    Status = if ($errorCount -le 10) { "PASS" } else { "FAIL" }
}

# Check 10: Network connectivity (FAIL if DNS or internet is down)
$dnsOk = [bool](Resolve-DnsName "microsoft.com" -ErrorAction SilentlyContinue)
$pingOk = Test-Connection -ComputerName "8.8.8.8" -Count 2 -Quiet
$results += [PSCustomObject]@{
    Check  = "Network Connectivity"
    Result = "DNS $(if ($dnsOk) { 'OK' } else { 'Failed' }), Internet $(if ($pingOk) { 'OK' } else { 'Failed' })"
    Status = if ($dnsOk -and $pingOk) { "PASS" } else { "FAIL" }
}
$results | Format-Table -AutoSize -Wrap
# Save results as JSON for the fleet dashboard
$outDir = Join-Path $PSScriptRoot "output"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$report = [PSCustomObject]@{
    Hostname  = $env:COMPUTERNAME
    Timestamp = (Get-Date).ToString("s")
    Checks    = $results
}
$report | ConvertTo-Json -Depth 3 | Out-File (Join-Path $outDir "$env:COMPUTERNAME.json") -Encoding utf8
Write-Host "Saved results to $outDir"
