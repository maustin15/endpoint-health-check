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
$lastUpdate = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
$daysSince = (New-TimeSpan -Start $lastUpdate.InstalledOn -End (Get-Date)).Days
$results += [PSCustomObject]@{
    Check  = "Last Windows Update"
    Result = "$($lastUpdate.HotFixID) installed $daysSince days ago"
    Status = if ($daysSince -le 30) { "PASS" } else { "FAIL" }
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

$results | Format-Table -AutoSize -Wrap