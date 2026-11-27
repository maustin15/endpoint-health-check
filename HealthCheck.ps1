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

$results | Format-Table -AutoSize -Wrap