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

# Check 11: Pending reboot (FAIL if Windows is waiting for a restart to finish installing changes)
$pendingReasons = @()
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") { $pendingReasons += "Component servicing" }
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") { $pendingReasons += "Windows Update" }
$renames = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($renames) { $pendingReasons += "File rename operations" }
$results += [PSCustomObject]@{
    Check  = "Pending Reboot"
    Result = if ($pendingReasons) { "Restart pending: $($pendingReasons -join ', ')" } else { "No restart pending" }
    Status = if ($pendingReasons) { "FAIL" } else { "PASS" }
}

# Check 12: TPM and Secure Boot (FAIL if either is off; needs Administrator and a UEFI PC to read)
try {
    $tpm = Get-Tpm -ErrorAction Stop
    $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop
    $tpmText = if (-not $tpm.TpmPresent) { "not found" } elseif ($tpm.TpmReady) { "ready" } else { "present but not ready" }
    $results += [PSCustomObject]@{
        Check  = "TPM and Secure Boot"
        Result = "TPM $tpmText, Secure Boot $(if ($secureBoot) { 'On' } else { 'Off' })"
        Status = if ($tpm.TpmPresent -and $tpm.TpmReady -and $secureBoot) { "PASS" } else { "FAIL" }
    }
} catch {
    $results += [PSCustomObject]@{ Check = "TPM and Secure Boot"; Result = "Run as Administrator on a UEFI PC to check"; Status = "UNKNOWN" }
}

# Check 13: Local administrators (FAIL if more than 1 enabled account besides the built-in Administrator)
# Only the count is reported, never account names, so results are safe to share
try {
    try {
        $admins = @(foreach ($m in Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop) {
            if ($m.ObjectClass -ne "User" -or $m.SID.Value -like "*-500") { continue }
            $localUser = Get-LocalUser -SID $m.SID -ErrorAction SilentlyContinue
            if ($localUser -and -not $localUser.Enabled) { continue }
            $m.SID.Value
        })
    } catch {
        # Get-LocalGroupMember fails on some PCs signed in with Microsoft or Entra accounts, so fall back to ADSI
        $group = [ADSI]"WinNT://./Administrators,group"
        $admins = @(foreach ($m in @($group.Invoke("Members"))) {
            try {
                $type = $m.GetType()
                $sidBytes = $type.InvokeMember("objectSid", "GetProperty", $null, $m, $null)
                $sid = (New-Object Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
                if ($type.InvokeMember("Class", "GetProperty", $null, $m, $null) -ne "User" -or $sid -like "*-500") { continue }
                $flags = 0
                try { $flags = $type.InvokeMember("UserFlags", "GetProperty", $null, $m, $null) } catch { }
                if ($flags -band 2) { continue }   # 2 = account disabled
                $sid
            } catch { }
        })
    }
    $results += [PSCustomObject]@{
        Check  = "Local Administrators"
        Result = "$($admins.Count) enabled admin account$(if ($admins.Count -ne 1) { 's' }) besides the built-in Administrator"
        Status = if ($admins.Count -gt 1) { "FAIL" } else { "PASS" }
    }
} catch {
    $results += [PSCustomObject]@{ Check = "Local Administrators"; Result = "Could not read the Administrators group"; Status = "UNKNOWN" }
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
