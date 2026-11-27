# Creates 5 simulated devices with planted problems
$outDir = Join-Path $PSScriptRoot "sample-data"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$checkNames = "Operating System","Last Windows Update","Disk Space (C:)","Windows Firewall","Windows Defender","BitLocker (C:)","System Uptime","Critical Services","System Errors (24h)","Network Connectivity"
$devices = @{
    "LAPTOP-HR01"  = @{}
    "LAPTOP-FIN02" = @{ "BitLocker (C:)" = "FAIL"; "Last Windows Update" = "FAIL" }
    "DESKTOP-OPS03"= @{ "Disk Space (C:)" = "FAIL"; "System Uptime" = "FAIL" }
    "LAPTOP-DEV04" = @{ "Windows Firewall" = "FAIL"; "Windows Defender" = "FAIL"; "Critical Services" = "FAIL" }
    "KIOSK-LOB05"  = @{ "BitLocker (C:)" = "UNKNOWN"; "Network Connectivity" = "FAIL" }
}
foreach ($name in $devices.Keys) {
    $checks = foreach ($c in $checkNames) {
        $status = if ($devices[$name].ContainsKey($c)) { $devices[$name][$c] } elseif ($c -eq "Operating System") { "INFO" } else { "PASS" }
        [PSCustomObject]@{ Check = $c; Result = "Simulated"; Status = $status }
    }
    [PSCustomObject]@{ Hostname = $name; Timestamp = (Get-Date).ToString("s"); Checks = $checks } |
        ConvertTo-Json -Depth 3 | Out-File (Join-Path $outDir "$name.json") -Encoding utf8
}
Write-Host "Created $($devices.Count) sample devices in $outDir"