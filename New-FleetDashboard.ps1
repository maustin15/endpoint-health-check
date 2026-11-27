# Builds an HTML fleet compliance dashboard from device JSON files
param(
    [string]$DataPath = (Join-Path $PSScriptRoot "sample-data"),
    [string]$OutFile  = (Join-Path $PSScriptRoot "dashboard.html")
)
$devices = @(Get-ChildItem $DataPath -Filter *.json | ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json })

$healthy = 0; $unhealthy = 0; $unknown = 0
$rows = foreach ($d in $devices) {
    $s = @($d.Checks | ForEach-Object { $_.Status })
    if ($s -contains "FAIL") { $state = "Unhealthy"; $unhealthy++ }
    elseif ($s -contains "UNKNOWN") { $state = "Unknown"; $unknown++ }
    else { $state = "Healthy"; $healthy++ }
    $issues = ($d.Checks | Where-Object { $_.Status -in "FAIL","UNKNOWN" } | ForEach-Object { "$($_.Check) ($($_.Status))" }) -join ", "
    if (-not $issues) { $issues = "None" }
    "<tr><td>$($d.Hostname)</td><td class='$state'>$state</td><td>$issues</td><td>$($d.Timestamp)</td></tr>"
}

$checkNames = $devices[0].Checks | Where-Object { $_.Status -ne "INFO" } | ForEach-Object { $_.Check }
$checkRows = foreach ($c in $checkNames) {
    $pass = @($devices | Where-Object { ($_.Checks | Where-Object Check -eq $c).Status -eq "PASS" }).Count
    $pct = [math]::Round($pass / $devices.Count * 100)
    "<tr><td>$c</td><td>$pass / $($devices.Count)</td><td><div class='bar'><div style='width:$pct%'></div></div> $pct%</td></tr>"
}

$total = $devices.Count
$compliance = [math]::Round($healthy / $total * 100)
$html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Fleet Health</title>
<style>
body{font-family:Segoe UI,Arial;margin:30px;background:#f4f6f8;color:#222}
.cards{display:flex;gap:16px;margin-bottom:24px}
.card{background:#fff;padding:16px 24px;border-radius:8px;box-shadow:0 1px 3px #0002}
.card b{display:block;font-size:32px}
table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:24px}
th,td{padding:8px 12px;border-bottom:1px solid #ddd;text-align:left}
.Healthy{color:#1a7f37;font-weight:bold}.Unhealthy{color:#c62828;font-weight:bold}.Unknown{color:#b26a00;font-weight:bold}
.bar{display:inline-block;width:150px;height:10px;background:#eee}.bar div{height:10px;background:#1a7f37}
</style></head><body>
<h1>Endpoint Fleet Health</h1><p>Generated $(Get-Date -Format "yyyy-MM-dd HH:mm") from $total devices</p>
<div class="cards">
<div class="card">Compliance<b>$compliance%</b></div>
<div class="card">Healthy<b class="Healthy">$healthy</b></div>
<div class="card">Unhealthy<b class="Unhealthy">$unhealthy</b></div>
<div class="card">Unknown<b class="Unknown">$unknown</b></div>
</div>
<h2>Compliance by check</h2><table><tr><th>Check</th><th>Passing</th><th>Rate</th></tr>$($checkRows -join "")</table>
<h2>Devices</h2><table><tr><th>Device</th><th>State</th><th>Issues</th><th>Last report</th></tr>$($rows -join "")</table>
</body></html>
"@
$html | Out-File $OutFile -Encoding utf8
Write-Host "Dashboard saved to $OutFile"
