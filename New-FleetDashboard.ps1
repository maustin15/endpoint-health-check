# Builds an enterprise-style HTML fleet compliance dashboard from device JSON files
# v2: severity-weighted checks, compliance ring, top issues, filterable device table
# Output is one self-contained HTML file (no internet or external libraries needed)
# Usage: .\New-FleetDashboard.ps1 [-DataPath <folder of device JSON>] [-OutFile <html path>]
param(
    [string]$DataPath,
    [string]$OutFile
)
# Default to the script's folder; fall back to the current folder when $PSScriptRoot is empty (e.g. compiled to .exe)
$root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $DataPath) { $DataPath = Join-Path $root "sample-data" }
if (-not $OutFile)  { $OutFile  = Join-Path $root "dashboard.html" }

# Baseline policy: one row per check with its pass rule and severity.
# The severity says how much a failure matters (security controls are Critical) and is shown on the page.
$policy = @(
    @{ Name = "Last Windows Update";  Match = "Last Windows Update";  Severity = "Critical"; Rule = "Latest update installed within 30 days" }
    @{ Name = "Windows Firewall";     Match = "Windows Firewall";     Severity = "Critical"; Rule = "Domain, Private and Public profiles all on" }
    @{ Name = "Windows Defender";     Match = "Windows Defender";     Severity = "Critical"; Rule = "Real-time protection on, definitions 7 days old or newer" }
    @{ Name = "BitLocker";            Match = "BitLocker*";           Severity = "Critical"; Rule = "BitLocker protection on for C:" }
    @{ Name = "TPM and Secure Boot";  Match = "TPM and Secure Boot";  Severity = "Critical"; Rule = "TPM present and ready, Secure Boot on (needs a UEFI PC)" }
    @{ Name = "Disk Space";           Match = "Disk Space*";          Severity = "High";     Rule = "At least 15% free on every local drive; each drive gets its own row, e.g. Disk Space (C:)" }
    @{ Name = "Critical Services";    Match = "Critical Services";    Severity = "High";     Rule = "Defender, Firewall, Event Log, DNS Client and BFE running" }
    @{ Name = "Network Connectivity"; Match = "Network Connectivity"; Severity = "High";     Rule = "DNS resolves and the internet is reachable" }
    @{ Name = "Local Administrators"; Match = "Local Administrators"; Severity = "High";     Rule = "At most 1 enabled admin account besides the built-in Administrator" }
    @{ Name = "Pending Reboot";       Match = "Pending Reboot";       Severity = "Medium";   Rule = "No restart waiting to finish installing updates or changes" }
    @{ Name = "System Uptime";        Match = "System Uptime";        Severity = "Medium";   Rule = "Restarted within the last 14 days" }
    @{ Name = "System Errors (24h)";  Match = "System Errors*";       Severity = "Medium";   Rule = "10 or fewer critical or error events in 24 hours" }
    @{ Name = "Operating System";     Match = "Operating System";     Severity = "Info";     Rule = "Reported for inventory (OS and build), not scored" }
)
function Get-Severity([string]$Check) {
    foreach ($p in $policy) { if ($Check -like $p.Match) { return $p.Severity } }
    return "Medium"
}
function Enc([object]$Text) { [System.Net.WebUtility]::HtmlEncode([string]$Text) }
$weight = @{ Critical = 10; High = 5; Medium = 2; Info = 0 }

# Windows PowerShell 5.1 quirk: without this, ConvertTo-Json can write arrays as {value, Count}
Remove-TypeData System.Array -ErrorAction SilentlyContinue

$files = @(Get-ChildItem -Path $DataPath -Filter *.json -ErrorAction SilentlyContinue)
if ($files.Count -eq 0) { Write-Error "No device JSON files found in $DataPath"; return }

$fleet = foreach ($f in $files) {
    $d = Get-Content $f.FullName -Raw | ConvertFrom-Json
    $checks = @(foreach ($c in @($d.Checks)) {
        [PSCustomObject]@{
            Check    = [string]$c.Check
            Result   = [string]$c.Result
            Status   = [string]$c.Status
            Severity = Get-Severity $c.Check
        }
    })

    # Device state: any FAIL = Unhealthy, else any UNKNOWN = Unknown, else Healthy
    $statuses = @($checks | ForEach-Object { $_.Status })
    if ($statuses -contains "FAIL") { $state = "Unhealthy" }
    elseif ($statuses -contains "UNKNOWN") { $state = "Unknown" }
    else { $state = "Healthy" }

    # Risk score: full weight for a failed check, half weight for one we could not read
    $risk = 0
    foreach ($c in $checks) {
        if ($c.Status -eq "FAIL") { $risk += $weight[$c.Severity] }
        elseif ($c.Status -eq "UNKNOWN") { $risk += [math]::Ceiling($weight[$c.Severity] / 2) }
    }

    # Plain-language reason for the state, shown under the state pill
    $failed = @($checks | Where-Object { $_.Status -eq "FAIL" } | Sort-Object { $weight[$_.Severity] } -Descending)
    $unread = @($checks | Where-Object { $_.Status -eq "UNKNOWN" } | Sort-Object { $weight[$_.Severity] } -Descending)
    $list = { param($items) ($items | ForEach-Object { "$($_.Check) - $($_.Severity)" }) -join ", " }
    $plural = { param($n) if ($n -ne 1) { "s" } }
    $reason = if ($failed.Count -and $unread.Count) { "Because $($failed.Count) check$(& $plural $failed.Count) failed and $($unread.Count) could not be read: " + (& $list $failed) + "; could not read: " + (& $list $unread) }
              elseif ($failed.Count -eq 1) { "Because 1 check failed: " + (& $list $failed) }
              elseif ($failed.Count -gt 1) { "Because $($failed.Count) checks failed: " + (& $list $failed) }
              elseif ($unread.Count -eq 1) { "Because 1 check could not be read: " + (& $list $unread) }
              elseif ($unread.Count -gt 1) { "Because $($unread.Count) checks could not be read: " + (& $list $unread) }
              else { "All checks passed" }

    # Inventory: OS caption and build come from the Operating System check
    $osCheck = $checks | Where-Object { $_.Check -eq "Operating System" } | Select-Object -First 1
    $os = if ($osCheck) { ($osCheck.Result -split ', last restart')[0] } else { "" }

    $ts = $d.Timestamp
    if ($ts -is [datetime]) { $ts = $ts.ToString("s") }

    [PSCustomObject]@{
        Hostname  = [string]$d.Hostname
        RealScan  = [bool]$d.RealScan   # true for a device scanned by HealthCheck.ps1 on real hardware
        Timestamp = [string]$ts
        OS        = $os
        State     = $state
        Reason    = $reason
        Risk      = [int]$risk
        Checks    = $checks
    }
}

# Say where the data came from, e.g. "1 real scan + sample data"
$realN = @($fleet | Where-Object { $_.RealScan }).Count
$source = if (-not $realN) { Split-Path $DataPath -Leaf }
          elseif ($realN -eq @($fleet).Count) { "$realN real scan$(if ($realN -ne 1) { 's' })" }
          else { "$realN real scan$(if ($realN -ne 1) { 's' }) + sample data" }

# Hand the results to the page as JSON; the page draws the charts and handles filtering
$payload = [PSCustomObject]@{
    Generated = (Get-Date).ToString("yyyy-MM-dd HH:mm")
    Source    = $source
    Devices   = @($fleet)
}
$json = (ConvertTo-Json -InputObject $payload -Depth 5 -Compress) -replace '</', '<\/'

$head = @'
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Endpoint Health Console</title>
<script>try{var t=localStorage.getItem('ehc-theme');if(t==='light'||t==='dark'){document.documentElement.setAttribute('data-theme',t);}}catch(e){}</script>
<style>
:root{--bg:#eef1f5;--panel:#fff;--ink:#1c2533;--muted:#647083;--line:#e2e6ec;--head:#0e1a2b;--head2:#16263d;
--pass:#1f9d61;--fail:#d9453b;--unk:#e3a008;--accent:#2f6fde;--crit:#b4232c;--high:#d9711c;--med:#5b6b82;
--panel2:#f7f9fc;--ink2:#34425a;--soft:#eef2f8;--soft-line:#dbe2ec;--seg-on:var(--head2);--chipf-bg:#fdecea;--chipf-line:#f6c9c4;--chipf-ink:#962a22;--chipu-bg:#fff6dc;--chipu-line:#f3e0a3;--chipu-ink:#7a5800;color-scheme:light}
/* Dark theme: follows the system setting unless Light is picked, or forced by picking Dark */
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#0b1220;--panel:#131c2b;--panel2:#18233a;--ink:#e3e8f0;--ink2:#c3cddc;--muted:#8e9bb0;--line:#26324a;--soft:#1c2840;--soft-line:#2c3a55;--seg-on:var(--accent);--pass:#2fb573;--fail:#e5574d;--chipf-bg:#3a1d1f;--chipf-line:#6b2b2b;--chipf-ink:#f3a59d;--chipu-bg:#3a2f12;--chipu-line:#6b5420;--chipu-ink:#f0cf73;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#0b1220;--panel:#131c2b;--panel2:#18233a;--ink:#e3e8f0;--ink2:#c3cddc;--muted:#8e9bb0;--line:#26324a;--soft:#1c2840;--soft-line:#2c3a55;--seg-on:var(--accent);--pass:#2fb573;--fail:#e5574d;--chipf-bg:#3a1d1f;--chipf-line:#6b2b2b;--chipf-ink:#f3a59d;--chipu-bg:#3a2f12;--chipu-line:#6b5420;--chipu-ink:#f0cf73;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 "Segoe UI",system-ui,Arial,sans-serif}
header{background:linear-gradient(90deg,var(--head),var(--head2));color:#fff;padding:0 28px;height:60px;display:flex;align-items:center;gap:14px;border-bottom:3px solid var(--accent)}
header .logo{width:30px;height:30px}
header h1{font-size:17px;font-weight:600;margin:0;letter-spacing:.2px}
header .sub{color:#9fb0c8;font-size:12px;margin-left:2px}
header .meta{margin-left:auto;display:flex;gap:22px;font-size:12px;color:#9fb0c8}
header .meta b{color:#fff;font-weight:600;margin-left:4px}
main{padding:22px 28px 30px;max-width:1500px;margin:0 auto}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px 20px}
.panel h2{font-size:13px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);margin:0 0 14px;font-weight:600}
.kpis{display:grid;grid-template-columns:1.6fr repeat(4,1fr);gap:16px;margin-bottom:16px}
.ringcard{display:flex;align-items:center;gap:22px}
.ring{width:132px;height:132px;flex:none}
.ring .pct{font-size:26px;font-weight:700;fill:var(--ink)}
.ring .lbl{font-size:10px;fill:var(--muted);letter-spacing:.6px}
.legend{display:grid;gap:8px;font-size:13px}
.legend span.dot{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:8px;vertical-align:-1px}
.legend b{display:inline-block;min-width:22px}
.kpi .v{font-size:30px;font-weight:700;margin-top:4px}
.kpi .s{color:var(--muted);font-size:12px}
.kpi.bad .v{color:var(--fail)} .kpi.warn .v{color:#b37d00} .kpi.good .v{color:var(--pass)}
.grid2{display:grid;grid-template-columns:1.5fr 1fr;gap:16px;margin-bottom:16px}
.sevgroup{margin-bottom:12px}
.sevhead{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted);margin:4px 0 6px}
.why{font-size:11px;color:var(--muted);margin-top:4px;max-width:240px;white-space:normal;line-height:1.35}
.pill{display:inline-block;font-size:11px;font-weight:600;padding:2px 8px;border-radius:999px;color:#fff;white-space:nowrap}
.sev-Critical{background:var(--crit)} .sev-High{background:var(--high)} .sev-Medium{background:var(--med)}
.st-PASS,.st-Healthy{background:var(--pass)} .st-FAIL,.st-Unhealthy{background:var(--fail)} .st-UNKNOWN,.st-Unknown{background:var(--unk);color:#3b2a00} .st-INFO{background:#8a96a8}
.crow{display:grid;grid-template-columns:190px 1fr 92px;align-items:center;gap:12px;padding:5px 0}
.crow .name{font-size:13px}
.sbar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line)}
.sbar i{display:block;height:100%}
.crow .num{text-align:right;font-variant-numeric:tabular-nums;font-size:12px;color:var(--muted)}
.crow .num b{color:var(--ink);font-size:13px}
.issues{list-style:none;margin:0;padding:0}
.issues li{display:grid;grid-template-columns:28px 1fr auto;gap:10px;align-items:start;padding:10px 0;border-bottom:1px solid var(--line)}
.issues li:last-child{border-bottom:0}
.issues .rank{width:24px;height:24px;border-radius:6px;background:var(--soft);color:var(--muted);font-weight:700;display:grid;place-items:center;font-size:12px}
.issues .t{font-weight:600}
.issues .hosts{margin-top:4px;display:flex;flex-wrap:wrap;gap:5px}
.chip{font-size:11px;padding:1px 7px;border-radius:5px;background:var(--soft);color:var(--ink2);border:1px solid var(--soft-line);white-space:nowrap}
.chip.f{background:var(--chipf-bg);border-color:var(--chipf-line);color:var(--chipf-ink)}
.chip.u{background:var(--chipu-bg);border-color:var(--chipu-line);color:var(--chipu-ink)}
.issues .cnt{font-size:12px;color:var(--muted);text-align:right;white-space:nowrap}
.empty{color:var(--muted);padding:8px 0}
[hidden]{display:none!important}
.sev-Info{background:#8a96a8}
.real{display:inline-block;margin-left:8px;font-size:10px;font-weight:700;letter-spacing:.4px;text-transform:uppercase;padding:1px 6px;border-radius:4px;color:var(--accent);border:1px solid var(--accent);vertical-align:1px}
table.plain{min-width:0}
.static{margin-bottom:16px}
.static p{margin:0 0 14px}
.baseline{margin-top:16px}
.baseline td:first-child{font-weight:600;white-space:nowrap}
.toolbar{display:flex;align-items:center;gap:12px;margin-bottom:12px;flex-wrap:wrap}
.toolbar h2{margin:0 auto 0 0}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.seg button{border:0;background:var(--panel);padding:6px 12px;font:inherit;font-size:12px;color:var(--muted);cursor:pointer;border-right:1px solid var(--line)}
.seg button:last-child{border-right:0}
.seg button.on{background:var(--seg-on);color:#fff}
input[type=search]{background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:6px 10px;font:inherit;font-size:13px;width:220px}
.tablewrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:980px}
th{font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);text-align:left;font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:10px;border-bottom:1px solid var(--line);vertical-align:middle}
tr.dev{cursor:pointer}
tr.dev:hover td{background:var(--panel2)}
tr.dev:focus{outline:2px solid var(--accent);outline-offset:-2px}
tr.dev td:first-child{font-weight:600;white-space:nowrap}
.caret{display:inline-block;width:14px;color:var(--muted);transition:transform .15s}
tr.open .caret{transform:rotate(90deg)}
.strip{display:flex;gap:3px}
.strip i{width:12px;height:18px;border-radius:3px;display:block}
.risk{display:flex;align-items:center;gap:8px;font-variant-numeric:tabular-nums;font-weight:600}
.risk .rb{width:60px;height:6px;border-radius:3px;background:var(--line);overflow:hidden}
.risk .rb i{display:block;height:100%}
.os{color:var(--ink2);font-size:13px}
.ts{font-size:12px;color:var(--muted);white-space:nowrap}
tr.detail>td{background:var(--panel2);padding:4px 16px 16px 34px}
.dtable{min-width:0;background:var(--panel);border:1px solid var(--line);border-radius:8px}
.dtable td,.dtable th{padding:7px 10px;font-size:13px}
.dtable tr:last-child td{border-bottom:0}
footer{color:var(--muted);font-size:12px;margin-top:16px;line-height:1.6}
.theme{display:inline-flex;border:1px solid #2a3b57;border-radius:8px;overflow:hidden;margin-left:6px}
.theme button{border:0;background:transparent;color:#9fb0c8;font:inherit;font-size:12px;padding:5px 10px;cursor:pointer}
.theme button.on{background:var(--accent);color:#fff}
@media (max-width:1100px){.kpis{grid-template-columns:1fr 1fr}.ringcard{grid-column:1/-1}.grid2{grid-template-columns:1fr}}
@media (max-width:640px){header{height:auto;flex-wrap:wrap;padding:12px 16px}header .meta{margin-left:0;flex-wrap:wrap;gap:10px}main{padding:16px}.kpis{grid-template-columns:1fr}.crow{grid-template-columns:120px 1fr 70px}input[type=search]{width:100%}}
</style></head>
<body>
<header>
<svg class="logo" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2l12 5v8c0 7.5-5.1 13.4-12 15-6.9-1.6-12-7.5-12-15V7z" fill="#2f6fde"/><path d="M10 16.5l4 4 8-9" stroke="#fff" stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>
<div><h1>Endpoint Health Console</h1><div class="sub">Windows fleet compliance &middot; patching, hardening, monitoring</div></div>
<div class="meta">{{META}}<div class="theme" id="theme" role="group" aria-label="Color theme" data-js hidden><button type="button" data-t="light">Light</button><button type="button" data-t="dark">Dark</button><button type="button" data-t="system">System</button></div></div>
</header>
<main>
{{STATIC}}
<section class="kpis" id="kpis" data-js hidden></section>
<section class="grid2" data-js hidden>
<div class="panel"><h2>Compliance by check</h2><div id="bychecks"></div></div>
<div class="panel"><h2>Top issues</h2><ul class="issues" id="issues"></ul></div>
</section>
<section class="panel" data-js hidden>
<div class="toolbar">
<h2>Devices</h2>
<div class="seg" id="filters"></div>
<input type="search" id="q" placeholder="Search device, OS or finding">
</div>
<div class="tablewrap"><table>
<thead><tr><th>Device</th><th>State</th><th>Operating system</th><th>Risk</th><th>Checks</th><th>Findings</th><th>Last report</th></tr></thead>
<tbody id="devrows"></tbody></table></div>
</section>
{{BASELINE}}
<footer>
<b>Scoring:</b> a device is Unhealthy if any check fails, Unknown if any check could not be read, otherwise Healthy. Unhealthy takes priority over Unknown, so a device with both a failure and an unreadable check counts as Unhealthy. Risk score adds each failed check's severity weight (Critical 10, High 5, Medium 2); a check that could not be read counts half.
</footer>
</main>
'@

$app = @'
<script>
(function () {
  var data = JSON.parse(document.getElementById('fleet-data').textContent);
  function arr(x) { return Array.isArray(x) ? x : (x && Array.isArray(x.value)) ? x.value : (x ? [x] : []); }
  var devs = arr(data.Devices);
  var SEVS = ['Critical', 'High', 'Medium'];
  var COLOR = { PASS: 'var(--pass)', FAIL: 'var(--fail)', UNKNOWN: 'var(--unk)' };
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function el(id) { return document.getElementById(id); }
  function scored(c) { return c.Severity !== 'Info' && c.Status !== 'INFO'; }
  function fmtTime(ts) { return String(ts || '').replace('T', ' ').slice(0, 16); }

  devs.forEach(function (d) { d.Checks = arr(d.Checks); });

  // Roll up the fleet
  var total = devs.length;
  var states = { Healthy: 0, Unhealthy: 0, Unknown: 0 };
  var order = [], stats = {}, evaluated = 0, passed = 0, critical = 0, unknowns = 0;
  devs.forEach(function (d) {
    states[d.State] = (states[d.State] || 0) + 1;
    d.Checks.forEach(function (c) {
      if (!scored(c)) { return; }
      if (!stats[c.Check]) { stats[c.Check] = { name: c.Check, sev: c.Severity, PASS: 0, FAIL: 0, UNKNOWN: 0, n: 0, hosts: [] }; order.push(c.Check); }
      var s = stats[c.Check];
      s.n++; s[c.Status] = (s[c.Status] || 0) + 1; evaluated++;
      if (c.Status === 'PASS') { passed++; }
      if (c.Status === 'FAIL' || c.Status === 'UNKNOWN') { s.hosts.push({ h: d.Hostname, st: c.Status }); }
      if (c.Status === 'FAIL' && c.Severity === 'Critical') { critical++; }
      if (c.Status === 'UNKNOWN') { unknowns++; }
    });
  });
  var realCount = devs.filter(function (d) { return d.RealScan; }).length;
  var compliance = total ? Math.round(states.Healthy / total * 100) : 0;
  var passRate = evaluated ? Math.round(passed / evaluated * 100) : 0;

  // JavaScript is running: remove the plain-HTML report and show the interactive console
  // Theme switch: Light, Dark, or System (follows the OS setting); the choice is remembered in this browser
  function setTheme(t) {
    if (t === 'light' || t === 'dark') { document.documentElement.setAttribute('data-theme', t); }
    else { t = 'system'; document.documentElement.removeAttribute('data-theme'); }
    try { localStorage.setItem('ehc-theme', t); } catch (e) {}
    Array.prototype.forEach.call(el('theme').children, function (b) {
      var on = b.getAttribute('data-t') === t;
      b.classList.toggle('on', on); b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
  }
  setTheme(document.documentElement.getAttribute('data-theme') || 'system');
  el('theme').addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (b) { setTheme(b.getAttribute('data-t')); }
  });

  var staticReport = el('static-report');
  if (staticReport) { staticReport.parentNode.removeChild(staticReport); }
  Array.prototype.forEach.call(document.querySelectorAll('[data-js]'), function (n) { n.hidden = false; });

  // Compliance ring: healthy / unknown / unhealthy segments
  var R = 48, C = 2 * Math.PI * R, off = 0, segs = '';
  [['Healthy', 'var(--pass)'], ['Unknown', 'var(--unk)'], ['Unhealthy', 'var(--fail)']].forEach(function (p) {
    var len = total ? states[p[0]] / total * C : 0;
    if (len > 0) {
      segs += '<circle cx="60" cy="60" r="' + R + '" fill="none" stroke="' + p[1] + '" stroke-width="14" stroke-dasharray="' +
        len.toFixed(2) + ' ' + (C - len).toFixed(2) + '" stroke-dashoffset="' + (-off).toFixed(2) + '" transform="rotate(-90 60 60)"/>';
    }
    off += len;
  });
  var ring = '<svg class="ring" viewBox="0 0 120 120" role="img" aria-label="' + compliance + '% of devices compliant">' +
    '<circle cx="60" cy="60" r="' + R + '" fill="none" stroke="var(--line)" stroke-width="14"/>' + segs +
    '<text x="60" y="62" text-anchor="middle" class="pct">' + compliance + '%</text>' +
    '<text x="60" y="78" text-anchor="middle" class="lbl">COMPLIANT</text></svg>';
  function leg(name, color) { return '<div><span class="dot" style="background:' + color + '"></span><b>' + states[name] + '</b> ' + name + '</div>'; }
  function kpi(cls, label, value, sub) { return '<div class="panel kpi ' + cls + '"><h2>' + label + '</h2><div class="v">' + value + '</div><div class="s">' + sub + '</div></div>'; }
  el('kpis').innerHTML =
    '<div class="panel"><h2>Device compliance</h2><div class="ringcard">' + ring + '<div class="legend">' +
    leg('Healthy', 'var(--pass)') + leg('Unhealthy', 'var(--fail)') + leg('Unknown', 'var(--unk)') + '</div></div></div>' +
    kpi('', 'Devices reporting', total, realCount ? (realCount + ' real scan, ' + (total - realCount) + ' simulated') : ('from ' + esc(data.Source))) +
    kpi(passRate >= 90 ? 'good' : (passRate >= 75 ? 'warn' : 'bad'), 'Check pass rate', passRate + '%', passed + ' of ' + evaluated + ' checks passed') +
    kpi(critical ? 'bad' : 'good', 'Critical findings', critical, 'failed patch or security controls') +
    kpi(unknowns ? 'warn' : 'good', 'Unknown readings', unknowns, 'checks that could not be read');

  // Per-check compliance, grouped by severity, as stacked pass / fail / unknown bars
  var html = '';
  SEVS.forEach(function (sev) {
    var rows = order.filter(function (n) { return stats[n].sev === sev; });
    if (!rows.length) { return; }
    html += '<div class="sevgroup"><div class="sevhead"><span class="pill sev-' + sev + '">' + sev + '</span>' +
      (sev === 'Critical' ? 'Patching and security controls' : sev === 'High' ? 'Device availability' : 'Stability signals') + '</div>';
    rows.forEach(function (n) {
      var s = stats[n], pct = Math.round(s.PASS / s.n * 100), bar = '';
      ['PASS', 'FAIL', 'UNKNOWN'].forEach(function (k) {
        if (s[k]) { bar += '<i style="width:' + (s[k] / s.n * 100) + '%;background:' + COLOR[k] + '" title="' + k + ': ' + s[k] + '"></i>'; }
      });
      html += '<div class="crow"><div class="name">' + esc(n) + '</div><div class="sbar">' + bar + '</div>' +
        '<div class="num"><b>' + pct + '%</b> &middot; ' + s.PASS + '/' + s.n + '</div></div>';
    });
    html += '</div>';
  });
  el('bychecks').innerHTML = html || '<div class="empty">No scored checks found.</div>';

  // Top issues: worst severity first, then most devices affected
  var issues = order.map(function (n) { return stats[n]; }).filter(function (s) { return s.hosts.length; });
  issues.sort(function (a, b) { return SEVS.indexOf(a.sev) - SEVS.indexOf(b.sev) || b.hosts.length - a.hosts.length || (a.name < b.name ? -1 : 1); });
  el('issues').innerHTML = issues.length ? issues.slice(0, 6).map(function (s, i) {
    var label = s.FAIL ? (s.FAIL + ' failing') : '';
    if (s.UNKNOWN) { label += (label ? ', ' : '') + s.UNKNOWN + ' unknown'; }
    return '<li><div class="rank">' + (i + 1) + '</div><div><div class="t">' + esc(s.name) + ' <span class="pill sev-' + s.sev + '">' + s.sev + '</span></div>' +
      '<div class="hosts">' + s.hosts.map(function (h) { return '<span class="chip ' + (h.st === 'FAIL' ? 'f' : 'u') + '">' + esc(h.h) + '</span>'; }).join('') + '</div></div>' +
      '<div class="cnt">' + label + '</div></li>';
  }).join('') : '<li class="empty">No open issues. Every device passes every check.</li>';

  // Device table, riskiest first, with expandable per-check detail
  devs.sort(function (a, b) { return b.Risk - a.Risk || (a.Hostname < b.Hostname ? -1 : 1); });
  var maxRisk = Math.max(10, Math.max.apply(null, devs.map(function (d) { return d.Risk; })));
  el('devrows').innerHTML = devs.map(function (d, i) {
    var sc = d.Checks.filter(scored);
    var strip = sc.map(function (c) { return '<i style="background:' + (COLOR[c.Status] || '#8a96a8') + '" title="' + esc(c.Check + ': ' + c.Status) + '"></i>'; }).join('');
    var bad = sc.filter(function (c) { return c.Status === 'FAIL' || c.Status === 'UNKNOWN'; });
    bad.sort(function (a, b) { return SEVS.indexOf(a.Severity) - SEVS.indexOf(b.Severity); });
    var finds = bad.length ? bad.map(function (c) { return '<span class="chip ' + (c.Status === 'FAIL' ? 'f' : 'u') + '">' + esc(c.Check) + '</span>'; }).join(' ') : '<span class="ts">None</span>';
    var rc = d.Risk >= 10 ? 'var(--fail)' : d.Risk > 0 ? 'var(--unk)' : 'var(--pass)';
    var text = (d.Hostname + (d.RealScan ? ' real scan' : '') + ' ' + d.OS + ' ' + bad.map(function (c) { return c.Check; }).join(' ')).toLowerCase();
    var detail = d.Checks.map(function (c) {
      return '<tr><td>' + esc(c.Check) + '</td><td>' + (c.Severity === 'Info' ? '<span class="ts">Info</span>' : '<span class="pill sev-' + c.Severity + '">' + c.Severity + '</span>') +
        '</td><td><span class="pill st-' + esc(c.Status) + '">' + esc(c.Status) + '</span></td><td>' + esc(c.Result) + '</td></tr>';
    }).join('');
    return '<tr class="dev" tabindex="0" aria-expanded="false" data-i="' + i + '" data-state="' + esc(d.State) + '" data-text="' + esc(text) + '">' +
      '<td><span class="caret">&#9656;</span>' + esc(d.Hostname) + (d.RealScan ? '<span class="real" title="Scanned by HealthCheck.ps1 on real hardware">Real scan</span>' : '') + '</td>' +
      '<td><span class="pill st-' + esc(d.State) + '">' + esc(d.State) + '</span><div class="why">' + esc(d.Reason) + '</div></td>' +
      '<td class="os">' + esc(d.OS || 'Not reported') + '</td>' +
      '<td><div class="risk"><div class="rb"><i style="width:' + Math.min(100, d.Risk / maxRisk * 100) + '%;background:' + rc + '"></i></div>' + d.Risk + '</div></td>' +
      '<td><div class="strip">' + strip + '</div></td>' +
      '<td>' + finds + '</td>' +
      '<td class="ts">' + esc(fmtTime(d.Timestamp)) + '</td></tr>' +
      '<tr class="detail" data-for="' + i + '" hidden><td colspan="7"><table class="dtable"><thead><tr><th>Check</th><th>Severity</th><th>Status</th><th>Result</th></tr></thead><tbody>' +
      detail + '</tbody></table></td></tr>';
  }).join('');

  function toggle(row) {
    var det = document.querySelector('tr.detail[data-for="' + row.getAttribute('data-i') + '"]');
    var open = det.hidden;
    det.hidden = !open;
    row.classList.toggle('open', open);
    row.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  el('devrows').addEventListener('click', function (e) {
    var row = e.target.closest('tr.dev'); if (row) { toggle(row); }
  });
  el('devrows').addEventListener('keydown', function (e) {
    var row = e.target.closest('tr.dev');
    if (row && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); toggle(row); }
  });

  // Filter by state and search text
  var current = 'All';
  var counts = { All: total, Unhealthy: states.Unhealthy, Unknown: states.Unknown, Healthy: states.Healthy };
  el('filters').innerHTML = ['All', 'Unhealthy', 'Unknown', 'Healthy'].map(function (f) {
    return '<button type="button" data-f="' + f + '"' + (f === current ? ' class="on"' : '') + '>' + f + ' (' + counts[f] + ')</button>';
  }).join('');
  function apply() {
    var q = el('q').value.trim().toLowerCase();
    Array.prototype.forEach.call(document.querySelectorAll('tr.dev'), function (row) {
      var show = (current === 'All' || row.getAttribute('data-state') === current) && (!q || row.getAttribute('data-text').indexOf(q) !== -1);
      row.style.display = show ? '' : 'none';
      var det = document.querySelector('tr.detail[data-for="' + row.getAttribute('data-i') + '"]');
      det.style.display = show ? '' : 'none';
    });
  }
  el('filters').addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (!b) { return; }
    current = b.getAttribute('data-f');
    Array.prototype.forEach.call(el('filters').children, function (x) { x.classList.toggle('on', x === b); });
    apply();
  });
  el('q').addEventListener('input', apply);
})();
</script>
</body></html>
'@

# Plain-HTML parts built here, so the page still reads correctly where JavaScript does not run
$total     = @($fleet).Count
$healthy   = @($fleet | Where-Object { $_.State -eq "Healthy" }).Count
$unhealthy = @($fleet | Where-Object { $_.State -eq "Unhealthy" }).Count
$unknown   = @($fleet | Where-Object { $_.State -eq "Unknown" }).Count
$scored    = @($fleet | ForEach-Object { $_.Checks } | Where-Object { $_.Severity -ne "Info" -and $_.Status -ne "INFO" })
$passed    = @($scored | Where-Object { $_.Status -eq "PASS" }).Count
$compliance = [math]::Round($healthy / $total * 100)
$passRate   = if ($scored.Count) { [math]::Round($passed / $scored.Count * 100) } else { 0 }
$sevRank = @{ Critical = 0; High = 1; Medium = 2 }

$meta = "<span>Devices<b>$total</b></span><span>Source<b>$(Enc $payload.Source)</b></span><span>Generated<b>$($payload.Generated)</b></span>"

$checkRows = foreach ($g in ($scored | Group-Object Check | Sort-Object @{ Expression = { $sevRank[$_.Group[0].Severity] } }, @{ Expression = "Name" })) {
    $p = @($g.Group | Where-Object { $_.Status -eq "PASS" }).Count
    $f = @($g.Group | Where-Object { $_.Status -eq "FAIL" }).Count
    $u = @($g.Group | Where-Object { $_.Status -eq "UNKNOWN" }).Count
    $sev = $g.Group[0].Severity
    "<tr><td>$(Enc $g.Name)</td><td><span class=`"pill sev-$sev`">$sev</span></td><td>$p</td><td>$f</td><td>$u</td><td>$([math]::Round($p / $g.Count * 100))%</td></tr>"
}

$deviceRows = foreach ($d in ($fleet | Sort-Object @{ Expression = "Risk"; Descending = $true }, @{ Expression = "Hostname" })) {
    $finds = @($d.Checks | Where-Object { $_.Status -eq "FAIL" -or $_.Status -eq "UNKNOWN" } |
        ForEach-Object { Enc "$($_.Check) ($($_.Status), $($_.Severity)): $($_.Result)" })
    $findText = if ($finds.Count) { $finds -join "<br>" } else { "None" }
    $tag = if ($d.RealScan) { ' <span class="real">Real scan</span>' } else { "" }
    "<tr><td>$(Enc $d.Hostname)$tag</td><td><span class=`"pill st-$($d.State)`">$($d.State)</span><div class=`"why`">$(Enc $d.Reason)</div></td><td>$(Enc $d.OS)</td><td>$($d.Risk)</td><td>$findText</td><td>$(Enc ($d.Timestamp -replace 'T', ' '))</td></tr>"
}

$static = @"
<section class="panel static" id="static-report">
<h2>Fleet summary</h2>
<p><b>$compliance%</b> of devices compliant: $healthy healthy, $unhealthy unhealthy, $unknown unknown. $passed of $($scored.Count) scored checks passed ($passRate%).</p>
<h2>Compliance by check</h2>
<div class="tablewrap"><table class="plain"><thead><tr><th>Check</th><th>Severity</th><th>Pass</th><th>Fail</th><th>Unknown</th><th>Pass rate</th></tr></thead>
<tbody>$($checkRows -join "`n")</tbody></table></div>
<h2 style="margin-top:18px">Devices (riskiest first)</h2>
<div class="tablewrap"><table class="plain"><thead><tr><th>Device</th><th>State</th><th>Operating system</th><th>Risk</th><th>Findings</th><th>Last report</th></tr></thead>
<tbody>$($deviceRows -join "`n")</tbody></table></div>
</section>
"@

$scoredPolicy = @($policy | Where-Object { $_.Severity -ne "Info" }).Count
$baselineRows = foreach ($p in $policy) {
    $w = if ($p.Severity -eq "Info") { "Not scored" } else { "$($weight[$p.Severity]) points" }
    "<tr><td>$(Enc $p.Name)</td><td>$(Enc $p.Rule)</td><td><span class=`"pill sev-$($p.Severity)`">$($p.Severity)</span></td><td>$w</td></tr>"
}
$baseline = @"
<section class="panel baseline">
<h2>Baseline policy: $scoredPolicy scored checks plus OS inventory</h2>
<div class="tablewrap"><table class="plain"><thead><tr><th>Check</th><th>Passes when</th><th>Severity</th><th>Risk weight if failed</th></tr></thead>
<tbody>$($baselineRows -join "`n")</tbody></table></div>
</section>
"@

$page = $head.Replace('{{META}}', $meta).Replace('{{STATIC}}', $static).Replace('{{BASELINE}}', $baseline)
$html = $page + '<script id="fleet-data" type="application/json">' + $json + '</script>' + "`n" + $app

# Write UTF-8 without a byte-order mark (Out-File in PowerShell 5.1 adds one)
$fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
[System.IO.File]::WriteAllText($fullPath, $html, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Dashboard saved to $fullPath ($total devices)"
