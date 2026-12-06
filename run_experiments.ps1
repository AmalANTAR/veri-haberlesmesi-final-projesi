# run_experiments.ps1
# ARP resolution delay and Ethernet frame structure experiments.
# MUST be run as Administrator (arp -d needs elevation).
# Usage:  powershell -ExecutionPolicy Bypass -File .\run_experiments.ps1 [-Iface Wi-Fi] [-Target 192.168.1.1]
# All output files are written next to this script.
#
# Exp 1: cold vs warm ARP cache  -> exp1_arp.pcapng + exp1_trials.csv
# Exp 2: ICMP payload / frame size sweep (warm cache) -> exp2_size.pcapng + exp2_trials.csv
# Exp 3: passive capture of background LAN traffic   -> exp3_passive.pcapng
# Exp 4: passive capture on the wired port (if up)   -> exp4_ethernet_passive.pcapng

param(
    [string]$Iface = 'Wi-Fi',
    [string]$Target = '192.168.1.1',
    [int]$Pairs = 100,
    [int]$SizeRounds = 30,
    [int]$PassiveSec = 300,
    [string]$EthIface = 'Ethernet'
)

$ErrorActionPreference = 'Stop'
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture  # decimal point in CSV
$root  = $PSScriptRoot   # all files sit in this one folder
$data   = $root
New-Item -ItemType Directory -Force $data | Out-Null
$tshark = 'C:\Program Files\Wireshark\tshark.exe'
$log    = Join-Path $data 'run_log.txt'
Remove-Item (Join-Path $data 'DONE.flag') -ErrorAction SilentlyContinue

function Write-Log($m) { $l = '{0:o}  {1}' -f (Get-Date), $m; Write-Host $l; Add-Content -Path $log -Value $l }

function Start-Capture($file, [int]$sec, $filter, $ifc = $Iface) {
    $a = "-i `"$ifc`" -a duration:$sec -q -w `"$file`""
    if ($filter) { $a += " -f `"$filter`"" }
    $p = Start-Process -FilePath $tshark -ArgumentList $a -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 4   # let the capture start
    return $p
}

$pinger = New-Object System.Net.NetworkInformation.Ping
$opt    = New-Object System.Net.NetworkInformation.PingOptions(64, $true)   # TTL 64, Don't Fragment
$freq   = [Diagnostics.Stopwatch]::Frequency

function Send-Ping([int]$size) {
    $buf = New-Object byte[] $size
    for ($k = 0; $k -lt $size; $k++) { $buf[$k] = 0x61 }
    $utc = [DateTime]::UtcNow.ToString('o')
    $t0 = [Diagnostics.Stopwatch]::GetTimestamp()
    try { $r = $pinger.Send($Target, 1000, $buf, $opt); $st = $r.Status } catch { $st = 'Error' }
    $t1 = [Diagnostics.Stopwatch]::GetTimestamp()
    [pscustomobject]@{ utc = $utc; app_ms = [math]::Round(($t1 - $t0) * 1000.0 / $freq, 4); status = $st }
}

# ---------- environment info ----------
$envFile = Join-Path $data 'environment.txt'
"Run start: $(Get-Date -Format o)"                     | Set-Content $envFile
"Interface: $Iface   Target: $Target"                  | Add-Content $envFile
(Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version | Out-String) | Add-Content $envFile
(Get-NetAdapter -Name $Iface | Select-Object Name, InterfaceDescription, MacAddress, LinkSpeed | Format-List | Out-String) | Add-Content $envFile
(Get-NetIPConfiguration -InterfaceAlias $Iface | Out-String) | Add-Content $envFile
(& $tshark --version | Select-Object -First 1)         | Add-Content $envFile

# warm-up (JIT, first-call overhead)
1..3 | ForEach-Object { Send-Ping 32 | Out-Null }

# ---------- Exp 1: cold vs warm ARP cache ----------
$capSec = [int]($Pairs * 1.5 + 25)
Write-Log "Exp1 start: $Pairs cold/warm pairs, capture $capSec s"
$cap = Start-Capture (Join-Path $data 'exp1_arp.pcapng') $capSec 'arp or icmp'
$rows = New-Object System.Collections.Generic.List[object]
for ($i = 1; $i -le $Pairs; $i++) {
    arp -d $Target | Out-Null                       # empty the ARP (neighbor) entry
    $c = Send-Ping 32
    $rows.Add([pscustomobject]@{ trial = $i; cond = 'cold'; utc = $c.utc; app_ms = $c.app_ms; status = $c.status })
    Start-Sleep -Milliseconds 300
    $w = Send-Ping 32
    $rows.Add([pscustomobject]@{ trial = $i; cond = 'warm'; utc = $w.utc; app_ms = $w.app_ms; status = $w.status })
    Start-Sleep -Milliseconds 700
    if ($i % 10 -eq 0) { Write-Log "  exp1 pair $i/$Pairs" }
}
$rows | Export-Csv (Join-Path $data 'exp1_trials.csv') -NoTypeInformation -Encoding UTF8
Write-Log 'Exp1 loop done, waiting for capture to close'
$cap.WaitForExit()

# ---------- Exp 2: frame size sweep ----------
$sizes  = 16, 64, 128, 256, 512, 768, 1024, 1280, 1472
$capSec = [int]($SizeRounds * $sizes.Count * 0.16 + 25)
Write-Log "Exp2 start: $SizeRounds rounds x $($sizes.Count) sizes, capture $capSec s"
$cap = Start-Capture (Join-Path $data 'exp2_size.pcapng') $capSec 'icmp'
$rows = New-Object System.Collections.Generic.List[object]
for ($r = 1; $r -le $SizeRounds; $r++) {
    foreach ($s in $sizes) {
        $p = Send-Ping $s
        $rows.Add([pscustomobject]@{ round = $r; payload = $s; utc = $p.utc; app_ms = $p.app_ms; status = $p.status })
        Start-Sleep -Milliseconds 100
    }
}
$rows | Export-Csv (Join-Path $data 'exp2_trials.csv') -NoTypeInformation -Encoding UTF8
Write-Log 'Exp2 loop done, waiting for capture to close'
$cap.WaitForExit()

# ---------- Exp 3: passive capture (+ Exp 4 on the wired port, in parallel) ----------
Write-Log "Exp3 start: passive capture $PassiveSec s"
$capEth = $null
$eth = Get-NetAdapter -Name $EthIface -ErrorAction SilentlyContinue
if ($eth -and $eth.Status -eq 'Up') {
    Write-Log "Exp4 start: passive capture on wired port $EthIface ($($eth.LinkSpeed))"
    (Get-NetAdapter -Name $EthIface | Select-Object Name, InterfaceDescription, MacAddress, LinkSpeed | Format-List | Out-String) | Add-Content $envFile
    (Get-NetIPAddress -InterfaceAlias $EthIface -AddressFamily IPv4 | Select-Object IPAddress, PrefixOrigin | Out-String) | Add-Content $envFile
    $capEth = Start-Process -FilePath $tshark -ArgumentList "-i `"$EthIface`" -a duration:$PassiveSec -q -w `"$(Join-Path $data 'exp4_ethernet_passive.pcapng')`"" -PassThru -WindowStyle Hidden
}
$cap = Start-Capture (Join-Path $data 'exp3_passive.pcapng') $PassiveSec $null
if ($capEth) {
    # ask for a DHCP lease on the wired port so the (unanswered) DHCP/ARP exchange is recorded
    Start-Process -FilePath ipconfig -ArgumentList "/renew `"$EthIface`"" -WindowStyle Hidden | Out-Null
}
$limitMs = ($PassiveSec + 30) * 1000   # never wait forever on a capture process
$cap.WaitForExit($limitMs) | Out-Null
if ($capEth) { $capEth.WaitForExit($limitMs) | Out-Null }
Write-Log 'Exp3/Exp4 done'

'done' | Set-Content (Join-Path $data 'DONE.flag')
Write-Log 'ALL DONE - bu pencereyi kapatabilirsiniz.'
