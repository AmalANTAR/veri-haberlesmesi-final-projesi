# run_wifi_sessions.ps1 - ARP cache experiments over Wi-Fi, in separate sessions (Windows).
# Needs an elevated PowerShell (deleting a neighbour entry needs administrator rights).
#
#   powershell -ExecutionPolicy Bypass -File scripts\run_wifi_sessions.ps1 -Sessions 1,2,3
#
# Every session has two parts, each with its own capture (first 54 bytes of every frame, no capture filter):
#   main  : randomised blocks of one cold and one warm trial. Both are prepared the same way (priming ping, 300 ms
#           wait); the cold one then deletes the neighbour entry right before the measured ping.
#   stale : the entry is left alone until Windows itself moves it to STALE, then one ping is measured.
# The payload of every ping carries session, kind and trial number, so captured packets match trials exactly.
param(
    [string]$Sessions = '1,2,3',
    [int]$Pairs = 350,
    [int]$StaleSec = 840,
    [int]$GapMin = 40,
    [string]$Iface = 'Wi-Fi',
    [string]$Target = '192.168.1.1',
    [string]$OutDir = '',
    [switch]$Test
)
$ErrorActionPreference = 'Stop'
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
if (-not $OutDir) { $OutDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'data\wifi_sessions' }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$dumpcap = 'C:\Program Files\Wireshark\dumpcap.exe'
$log = Join-Path $OutDir 'run_log.txt'
$stop = Join-Path $OutDir 'STOP.flag'
Remove-Item $stop -ErrorAction SilentlyContinue
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Write-Log($m) { $l = '{0:yyyy-MM-ddTHH:mm:ss}  {1}' -f (Get-Date), $m; Write-Host $l; Add-Content -Path $log -Value $l -Encoding UTF8 }

Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Threading;

public class ArpTrial {
    public string utc, prime_status, status;
    public int delete_rc, state_before, state_after;
    public double app_ms, delete_to_ping_ms;
}

public static class ArpLab {
    [DllImport("iphlpapi.dll")] static extern int GetIpNetEntry2(byte[] row);      // MIB_IPNET_ROW2, 88 bytes
    [DllImport("iphlpapi.dll")] static extern int DeleteIpNetEntry2(byte[] row);
    [DllImport("kernel32.dll")] static extern void GetSystemTimePreciseAsFileTime(out long ft);
    [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);

    static int ifIndex; static byte[] ip; static IPAddress target;
    static Ping ping = new Ping();
    static PingOptions opt = new PingOptions(64, true);

    public static void Init(int index, string ipv4) { ifIndex = index; target = IPAddress.Parse(ipv4); ip = target.GetAddressBytes(); }

    static byte[] Row() {
        byte[] r = new byte[88];
        r[0] = 2;                                   // AF_INET
        Array.Copy(ip, 0, r, 4, 4);
        Array.Copy(BitConverter.GetBytes(ifIndex), 0, r, 28, 4);
        return r;
    }
    // 0 unreachable, 1 incomplete, 2 probe, 3 delay, 4 stale, 5 reachable, 6 permanent, -1 no entry, -2 other error
    public static int State() {
        byte[] r = Row();
        int rc = GetIpNetEntry2(r);
        if (rc == 1168) return -1;
        if (rc != 0) return -2;
        return BitConverter.ToInt32(r, 76);
    }
    public static int Delete() { return DeleteIpNetEntry2(Row()); }

    static byte[] Payload(int session, int kind, int trial) {
        byte[] b = new byte[32];
        for (int i = 0; i < 32; i++) b[i] = 0x61;
        b[0] = 0xA7; b[1] = (byte)session; b[2] = (byte)kind; b[3] = (byte)(trial >> 8); b[4] = (byte)trial;
        return b;
    }
    static string Send(byte[] p) {
        try { return ping.Send(target, 1000, p, opt).Status.ToString(); }
        catch (Exception e) { return "Error:" + (e.InnerException != null ? e.InnerException.Message : e.Message); }
    }
    // kind: 0 = priming, 1 = cold, 2 = warm, 3 = stale
    public static string Prime(int session, int trial) {
        string s = "";
        for (int i = 0; i < 3; i++) { s = Send(Payload(session, 0, trial)); if (s == "Success") break; Thread.Sleep(200); }
        return s;
    }
    public static ArpTrial Measure(int session, int kind, int trial) {
        ArpTrial t = new ArpTrial();
        byte[] p = Payload(session, kind, trial);
        long ft; t.delete_rc = -1;
        long d0 = Stopwatch.GetTimestamp();
        if (kind == 1) t.delete_rc = Delete();
        t.state_before = State();
        GetSystemTimePreciseAsFileTime(out ft);
        long t0 = Stopwatch.GetTimestamp();
        t.status = Send(p);
        long t1 = Stopwatch.GetTimestamp();
        t.state_after = State();
        t.utc = DateTime.FromFileTimeUtc(ft).ToString("o");
        t.app_ms = Math.Round((t1 - t0) * 1000.0 / Stopwatch.Frequency, 4);
        t.delete_to_ping_ms = Math.Round((t0 - d0) * 1000.0 / Stopwatch.Frequency, 4);
        return t;
    }
}
'@

$adapter = Get-NetAdapter -Name $Iface
[ArpLab]::Init($adapter.ifIndex, $Target)
[ArpLab]::SetThreadExecutionState([uint32]2147483649) | Out-Null   # keep the computer awake while this runs
$osName = 'Windows 11'

function Get-WlanSample {
    $h = @{}
    foreach ($l in (netsh wlan show interfaces)) { if ($l -match '^\s+(Channel|Band|Radio type|Receive rate \(Mbps\)|Transmit rate \(Mbps\)|Signal|Rssi)\s+:\s+(.+?)\s*$') { $h[$Matches[1]] = $Matches[2] } }
    [pscustomobject]@{ time = (Get-Date -Format o); channel = $h['Channel']; band = $h['Band']; radio = $h['Radio type']; rx_mbps = $h['Receive rate (Mbps)']; tx_mbps = $h['Transmit rate (Mbps)']; signal = $h['Signal']; rssi = $h['Rssi'] }
}
function Start-Cap($file, [int]$sec) {
    $p = Start-Process -FilePath $dumpcap -ArgumentList "-i `"$Iface`" -s 54 -q -a duration:$sec -w `"$file`"" -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 4
    if ($p.HasExited) { throw "dumpcap stopped early (exit $($p.ExitCode))" }
    $p
}
function Save-Env($s) {
    $f = Join-Path $OutDir "s${s}_environment.txt"
    $os = Get-CimInstance Win32_OperatingSystem
    $a = Get-NetAdapter -Name $Iface
    @("session: $s", "start: $(Get-Date -Format o)", "os: $($os.Caption) $($os.Version)", "elevated: $isAdmin",
      "adapter: $($a.InterfaceDescription)", "driver: $($a.DriverVersion) ($($a.DriverDate))", "link_speed: $($a.LinkSpeed)",
      "target: $Target", "pairs: $Pairs", "stale_seconds: $StaleSec", "random_seed: $($s * 1000 + 7)", "power_scheme: $((powercfg /getactivescheme) -replace '^.*\((.*)\).*$','$1')",
      "capture: dumpcap -s 54, no capture filter", "dumpcap: $((& $dumpcap --version | Select-Object -First 1))") | Set-Content $f -Encoding UTF8
    'wireless power saving (powercfg):' | Add-Content $f -Encoding UTF8
    (powercfg /q SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 | Out-String).Trim() | Add-Content $f -Encoding UTF8
    'IPv4 interface parameters:' | Add-Content $f -Encoding UTF8
    (netsh interface ipv4 show interface $Iface | Out-String).Trim() | Add-Content $f -Encoding UTF8
}
function New-Row($s, $pair, $trial, $pos, $cond, $prime, $r, $wait) {
    [pscustomobject]@{ session_id = $s; pair_id = $pair; trial_id = $trial; order_in_pair = $pos; condition = $cond; os = $osName; link = $Iface; target = $Target; payload_bytes = 32
        utc = $r.utc; prime_status = $prime; delete_rc = $r.delete_rc; delete_to_ping_ms = $r.delete_to_ping_ms; state_before = $r.state_before; app_ms = $r.app_ms; status = $r.status; state_after = $r.state_after; stale_wait_s = $wait }
}

function Invoke-Session([int]$s) {
    Save-Env $s
    $rng = New-Object System.Random ($s * 1000 + 7)
    $st0 = Get-NetAdapterStatistics -Name $Iface
    $wlan = New-Object System.Collections.Generic.List[object]
    $rows = New-Object System.Collections.Generic.List[object]

    # ---- main part: randomised cold/warm blocks
    $capSec = [int]($Pairs * 2 * 0.95 + 40)
    Write-Log "session $s main: $Pairs pairs, capture $capSec s"
    $cap = Start-Cap (Join-Path $OutDir "s${s}_main.pcapng") $capSec
    $trial = 0
    for ($i = 1; $i -le $Pairs; $i++) {
        if (Test-Path $stop) { Write-Log 'STOP.flag seen'; break }
        $order = if ($rng.Next(2) -eq 0) { 'cold', 'warm' } else { 'warm', 'cold' }
        for ($k = 0; $k -lt 2; $k++) {
            $trial++
            $prime = [ArpLab]::Prime($s, $trial)
            Start-Sleep -Milliseconds 300
            $kind = if ($order[$k] -eq 'cold') { 1 } else { 2 }
            $r = [ArpLab]::Measure($s, $kind, $trial)
            $rows.Add((New-Row $s $i $trial ($k + 1) $order[$k] $prime $r ''))
            Start-Sleep -Milliseconds (300 + $rng.Next(200))
        }
        if ($i % 25 -eq 1) { $wlan.Add((Get-WlanSample)) }
        if ($i % 50 -eq 0) { Write-Log "  session ${s}: pair $i/$Pairs"; $rows | Export-Csv (Join-Path $OutDir "s${s}_main_trials.csv") -NoTypeInformation -Encoding UTF8 }
    }
    $rows | Export-Csv (Join-Path $OutDir "s${s}_main_trials.csv") -NoTypeInformation -Encoding UTF8
    Write-Log "session $s main finished, waiting for the capture to close"
    $cap.WaitForExit(($capSec + 60) * 1000) | Out-Null

    # ---- stale part: wait until Windows moves the entry to STALE, then measure one ping
    if ($StaleSec -gt 0 -and -not (Test-Path $stop)) {
        $rows = New-Object System.Collections.Generic.List[object]
        Write-Log "session $s stale: $StaleSec s"
        $cap = Start-Cap (Join-Path $OutDir "s${s}_stale.pcapng") ($StaleSec + 15)
        $end = (Get-Date).AddSeconds($StaleSec)
        $n = 0
        while ((Get-Date) -lt $end -and -not (Test-Path $stop)) {
            $n++
            $prime = [ArpLab]::Prime($s, $n)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while ([ArpLab]::State() -ne 4 -and $sw.Elapsed.TotalSeconds -lt 120 -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 50 }
            if ((Get-Date) -ge $end) { break }
            $w = [math]::Round($sw.Elapsed.TotalSeconds, 2)
            $r = [ArpLab]::Measure($s, 3, $n)
            $rows.Add((New-Row $s $n $n 1 'stale' $prime $r $w))
            Start-Sleep -Milliseconds 7000          # DELAY (5 s) and the unicast probe after it stay in the capture
        }
        $rows | Export-Csv (Join-Path $OutDir "s${s}_stale_trials.csv") -NoTypeInformation -Encoding UTF8
        $wlan.Add((Get-WlanSample))
        $cap.WaitForExit(90000) | Out-Null
    }
    $wlan | Export-Csv (Join-Path $OutDir "s${s}_wlan.csv") -NoTypeInformation -Encoding UTF8
    $st1 = Get-NetAdapterStatistics -Name $Iface
    @("end: $(Get-Date -Format o)", "bytes_received_during_session: $($st1.ReceivedBytes - $st0.ReceivedBytes)", "bytes_sent_during_session: $($st1.SentBytes - $st0.SentBytes)") | Add-Content (Join-Path $OutDir "s${s}_environment.txt") -Encoding UTF8
    'done' | Set-Content (Join-Path $OutDir "s${s}_DONE.flag")
    Write-Log "session $s done"
}

if (-not $isAdmin -and -not $Test) { throw 'Run this script from an elevated PowerShell.' }
$Host.UI.RawUI.WindowTitle = 'DENEY CALISIYOR - bu pencereyi kapatma'
$list = @($Sessions -split ',' | ForEach-Object { [int]$_ })
for ($j = 0; $j -lt $list.Count; $j++) {
    $s = $list[$j]
    if (Test-Path (Join-Path $OutDir "s${s}_DONE.flag")) { Write-Log "session $s already done, skipped"; continue }
    if (Test-Path $stop) { break }
    Invoke-Session $s
    if ($j -lt $list.Count - 1) {
        Write-Log "next session in $GapMin min"
        $until = (Get-Date).AddMinutes($GapMin)
        while ((Get-Date) -lt $until -and -not (Test-Path $stop)) { Start-Sleep -Seconds 5 }
    }
}
[ArpLab]::SetThreadExecutionState([uint32]2147483648) | Out-Null
Write-Log 'ALL DONE'
