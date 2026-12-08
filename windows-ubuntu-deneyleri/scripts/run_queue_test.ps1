# run_queue_test.ps1 - which packets survive while Windows is waiting for an ARP reply? (needs an elevated PowerShell)
#   burst   : delete the neighbour entry, send 5 numbered UDP datagrams at once, see which ones reach the air
#   pingudp : delete the neighbour entry, send one echo request and then one UDP datagram right behind it
param([int]$Burst = 100, [int]$PingUdp = 100, [string]$Iface = 'Wi-Fi', [string]$Target = '192.168.1.1', [string]$OutDir = '', [int]$Id = 21)
$ErrorActionPreference = 'Stop'
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
if (-not $OutDir) { $OutDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'data\wifi_sessions' }
New-Item -ItemType Directory -Force $OutDir | Out-Null
Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
public class QueueTrial { public string utc, status = ""; public int delete_rc, state_before; public double app_ms; }
public static class QueueLab {
    [DllImport("iphlpapi.dll")] static extern int GetIpNetEntry2(byte[] row);
    [DllImport("iphlpapi.dll")] static extern int DeleteIpNetEntry2(byte[] row);
    [DllImport("kernel32.dll")] static extern void GetSystemTimePreciseAsFileTime(out long ft);
    static int idx; static IPAddress ip; static IPEndPoint ep; static Ping ping = new Ping(); static PingOptions opt = new PingOptions(64, true);
    static Socket udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    public static void Init(int i, string a) { idx = i; ip = IPAddress.Parse(a); ep = new IPEndPoint(ip, 9); }
    static byte[] Row() { byte[] r = new byte[88]; r[0] = 2; Array.Copy(ip.GetAddressBytes(), 0, r, 4, 4); Array.Copy(BitConverter.GetBytes(idx), 0, r, 28, 4); return r; }
    static int State() { byte[] r = Row(); int rc = GetIpNetEntry2(r); return rc == 1168 ? -1 : rc != 0 ? -2 : BitConverter.ToInt32(r, 76); }
    static byte[] P(int id, int kind, int n, int k) { byte[] b = new byte[32]; for (int i = 0; i < 32; i++) b[i] = 0x61; b[0] = 0xA7; b[1] = (byte)id; b[2] = (byte)kind; b[3] = (byte)(n >> 8); b[4] = (byte)n; b[5] = (byte)k; return b; }
    public static string Prime(int id, int n) { string s = ""; for (int i = 0; i < 3; i++) { try { s = ping.Send(ip, 1000, P(id, 0, n, 0), opt).Status.ToString(); } catch (Exception) { s = "Error"; } if (s == "Success") break; } return s; }
    public static QueueTrial Run(int id, int kind, int n) {
        byte[][] d = new byte[6][]; for (int k = 0; k < 6; k++) d[k] = P(id, kind, n, k);
        QueueTrial t = new QueueTrial(); long ft;
        t.delete_rc = DeleteIpNetEntry2(Row()); t.state_before = State();
        GetSystemTimePreciseAsFileTime(out ft);
        System.Diagnostics.Stopwatch w = System.Diagnostics.Stopwatch.StartNew();
        if (kind == 4) { for (int k = 1; k <= 5; k++) udp.SendTo(d[k], ep); t.app_ms = w.Elapsed.TotalMilliseconds; }
        else {
            Task<PingReply> p = ping.SendPingAsync(ip, 1000, d[0], opt);
            udp.SendTo(d[1], ep); t.app_ms = w.Elapsed.TotalMilliseconds;
            try { p.Wait(); t.status = p.Result.Status.ToString(); } catch (Exception) { t.status = "Error"; }
        }
        t.utc = DateTime.FromFileTimeUtc(ft).ToString("o"); return t;
    }
}
'@
[QueueLab]::Init((Get-NetAdapter -Name $Iface).ifIndex, $Target)
$Host.UI.RawUI.WindowTitle = 'KUYRUK TESTI - bu pencereyi kapatma'
$cap = Start-Process 'C:\Program Files\Wireshark\dumpcap.exe' -ArgumentList "-i `"$Iface`" -s 54 -q -a duration:$([int]($Burst * 1.1 + $PingUdp * 2.1 + 20)) -w `"$(Join-Path $OutDir "q${Id}_queue.pcapng")`"" -PassThru -WindowStyle Hidden
Start-Sleep 4
$rows = New-Object System.Collections.Generic.List[object]
$n = 0
foreach ($kind in (@(4) * $Burst + @(5) * $PingUdp | Sort-Object { Get-Random })) {
    $n++
    $prime = [QueueLab]::Prime($Id, $n); Start-Sleep -Milliseconds 300
    $r = [QueueLab]::Run($Id, $kind, $n)
    $rows.Add([pscustomobject]@{ test_id = $Id; trial_id = $n; kind = $(if ($kind -eq 4) { 'burst' } else { 'pingudp' }); os = 'Windows 11'; link = $Iface; target = $Target; utc = $r.utc; prime_status = $prime; delete_rc = $r.delete_rc; state_before = $r.state_before; send_ms = $r.app_ms; ping_status = $r.status })
    if ($n % 25 -eq 0) { Write-Host "$n / $($Burst + $PingUdp)" }
    Start-Sleep -Milliseconds 500
}
$rows | Export-Csv (Join-Path $OutDir "q${Id}_queue_trials.csv") -NoTypeInformation -Encoding UTF8
$cap.WaitForExit(240000) | Out-Null
'done' | Set-Content (Join-Path $OutDir "q${Id}_DONE.flag")
