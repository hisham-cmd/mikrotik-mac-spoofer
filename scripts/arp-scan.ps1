param(
    [Parameter(Mandatory = $true)]
    [string]$InputFile,
    [Parameter(Mandatory = $false)]
    [int]$Concurrency = 128
)

$ErrorActionPreference = "SilentlyContinue"

$ips = @()
if (Test-Path $InputFile) {
    $ips = Get-Content $InputFile | Where-Object { $_ -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$' } | ForEach-Object { $_.Trim() }
}

if ($ips.Count -eq 0) { exit 0 }

$csharp = @'
using System;
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

public class ArpScan {
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref uint phyAddrLen);

    private static string Resolve(string ip) {
        try {
            uint dest = BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes(), 0);
            byte[] mac = new byte[6];
            uint len = (uint)mac.Length;
            if (SendARP(dest, 0, mac, ref len) != 0) return null;
            if (len < 6) return null;
            bool empty = true;
            for (int i = 0; i < 6; i++) { if (mac[i] != 0) { empty = false; break; } }
            if (empty) return null;
            return string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        } catch { return null; }
    }

    public static string[] Run(string[] ips, int concurrency) {
        var bag = new ConcurrentBag<string>();
        var sem = new SemaphoreSlim(concurrency);
        var tasks = new Task[ips.Length];
        for (int i = 0; i < ips.Length; i++) {
            string ip = ips[i];
            tasks[i] = Task.Run(() => {
                sem.Wait();
                try {
                    string mac = Resolve(ip);
                    if (mac != null) bag.Add(ip + " " + mac);
                } finally { sem.Release(); }
            });
        }
        Task.WaitAll(tasks);
        return bag.ToArray();
    }
}
'@
try { Add-Type -TypeDefinition $csharp -ErrorAction Stop } catch {}

$res = [ArpScan]::Run($ips, $Concurrency)
foreach ($line in $res) { Write-Output $line }
