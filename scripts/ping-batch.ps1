param(
    [Parameter(Mandatory = $true)]
    [string]$InputFile,
    [Parameter(Mandatory = $false)]
    [int]$TimeoutMs = 200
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
using System.Net.NetworkInformation;
using System.Threading.Tasks;
public class BatchPing {
    public static string[] Run(string[] ips, int timeoutMs) {
        var bag = new ConcurrentBag<string>();
        Parallel.ForEach(ips, new ParallelOptions { MaxDegreeOfParallelism = 256 }, ip => {
            try {
                using (var p = new Ping()) {
                    var r = p.Send(ip, timeoutMs);
                    if (r.Status == IPStatus.Success) bag.Add(ip);
                }
            } catch {}
        });
        return bag.ToArray();
    }
}
'@
try { Add-Type -TypeDefinition $csharp -ErrorAction Stop } catch {}

$res = [BatchPing]::Run($ips, $TimeoutMs)
foreach ($ip in $res) { Write-Output $ip }