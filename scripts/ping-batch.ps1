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
using System.Threading;
using System.Threading.Tasks;
public class BatchPing {
    // SendPingAsync بدل Send المتزامن: يرفع الإنتاجية من ~20 إلى ~500 عنوان/ثانية
    // على شبكات Wi-Fi، وهو ما يجعل مسح /16 كاملاً ممكناً.
    public static async Task<string[]> Run(string[] ips, int timeoutMs) {
        var bag = new ConcurrentBag<string>();
        var sem = new SemaphoreSlim(384);
        var tasks = new Task[ips.Length];
        for (int i = 0; i < ips.Length; i++) {
            string ip = ips[i];
            tasks[i] = Task.Run(async () => {
                await sem.WaitAsync().ConfigureAwait(false);
                try {
                    using (var p = new Ping()) {
                        var r = await p.SendPingAsync(ip, timeoutMs).ConfigureAwait(false);
                        if (r.Status == IPStatus.Success) bag.Add(ip);
                    }
                } catch { } finally { sem.Release(); }
            });
        }
        await Task.WhenAll(tasks).ConfigureAwait(false);
        return bag.ToArray();
    }
}
'@
try { Add-Type -TypeDefinition $csharp -ErrorAction Stop } catch {}

$res = [BatchPing]::Run($ips, $TimeoutMs).GetAwaiter().GetResult()
foreach ($ip in $res) { Write-Output $ip }