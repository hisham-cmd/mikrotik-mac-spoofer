param(
    [int]$MaxNeighbors = 4096
)

$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# SSID of the connected WLAN (single call, used for the report only)
$connectedSsid = ''
$wlanLine = @(netsh wlan show interfaces 2>$null) | Where-Object { $_ -match '^\s*SSID\s+:' } | Select-Object -First 1
if ($wlanLine) {
    $connectedSsid = (($wlanLine -split ':', 2)[1]).Trim()
}

$connectedBssid = ''
$bssidLine = @(netsh wlan show interfaces 2>$null) | Where-Object { $_ -match 'BSSID' } | Select-Object -First 1
if ($bssidLine) {
    $connectedBssid = (($bssidLine -split ':', 2)[1]).Trim()
}

$adapters = @()
foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })) {
    $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' })
    if ($ips.Count -eq 0) { continue }
    $ip = $ips | Select-Object -First 1
    $gw = (Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -ne '0.0.0.0' } | Select-Object -First 1).NextHop
    $dns = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty ServerAddresses)
    $ssid = ''
    if ($a.InterfaceDescription -match 'Wireless|WiFi|WLAN|802\.11') { $ssid = $connectedSsid }
    $adapters += [pscustomobject]@{
        alias        = $a.Name
        description  = $a.InterfaceDescription
        ip           = $ip.IPAddress
        prefixLength = [int]$ip.PrefixLength
        gateway      = "$gw"
        dns          = ($dns -join ',')
        ssid         = $ssid
        ifIndex      = [int]$a.ifIndex
        mac          = "$($a.MacAddress)"
    }
}

# Neighbor (ARP) table: keeps devices the OS already talked to even when they
# block ICMP (phones) and reports entries whose MAC the hotspot hides.
$neighbors = @()
$seen = @{}
foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    if ($n.IPAddress -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { continue }
    if ($n.State -eq 'Permanent') { continue }
    if ($seen.ContainsKey($n.IPAddress)) { continue }
    $seen[$n.IPAddress] = $true
    $neighbors += [pscustomobject]@{
        ip      = $n.IPAddress
        mac     = (("$($n.LinkLayerAddress)") -replace '-', ':').ToUpper()
        state   = "$($n.State)"
        ifIndex = [int]$n.InterfaceIndex
        alias   = "$($n.InterfaceAlias)"
    }
    if ($neighbors.Count -ge $MaxNeighbors) { break }
}

# كل نقاط البث الظاهرة: BSSID هو MAC حقيقي لجهاز شبكي (AP/Router).
$wifiAps = @()
$curSsid = ''
foreach ($line in @(netsh wlan show networks mode=bssid 2>$null)) {
    if ($line -match '^SSID\s+\d+\s*:\s*(.*)$') {
        $curSsid = $Matches[1].Trim()
        continue
    }
    if ($line -match '^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5})') {
        $wifiAps += [pscustomobject]@{ ssid = $curSsid; bssid = $Matches[1].ToUpper(); signal = ''; channel = '' }
        continue
    }
    if ($wifiAps.Count -gt 0 -and $line -match '^\s*Signal\s*:\s*(\d+)%') {
        $wifiAps[-1].signal = "$($Matches[1])%"
        continue
    }
    if ($wifiAps.Count -gt 0 -and $line -match '^\s*Channel\s*:\s*(\d+)') {
        $wifiAps[-1].channel = "$($Matches[1])"
        continue
    }
}
$wifiAps = @($wifiAps | Where-Object { $_.bssid } | Sort-Object bssid -Unique)

$result = [pscustomobject]@{
    success   = $true
    hostname  = $env:COMPUTERNAME
    bssid     = $connectedBssid
    adapters  = @($adapters)
    neighbors = @($neighbors)
    wifiAps   = @($wifiAps)
}

ConvertTo-Json -InputObject $result -Compress -Depth 5
