param(
    [Parameter(Mandatory = $true)]
    [string]$IpAddress,
    
    [Parameter(Mandatory = $true)]
    [string]$SubnetMask,
    
    [Parameter(Mandatory = $true)]
    [string]$Gateway,
    
    [Parameter(Mandatory = $false)]
    [string[]]$DnsServers = @(),
    
    [Parameter(Mandatory = $false)]
    [string]$AdapterName = "Wi-Fi",
    
    [Parameter(Mandatory = $false)]
    [switch]$ValidateOnly = $false
)

$ErrorActionPreference = "Stop"
$result = @{ 
    success = $false; 
    error = $null; 
    ipAddress = $IpAddress;
    subnetMask = $SubnetMask;
    gateway = $Gateway;
    dnsServers = $DnsServers;
    adapterName = $AdapterName;
    previousConfig = $null;
    newConfig = $null;
}

function Test-IpAddress($ip) {
    $parts = $ip -split '\.'
    if ($parts.Count -ne 4) { return $false }
    
    foreach ($part in $parts) {
        $num = 0
        if (-not [int]::TryParse($part, [ref]$num)) { return $false }
        if ($num -lt 0 -or $num -gt 255) { return $false }
    }
    
    return $true
}

function Get-AdapterConfig($name) {
    try {
        $adapter = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
        if (-not $adapter) { return $null }
        
        $config = Get-NetIPConfiguration -InterfaceAlias $name -ErrorAction SilentlyContinue
        if (-not $config) { return $null }
        
        return @{
            Adapter = @{
                Name = $adapter.Name
                InterfaceAlias = $adapter.InterfaceAlias
                MacAddress = $adapter.MacAddress
                Status = $adapter.Status
            }
            IPv4Address = @{
                IPAddress = $config.IPv4Address.IPAddress
                PrefixLength = $config.IPv4Address.PrefixLength
                SubnetMask = (Convert-PrefixToMask $config.IPv4Address.PrefixLength)
            }
            IPv4DefaultGateway = @{
                NextHop = $config.IPv4DefaultGateway.NextHop
            }
            DNSServer = @{
                ServerAddresses = if ($config.DNSServer) { $config.DNSServer.ServerAddresses } else @()
            }
            DHCP = ($config.NetIPv4Interface.Dhcp -eq 'Enabled')
        }
    } catch {
        return $null
    }
}

function Convert-PrefixToMask($prefix) {
    if ($prefix -eq $null) { return "255.255.255.0" }
    
    $bits = [int]$prefix
    if ($bits -lt 0 -or $bits -gt 32) { $bits = 24 }
    
    $mask = 0
    for ($i = 0; $i -lt $bits; $i++) {
        $mask = $mask -bor (1 -shl (31 - $i))
    }
    
    $octets = @(
        ($mask -shr 24) -band 255,
        ($mask -shr 16) -band 255,
        ($mask -shr 8) -band 255,
        $mask -band 255
    )
    
    return $octets -join '.'
}

function Convert-MaskToPrefix($mask) {
    $parts = $mask -split '\.'
    if ($parts.Count -ne 4) { return 24 }
    
    $binary = ""
    foreach ($part in $parts) {
        $num = [int]$part
        $binary += [Convert]::ToString($num, 2).PadLeft(8, '0')
    }
    
    $ones = 0
    foreach ($char in $binary.ToCharArray()) {
        if ($char -eq '1') { $ones++ } else { break }
    }
    
    return $ones
}

try {
    # التحقق من صحة المدخلات
    if (-not (Test-IpAddress $IpAddress)) {
        throw "Invalid IP address format: $IpAddress"
    }
    
    if (-not (Test-IpAddress $SubnetMask)) {
        throw "Invalid subnet mask format: $SubnetMask"
    }
    
    if (-not (Test-IpAddress $Gateway)) {
        throw "Invalid gateway format: $Gateway"
    }
    
    foreach ($dns in $DnsServers) {
        if (-not (Test-IpAddress $dns)) {
            throw "Invalid DNS server format: $dns"
        }
    }
    
    # التحقق من وجود المحول
    $adapter = Get-NetAdapter -Name $AdapterName -ErrorAction SilentlyContinue
    if (-not $adapter) {
        throw "Network adapter '$AdapterName' not found"
    }
    
    # الحصول على الإعدادات الحالية
    $result.previousConfig = Get-AdapterConfig $AdapterName
    
    if ($ValidateOnly) {
        $result.success = $true
        $result.validation = @{
            ipValid = (Test-IpAddress $IpAddress)
            maskValid = (Test-IpAddress $SubnetMask)
            gatewayValid = (Test-IpAddress $Gateway)
            adapterExists = ($true)
            prefixLength = (Convert-MaskToPrefix $SubnetMask)
        }
        $result | ConvertTo-Json -Compress
        exit 0
    }
    
    # تعطيل DHCP أولاً إذا كان مفعلاً
    $currentConfig = Get-NetIPConfiguration -InterfaceAlias $AdapterName -ErrorAction SilentlyContinue
    if ($currentConfig -and $currentConfig.NetIPv4Interface.Dhcp -eq 'Enabled') {
        Set-NetIPInterface -InterfaceAlias $AdapterName -Dhcp Disabled -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    
    # حساب prefix length من subnet mask
    $prefixLength = Convert-MaskToPrefix $SubnetMask
    
    # تعيين IP ثابت
    $null = Remove-NetIPAddress -InterfaceAlias $AdapterName -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    
    $ipParams = @{
        InterfaceAlias = $AdapterName
        IPAddress = $IpAddress
        PrefixLength = $prefixLength
        DefaultGateway = $Gateway
        ErrorAction = 'Stop'
    }
    
    New-NetIPAddress @ipParams
    
    # تعيين DNS servers إذا تم توفيرها
    if ($DnsServers.Count -gt 0) {
        # إزالة إعدادات DNS الحالية
        Set-DnsClientServerAddress -InterfaceAlias $AdapterName -ResetServerAddresses -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
        
        # تعيين DNS servers الجديدة
        Set-DnsClientServerAddress -InterfaceAlias $AdapterName -ServerAddresses $DnsServers -ErrorAction Stop
    }
    
    # تأكيد التغييرات
    Start-Sleep -Milliseconds 1000
    
    # الحصول على الإعدادات الجديدة
    $result.newConfig = Get-AdapterConfig $AdapterName
    
    # التحقق من تطبيق التغييرات
    if ($result.newConfig -and 
        $result.newConfig.IPv4Address.IPAddress -eq $IpAddress -and
        $result.newConfig.IPv4DefaultGateway.NextHop -eq $Gateway) {
        $result.success = $true
    } else {
        throw "Failed to verify IP configuration changes"
    }
    
    # إعادة تشغيل خدمة DHCP للشبكة اللاسلكية
    try {
        Restart-Service -Name WlanSvc -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    } catch {
        # تجاهل أخطاء إعادة تشغيل الخدمة
    }
    
} catch {
    $result.error = $_.Exception.Message
    
    # محاولة استعادة DHCP في حالة الفشل
    try {
        Set-NetIPInterface -InterfaceAlias $AdapterName -Dhcp Enabled -ErrorAction SilentlyContinue
        Set-DnsClientServerAddress -InterfaceAlias $AdapterName -ResetServerAddresses -ErrorAction SilentlyContinue
    } catch {
        # تجاهل أخطاء الاستعادة
    }
}

$result | ConvertTo-Json -Compress