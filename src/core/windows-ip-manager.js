const { exec, execFile } = require('child_process');
const path = require('path');
const logger = require('../utils/logger');

class WindowsIpManager {
  async getCurrentIpConfig(adapterName = "Wi-Fi") {
    return new Promise((resolve, reject) => {
      const command = `try {
  $config = Get-NetIPConfiguration -InterfaceAlias "${adapterName}" -ErrorAction SilentlyContinue
  if (-not $config) { throw "Adapter not found" }
  
  $dhcpEnabled = if ($config.NetIPv4Interface.Dhcp -eq "Enabled") { $true } else { $false }
  $ipAddress = if ($config.IPv4Address) { $config.IPv4Address.IPAddress } else { "" }
  
  $prefix = if ($config.IPv4Address) { $config.IPv4Address.PrefixLength } else { 24 }
  $subnetMask = if ($prefix -eq 24) { "255.255.255.0" } elseif ($prefix -eq 16) { "255.255.0.0" } elseif ($prefix -eq 8) { "255.0.0.0" } else { "255.255.255.0" }
  
  $defaultGateway = if ($config.IPv4DefaultGateway) { $config.IPv4DefaultGateway.NextHop } else { "" }
  $dnsServers = if ($config.DNSServer) { @($config.DNSServer.ServerAddresses) } else { @("8.8.8.8", "8.8.4.4") }
  
  $result = @{
    dhcpEnabled = $dhcpEnabled
    ipAddress = $ipAddress
    subnetMask = $subnetMask
    defaultGateway = $defaultGateway
    dnsServers = $dnsServers
    adapterName = $config.InterfaceAlias
  }
  $result | ConvertTo-Json -Compress
} catch {
  $fallback = @{
    dhcpEnabled = $true
    ipAddress = ""
    subnetMask = "255.255.255.0"
    defaultGateway = ""
    dnsServers = @("8.8.8.8", "8.8.4.4")
    adapterName = "${adapterName}"
    error = $_.Exception.Message
  }
  $fallback | ConvertTo-Json -Compress
}`;

      exec(`powershell -Command "${command}"`, { timeout: 10000 }, (err, stdout) => {
        if (err) {
          logger.warn("PowerShell get IP config failed: " + err.message);
          resolve({
            dhcpEnabled: true,
            ipAddress: "",
            subnetMask: "255.255.255.0",
            defaultGateway: "",
            dnsServers: ["8.8.8.8", "8.8.4.4"],
            adapterName: adapterName,
            error: err.message
          });
          return;
        }

        try {
          const result = JSON.parse(stdout.trim());
          resolve(result);
        } catch (parseErr) {
          logger.warn("Failed to parse PowerShell IP config");
          resolve({
            dhcpEnabled: true,
            ipAddress: "",
            subnetMask: "255.255.255.0",
            defaultGateway: "",
            dnsServers: ["8.8.8.8", "8.8.4.4"],
            adapterName: adapterName,
            error: parseErr.message
          });
        }
      });
    });
  }

  cidrToMask(cidr) {
    if (typeof cidr === "string" && cidr.includes(".")) {
      return cidr;
    }
    
    const bits = parseInt(cidr);
    if (isNaN(bits) || bits < 0 || bits > 32) return "255.255.255.0";
    
    let mask = 0;
    for (let i = 0; i < bits; i++) {
      mask |= (1 << (31 - i));
    }
    
    return [
      (mask >>> 24) & 255,
      (mask >>> 16) & 255,
      (mask >>> 8) & 255,
      mask & 255
    ].join(".");
  }

  calculateSubnetMask(ip, gateway) {
    if (!ip || !gateway) return "255.255.255.0";
    
    const ipParts = ip.split(".").map(Number);
    const gatewayParts = gateway.split(".").map(Number);
    
    let commonBits = 0;
    for (let i = 0; i < 4; i++) {
      if (ipParts[i] === gatewayParts[i]) {
        commonBits += 8;
      } else {
        const xor = ipParts[i] ^ gatewayParts[i];
        let bits = 0;
        for (let j = 7; j >= 0; j--) {
          if ((xor & (1 << j)) === 0) {
            bits++;
          } else {
            break;
          }
        }
        commonBits += bits;
        break;
      }
    }
    
    if (commonBits >= 24) return "255.255.255.0";
    if (commonBits >= 16) return "255.255.0.0";
    return "255.0.0.0";
  }

  async setStaticIp(ip, subnetMask, gateway, dnsServers = [], adapterName = "Wi-Fi") {
    return new Promise((resolve, reject) => {
      if (!this.isValidIp(ip) || !this.isValidIp(subnetMask) || !this.isValidIp(gateway)) {
        reject(new Error("Invalid IP address format"));
        return;
      }

      const scriptPath = path.join(__dirname, "..", "..", "scripts", "set-static-ip.ps1");
      const args = [
        "-IpAddress", ip,
        "-SubnetMask", subnetMask,
        "-Gateway", gateway,
        "-AdapterName", adapterName
      ];

      if (dnsServers.length > 0) {
        args.push("-DnsServers");
        args.push(...dnsServers);
      }

      execFile("powershell.exe", [
        "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-File", scriptPath,
        ...args
      ], { timeout: 30000 }, (err, stdout, stderr) => {
        if (err) {
          const stderrMsg = (stderr || "").trim().slice(0, 500);
          reject(new Error(`PowerShell error: ${err.message} | stderr: ${stderrMsg || "(empty)"}`));
          return;
        }

        try {
          const result = JSON.parse(stdout.trim());
          if (result.success) {
            logger.info(`Static IP configured: ${ip}/${subnetMask} on ${adapterName}`);
            resolve(result);
          } else {
            reject(new Error(result.error || "Failed to set static IP"));
          }
        } catch (parseErr) {
          reject(new Error(`Failed to parse PowerShell output: ${parseErr.message}`));
        }
      });
    });
  }

  async enableDhcp(adapterName = "Wi-Fi") {
    return new Promise((resolve, reject) => {
      const commands = [
        `netsh interface ip set address name="${adapterName}" dhcp`,
        `netsh interface ip set dns name="${adapterName}" dhcp`
      ];

      const executeCommand = (index) => {
        if (index >= commands.length) {
          logger.info(`DHCP enabled on ${adapterName}`);
          resolve({
            success: true,
            adapterName,
            dhcp: true
          });
          return;
        }

        exec(commands[index], { timeout: 15000 }, (err) => {
          if (err) {
            logger.warn(`DHCP command failed: ${err.message}`);
          }
          setTimeout(() => executeCommand(index + 1), 500);
        });
      };

      executeCommand(0);
    });
  }

  isValidIp(ip) {
    const parts = ip.split(".");
    if (parts.length !== 4) return false;
    
    for (const part of parts) {
      const num = parseInt(part, 10);
      if (isNaN(num) || num < 0 || num > 255) return false;
    }
    
    return true;
  }

  async testConnection(ip, timeout = 3000) {
    return new Promise((resolve) => {
      exec(`ping -n 1 -w ${timeout} ${ip}`, { timeout: timeout + 1000 }, (err) => {
        resolve(!err);
      });
    });
  }

  async resetAdapter(adapterName = "Wi-Fi") {
    return new Promise((resolve, reject) => {
      const commands = [
        `netsh interface set interface "${adapterName}" disable`,
        `timeout /t 2 /nobreak > nul`,
        `netsh interface set interface "${adapterName}" enable`
      ];

      exec(commands.join(" && "), { shell: true, timeout: 30000 }, (err) => {
        if (err) {
          reject(new Error(`Failed to reset adapter: ${err.message}`));
          return;
        }
        
        logger.info(`Adapter ${adapterName} reset successfully`);
        resolve({ success: true, adapterName });
      });
    });
  }

  async getNetworkAdapters() {
    return new Promise((resolve, reject) => {
      exec('powershell "Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress | ConvertTo-Json"', 
        { timeout: 10000 }, (err, stdout) => {
          if (err) {
            reject(new Error(`Failed to get adapters: ${err.message}`));
            return;
          }

          try {
            const adapters = JSON.parse(stdout);
            resolve(adapters);
          } catch (parseErr) {
            reject(new Error(`Failed to parse adapters: ${parseErr.message}`));
          }
        }
      );
    });
  }
}

module.exports = new WindowsIpManager();
