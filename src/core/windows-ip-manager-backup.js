const { exec, execFile } = require('child_process');
const path = require('path');
const logger = require('../utils/logger');

class WindowsIpManager {
  /**
   * الحصول على معلومات IP الحالية
   */
  async getCurrentIpConfig(adapterName = 'Wi-Fi') {
    return new Promise((resolve, reject) => {
      exec(`netsh interface ip show config name="${adapterName}"`, { timeout: 10000 }, (err, stdout) => {
        if (err) {
          reject(new Error(`Failed to get IP config: ${err.message}`));
          return;
        }

        const result = {
          dhcpEnabled: false,
          ipAddress: '',
          subnetMask: '',
          defaultGateway: '',
          dnsServers: [],
          adapterName
        };

        const lines = stdout.split('\n');
        let inAddressSection = false;
        let inDnsSection = false;

        for (const line of lines) {
          const trimmed = line.trim();
          
          if (trimmed.includes('DHCP enabled:')) {
            result.dhcpEnabled = trimmed.includes('Yes');
          }
          
          if (trimmed.includes('IP Address:')) {
            const match = trimmed.match(/IP Address:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
            if (match) result.ipAddress = match[1];
          }
          
          if (trimmed.includes('Subnet Prefix:')) {
            const match = trimmed.match(/Subnet Prefix:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
            if (match) result.subnetMask = this.cidrToMask(match[1]);
          }
          
          if (trimmed.includes('Default Gateway:')) {
            const match = trimmed.match(/Default Gateway:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
            if (match) result.defaultGateway = match[1];
          }
          
          if (trimmed.includes('Statically Configured DNS Servers:')) {
            inDnsSection = true;
          } else if (inDnsSection && trimmed) {
            const ipMatch = trimmed.match(/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/);
            if (ipMatch) {
              result.dnsServers.push(ipMatch[0]);
            }
          }
          
          if (trimmed === '' && inDnsSection) {
            inDnsSection = false;
          }
        }

        // إذا لم نجد المعلومات، نستخدم PowerShell
        if (!result.ipAddress || !result.subnetMask) {
          this.getCurrentIpConfigPs(adapterName)
            .then(psResult => resolve({ ...result, ...psResult }))
            .catch(() => resolve(result));
        } else {
          resolve(result);
        }
      });
    });
  }

  /**
   * استخدام PowerShell للحصول على معلومات IP
   */
  async getCurrentIpConfigPs(adapterName = 'Wi-Fi') {
    return new Promise((resolve, reject) => {
      const command = `Get-NetIPConfiguration -InterfaceAlias "${adapterName}" | Select-Object IPv4Address, IPv4DefaultGateway, DNSServer | ConvertTo-Json`;
      exec(`powershell -Command "${command}"`, { timeout: 10000 }, (err, stdout) => {
        if (err) {
          reject(new Error(`PowerShell error: ${err.message}`));
          return;
        }

        try {
          const result = JSON.parse(stdout);
          const config = {
            ipAddress: result.IPv4Address?.IPAddress || '',
            subnetMask: result.IPv4Address?.PrefixLength ? 
                       this.cidrToMask(result.IPv4Address.PrefixLength) : '',
            defaultGateway: result.IPv4DefaultGateway?.NextHop || '',
            dnsServers: result.DNSServer?.ServerAddresses || []
          };
          resolve(config);
        } catch (parseErr) {
          reject(new Error(`Failed to parse PowerShell output: ${parseErr.message}`));
        }
      });
    });
  }

  /**
   * تحويل CIDR إلى Subnet Mask
   */
  cidrToMask(cidr) {
    if (typeof cidr === 'string' && cidr.includes('.')) {
      return cidr; // Already a mask
    }
    
    const bits = parseInt(cidr);
    if (isNaN(bits) || bits < 0 || bits > 32) return '255.255.255.0';
    
    let mask = 0;
    for (let i = 0; i < bits; i++) {
      mask |= (1 << (31 - i));
    }
    
    return [
      (mask >>> 24) & 255,
      (mask >>> 16) & 255,
      (mask >>> 8) & 255,
      mask & 255
    ].join('.');
  }

  /**
   * حساب Subnet Mask من IP و Gateway
   */
  calculateSubnetMask(ip, gateway) {
    // تحليل IP و Gateway إلى octets
    const ipParts = ip.split('.').map(Number);
    const gatewayParts = gateway.split('.').map(Number);
    
    // حساب الشبكة المشتركة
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
    
    // العودة إلى أقرب subnet mask شائع
    if (commonBits >= 24) return '255.255.255.0';
    if (commonBits >= 16) return '255.255.0.0';
    return '255.0.0.0';
  }

  /**
   * تعيين IP ثابت للشبكة
   */
  async setStaticIp(ip, subnetMask, gateway, dnsServers = [], adapterName = 'Wi-Fi') {
    return new Promise((resolve, reject) => {
      // التحقق من صحة المدخلات
      if (!this.isValidIp(ip) || !this.isValidIp(subnetMask) || !this.isValidIp(gateway)) {
        reject(new Error('Invalid IP address format'));
        return;
      }

      // بناء أوامر netsh
      const commands = [
        `netsh interface ip set address name="${adapterName}" static ${ip} ${subnetMask} ${gateway} 1`
      ];

      // إعداد DNS إذا تم توفيره
      if (dnsServers.length > 0) {
        commands.push(`netsh interface ip set dns name="${adapterName}" static ${dnsServers[0]}`);
        
        if (dnsServers.length > 1) {
          commands.push(`netsh interface ip add dns name="${adapterName}" ${dnsServers[1]} index=2`);
        }
      }

      // تنفيذ الأوامر بالتتابع
      const executeCommand = (index) => {
        if (index >= commands.length) {
          logger.info(`Static IP configured: ${ip}/${subnetMask} on ${adapterName}`);
          resolve({
            success: true,
            ip,
            subnetMask,
            gateway,
            dnsServers,
            adapterName
          });
          return;
        }

        exec(commands[index], { timeout: 15000 }, (err) => {
          if (err) {
            // DNS قد يكون اختياريًا، نواصل مع الخطأ
            logger.warn(`Command failed (${commands[index]}): ${err.message}`);
          }
          
          // تأخير قصير بين الأوامر
          setTimeout(() => executeCommand(index + 1), 500);
        });
      };

      logger.info(`Configuring static IP: ${ip} on ${adapterName}`);
      executeCommand(0);
    });
  }

  /**
   * تفعيل DHCP
   */
  async enableDhcp(adapterName = 'Wi-Fi') {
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

  /**
   * التحقق من صحة عنوان IP
   */
  isValidIp(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return false;
    
    for (const part of parts) {
      const num = parseInt(part, 10);
      if (isNaN(num) || num < 0 || num > 255) return false;
    }
    
    return true;
  }

  /**
   * التحقق من اتصال IP
   */
  async testConnection(ip, timeout = 3000) {
    return new Promise((resolve) => {
      exec(`ping -n 1 -w ${timeout} ${ip}`, { timeout: timeout + 1000 }, (err) => {
        resolve(!err);
      });
    });
  }

  /**
   * إعادة تعيين محول الشبكة
   */
  async resetAdapter(adapterName = 'Wi-Fi') {
    return new Promise((resolve, reject) => {
      const commands = [
        `netsh interface set interface "${adapterName}" disable`,
        `timeout /t 2 /nobreak > nul`,
        `netsh interface set interface "${adapterName}" enable`
      ];

      exec(commands.join(' && '), { shell: true, timeout: 30000 }, (err) => {
        if (err) {
          reject(new Error(`Failed to reset adapter: ${err.message}`));
          return;
        }
        
        logger.info(`Adapter ${adapterName} reset successfully`);
        resolve({ success: true, adapterName });
      });
    });
  }

  /**
   * الحصول على جميع محولات الشبكة
   */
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