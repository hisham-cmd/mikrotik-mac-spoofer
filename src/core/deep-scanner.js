const { execFile } = require('child_process');
const net = require('net');
const path = require('path');
const logger = require('../utils/logger');
const MikrotikApi = require('./mikrotik-api');
const snmpClient = require('./snmp-client');
const wifiManager = require('./wifi-manager');
const config = require('../../config/default.json');

const SCAN_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'scan-deep.ps1');
const FALLBACK_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'scan-fallback.ps1');
const POWER_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'scan-power.ps1');
const PING_BATCH_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'ping-batch.ps1');
const CONTEXT_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'scan-context.ps1');

const mikrotikApi = new MikrotikApi(config.router || {});
const fs = require('fs');
const os = require('os');

// Ping a list of IPs in a single PowerShell process (C# parallel Ping) instead of
// spawning one ping.exe per IP. Returns array of responding IPs.
async function pingIpsBatch(ips, timeoutMs = 200) {
  if (!ips || ips.length === 0) return [];
  const uniq = [...new Set(ips)];
  const tmpFile = path.join(os.tmpdir(), `ping-batch-${Date.now()}-${Math.random().toString(36).slice(2)}.txt`);
  try {
    fs.writeFileSync(tmpFile, uniq.join('\n'), 'utf-8');
    const out = await new Promise((resolve) => {
      execFile('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', PING_BATCH_SCRIPT, '-InputFile', tmpFile, '-TimeoutMs', String(timeoutMs)], { timeout: 400000 }, (err, stdout) => {
        resolve(err ? '' : (stdout || ''));
      });
    });
    return (out || '').split(/\r?\n/).map(s => s.trim()).filter(s => /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s));
  } catch (e) {
    return [];
  } finally {
    try { fs.unlinkSync(tmpFile); } catch (e) {}
  }
}

// قراءة MAC مباشرة عبر ARP (SendARP) — تكتشف الأجهزة الصامتة التي لا ترد
// على ICMP ولا تفتح منفذاً، وهي الطريقة التي أظهرت عشرات الأجهزة الحقيقية.
async function arpScanIps(ips, concurrency = 128) {
  if (!ips || ips.length === 0) return [];
  const uniq = [...new Set(ips)];
  const ARP_SCAN_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'arp-scan.ps1');
  const tmpFile = path.join(os.tmpdir(), `arp-scan-${Date.now()}-${Math.random().toString(36).slice(2)}.txt`);
  try {
    fs.writeFileSync(tmpFile, uniq.join('\n'), 'utf-8');
    const out = await new Promise((resolve) => {
      execFile('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ARP_SCAN_SCRIPT, '-InputFile', tmpFile, '-Concurrency', String(concurrency)], { timeout: 120000 }, (err, stdout) => {
        resolve(err && !stdout ? '' : (stdout || ''));
      });
    });
    const res = [];
    for (const line of (out || '').split(/\r?\n/)) {
      const m = line.trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9A-Fa-f:]{17})$/);
      if (m) res.push({ ip: m[1], mac: normalizeMac(m[2]) });
    }
    return res;
  } catch (e) {
    return [];
  } finally {
    try { fs.unlinkSync(tmpFile); } catch (e) {}
  }
}

// ==================== SMART SCOPE / MAC HELPERS ====================
// Hotspot routers answer ARP for blocked or inactive leases with placeholder
// MACs. Those must never be treated as a real device MAC.
const FAKE_MAC_SET = new Set([
  '00:00:00:00:00:00',
  '00:00:00:00:00:0E',
  '02:00:00:00:00:00',
  'FF:FF:FF:FF:FF:FF',
]);

function normalizeMac(mac) {
  return (mac || '').toUpperCase().replace(/-/g, ':');
}

function isMulticastMac(mac) {
  const b = parseInt(normalizeMac(mac).slice(0, 2), 16);
  return !isNaN(b) && (b & 1) === 1;
}

function isLocallyAdministeredMac(mac) {
  const b = parseInt(normalizeMac(mac).slice(0, 2), 16);
  return !isNaN(b) && (b & 2) === 2;
}

function macIsUsable(mac) {
  const m = normalizeMac(mac);
  if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(m)) return false;
  if (FAKE_MAC_SET.has(m)) return false;
  if (isMulticastMac(m)) return false;
  return true;
}

function macKind(mac) {
  const m = normalizeMac(mac);
  if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(m)) return 'none';
  if (FAKE_MAC_SET.has(m)) return 'fake';
  if (isMulticastMac(m)) return 'multicast';
  if (isLocallyAdministeredMac(m)) return 'random';
  return 'unicast';
}

function ipToInt(ip) {
  return ip.split('.').reduce((acc, oct) => ((acc * 256) + (parseInt(oct, 10) || 0)), 0);
}

// عدد البتات المشتركة بين عنوانين — نستخدمه لتوسيع النطاق إلى الشبكة الأم
// الحقيقية عندما توزّع البوابة عناوين من /16 بينما يعطي المحوّل قناع /24.
function commonPrefixLength(ipA, ipB) {
  let x = ipToInt(ipA) ^ ipToInt(ipB);
  let bits = 0;
  while (x > 0) { bits++; x = Math.floor(x / 2); }
  return 32 - bits;
}

function inSamePrefix(ip, baseIp, prefixLength) {
  const size = Math.pow(2, 32 - prefixLength);
  return Math.floor(ipToInt(ip) / size) === Math.floor(ipToInt(baseIp) / size);
}

function intToIp(n) {
  return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.');
}

function isValidIPv4(ip) {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4) return false;
  return parts.every(p => /^\d{1,3}$/.test(p) && parseInt(p, 10) >= 0 && parseInt(p, 10) <= 255);
}

// Enumerate the /24 prefixes that make up the real subnet the adapter is on.
// Uses the actual prefix length (netmask) instead of assuming /24, so devices
// on 172.21.16.x are inside the scope when the adapter mask is /16 or /22.
function enumeratePrefixes(ip, prefixLength, maxPrefixes = 256) {
  if (!isValidIPv4(ip)) return [];
  const len = Math.min(Math.max(parseInt(prefixLength, 10) || 24, 16), 24);
  const blockSize = Math.pow(2, 32 - len);
  const base = Math.floor(ipToInt(ip) / blockSize) * blockSize;
  const count = Math.min(Math.pow(2, 24 - len), maxPrefixes);
  const out = [];
  for (let i = 0; i < count; i++) {
    const prefix = intToIp(base + i * 256).split('.').slice(0, 3).join('.');
    const firstOctet = parseInt(prefix.split('.')[0], 10);
    if (firstOctet >= 224) continue; // multicast / experimental
    out.push(prefix);
  }
  return out;
}

// Builds the sweep scope from the adapter's real netmask and every hint we
// have (gateway, favorites, OS neighbor table). Every network is different,
// so nothing here assumes a fixed /24 or a fixed gateway position.
function buildScanScope(opts) {
  const {
    gateway, ourIp, subnet, adapter, neighbors, favorites,
    maxSweepPrefixes = 48, maxSubnetPrefixes = 256,
  } = opts || {};

  let prefixLength = adapter && adapter.prefixLength ? parseInt(adapter.prefixLength, 10) : 24;
  if (!(prefixLength >= 16 && prefixLength <= 24)) prefixLength = prefixLength < 16 ? 16 : 24;

  let scanIp = (adapter && adapter.ip) || ourIp || gateway || '';
  if (subnet) {
    const [addr, bits] = String(subnet).split('/');
    if (isValidIPv4(addr)) {
      scanIp = addr;
      const b = parseInt(bits, 10);
      if (b >= 16 && b <= 24) prefixLength = b;
    }
  }
  if (!isValidIPv4(scanIp)) scanIp = isValidIPv4(gateway) ? gateway : '192.168.1.1';

  // في شبكات الهوتسبوت يوزّع الراوتر عناوين من /16 كامل بينما يعطي المحوّل
  // قناعاً /24 (البوابة في 172.21.15.x والجهاز في 172.21.43.x والجوال في
  // 172.21.3.x). لذلك إذا كانت البوابة أو جهاز مفضّل أو جار خارج قناع المحوّل
  // نوسّع النطاق إلى الشبكة الأم المشتركة (حتى /16) بدل تجاهل تلك الشبكات.
  const scopeHints = [];
  scopeHints.push(gateway);
  for (const f of (favorites || [])) scopeHints.push(f && f.ip);
  for (const n of (neighbors || [])) {
    // نتجاهل جيران محوّلات أخرى (VPN / Docker / VirtualBox)
    if (adapter && adapter.ifIndex && n && n.ifIndex && n.ifIndex !== adapter.ifIndex) continue;
    scopeHints.push(n && n.ip);
  }
  for (const hint of scopeHints) {
    if (!isValidIPv4(hint) || prefixLength <= 16) continue;
    if (!isValidIPv4(scanIp) || inSamePrefix(hint, scanIp, prefixLength)) continue;
    const common = commonPrefixLength(scanIp, hint);
    if (common < 16 || common >= prefixLength) continue;
    // نفس /20 أو أضيق: نوسّع للشبكة المشتركة فقط.
    // أوسع من ذلك داخل نفس /16 = تجميعة DHCP للهوتسبوت → نمسح /16 كاملاً.
    prefixLength = common >= 20 ? common : 16;
  }

  const subnetPrefixes = enumeratePrefixes(scanIp, prefixLength, maxSubnetPrefixes);
  const blockSize = Math.pow(2, 32 - prefixLength);
  const baseInt = Math.floor(ipToInt(scanIp) / blockSize) * blockSize;
  const cidr = `${intToIp(baseInt)}/${prefixLength}`;

  const priority = [];
  const push = (ip) => {
    if (!isValidIPv4(ip)) return;
    const p = String(ip).split('.').slice(0, 3).join('.');
    if (!priority.includes(p)) priority.push(p);
  };
  push(ourIp);
  push(gateway);
  for (const f of (favorites || [])) push(f && f.ip);
  for (const h of (neighbors || [])) push(h && h.ip);

  const inside = priority.filter(p => subnetPrefixes.includes(p));
  const ordered = inside.concat(subnetPrefixes.filter(p => !inside.includes(p)));

  return {
    cidr,
    prefixLength,
    scanIp,
    subnetPrefixes,
    // القائمة الكاملة (الأولوية أولاً) بدون اقتطاع، حتى تُمسح شبكات /16 كاملة
    sweepPrefixes: ordered,
    priorityPrefixes: ordered.slice(0, maxSweepPrefixes),
    totalSubnetPrefixes: subnetPrefixes.length,
  };
}

// Reads the real adapter netmask + gateway and the OS neighbor table in a
// single PowerShell call.
async function getNetworkContext() {
  try {
    const raw = await runPowerShell(CONTEXT_SCRIPT, []);
    if (!raw || raw.success === false) return { adapters: [], neighbors: [], bssid: '', wifiAps: [] };
    return { adapters: raw.adapters || [], neighbors: raw.neighbors || [], bssid: raw.bssid || '', wifiAps: raw.wifiAps || [] };
  } catch (e) {
    logger.warn(`[PROBE] تعذر قراءة سياق الشبكة: ${e.message}`);
    return { adapters: [], neighbors: [], bssid: '', wifiAps: [] };
  }
}

function pickAdapter(adapters, gateway, ourIp) {
  if (!adapters || adapters.length === 0) return null;
  const withGateway = adapters.filter(a => a.gateway && a.gateway !== '0.0.0.0' && a.gateway !== '');
  const pool = withGateway.length ? withGateway : adapters;
  const exactGateway = pool.filter(a => gateway && a.gateway === gateway);
  const exactIp = pool.filter(a => ourIp && a.ip === ourIp);
  const candidates = exactGateway.length ? exactGateway : (exactIp.length ? exactIp : pool);
  const wireless = candidates.find(a => /Wireless|WiFi|WLAN|802\.11/i.test(a.description || '') || a.ssid);
  return wireless || candidates[0];
}

function runPowerShell(scriptPath, args) {
  return new Promise((resolve, reject) => {
    const params = [
      '-NoProfile', '-ExecutionPolicy', 'Bypass',
      '-File', scriptPath, ...args,
    ];
    execFile('powershell.exe', params, { timeout: 300000 }, (err, stdout, stderr) => {
      if (err) {
        const stderrMsg = stderr ? stderr.trim().slice(0, 500) : '';
        logger.error('PowerShell exec error', err.message + (stderrMsg ? ' | stderr: ' + stderrMsg : ''));
        reject(new Error(`PowerShell error: ${err.message}`));
        return;
      }
      try {
        const allOutput = stdout.trim();
        const jsonStart = allOutput.indexOf('{');
        const jsonEnd = allOutput.lastIndexOf('}');
        if (jsonStart >= 0 && jsonEnd > jsonStart) {
          resolve(JSON.parse(allOutput.substring(jsonStart, jsonEnd + 1)));
        } else {
          reject(new Error(stderr || 'No JSON found in output'));
        }
      } catch (parseErr) {
        reject(new Error(`Parse error: ${parseErr.message}`));
      }
    });
  });
}

const VENDOR_DB = {
  'DC:2C:6E': 'MikroTik', '4C:5E:0C': 'MikroTik', '64:D1:54': 'MikroTik', '00:0C:42': 'MikroTik',
  '00:1A:8C': 'MikroTik', '6C:3B:6B': 'MikroTik', '04:18:D6': 'MikroTik', '74:4D:28': 'MikroTik',
  'E4:5D:52': 'MikroTik', '20:40:C0': 'MikroTik', 'C0:3C:04': 'MikroTik', '18:FD:74': 'MikroTik',
  '00:17:C5': 'Apple', '00:1E:C2': 'Apple', '00:1F:5B': 'Apple', '00:23:DF': 'Apple',
  '00:26:08': 'Apple', '00:26:4A': 'Apple', '00:50:E4': 'Apple', '04:0C:CE': 'Apple',
  '04:26:65': 'Apple', '04:7C:16': 'Apple', '08:66:98': 'Apple', '10:05:CA': 'Apple',
  '10:9A:DD': 'Apple', '14:7D:DA': 'Apple', '14:99:E2': 'Apple', '18:65:90': 'Apple',
  '1C:36:BB': 'Apple', '20:3C:AE': 'Apple', '24:1E:7B': 'Apple', '28:37:37': 'Apple',
  '28:53:2D': 'Apple', '2C:20:53': 'Apple', '30:10:B3': 'Apple', '34:81:C4': 'Apple',
  '3C:22:FB': 'Apple', '3C:D0:F8': 'Apple', '40:CB:C0': 'Apple', '44:00:10': 'Apple',
  '44:D8:84': 'Apple', '48:43:7C': 'Apple', '48:60:BC': 'Apple', '48:A4:72': 'Apple',
  '4C:32:75': 'Apple', '5C:96:9D': 'Apple', '60:03:08': 'Apple', '60:33:4B': 'Apple',
  '60:92:26': 'Apple', '64:76:BA': 'Apple', '68:5B:35': 'Apple', '68:AB:1E': 'Apple',
  '6C:72:20': 'Apple', '70:48:0F': 'Apple', '70:6E:AA': 'Apple', '74:21:6A': 'Apple',
  '78:48:59': 'Apple', '78:4F:43': 'Apple', '7C:11:BE': 'Apple', '80:BE:05': 'Apple',
  '84:38:38': 'Apple', '84:89:AD': 'Apple', '88:53:2E': 'Apple', '8C:85:80': 'Apple',
  '8C:8C:AA': 'Apple', '90:72:40': 'Apple', '90:84:0D': 'Apple', '94:BF:2D': 'Apple',
  '94:E9:79': 'Apple', '98:01:A7': 'Apple', '98:FE:94': 'Apple', '9C:20:7E': 'Apple',
  'A0:56:B2': 'Apple', 'A4:29:42': 'Apple', 'A4:D1:D2': 'Apple', 'AC:29:3A': 'Apple',
  'B0:34:95': 'Apple', 'B0:65:BD': 'Apple', 'B4:4B:D2': 'Apple', 'B4:8C:9D': 'Apple',
  'B8:87:1E': 'Apple', 'BC:52:B7': 'Apple', 'BC:92:6B': 'Apple', 'C0:48:E6': 'Apple',
  'C0:CB:38': 'Apple', 'C4:2E:FF': 'Apple', 'C8:34:8E': 'Apple', 'CC:78:5F': 'Apple',
  'D0:23:DB': 'Apple', 'D0:37:45': 'Apple', 'D0:9E:1F': 'Apple', 'D4:CA:6D': 'Apple',
  'D8:00:4D': 'Apple', 'D8:9A:34': 'Apple', 'DC:0C:5C': 'Apple', 'DC:A4:CA': 'Apple',
  'E0:52:1A': 'Apple', 'E0:7C:62': 'Apple', 'E0:F8:47': 'Apple', 'E4:1F:13': 'Apple',
  'E4:E4:AB': 'Apple', 'E8:64:01': 'Apple', 'EC:35:86': 'Apple', 'F0:18:98': 'Apple',
  'F0:99:B6': 'Apple', 'F4:0F:24': 'Apple', 'F4:15:63': 'Apple', 'F4:5C:89': 'Apple',
  'F4:96:34': 'Apple', 'F4:B8:5E': 'Apple', 'F8:1E:DF': 'Apple', 'FC:25:3F': 'Apple',
  'FC:E9:98': 'Apple', '44:2D:6B': 'Samsung', '48:D8:55': 'Samsung', '50:11:F8': 'Samsung',
  '58:A0:23': 'Samsung', '5C:49:79': 'Samsung', '64:3B:F0': 'Samsung', '64:6D:6C': 'Samsung',
  '70:91:8F': 'Samsung', '74:29:AF': 'Samsung', '78:2B:46': 'Samsung', '7C:2A:31': 'Samsung',
  '84:4B:F5': 'Samsung', '88:36:6C': 'Samsung', '8C:77:12': 'Samsung', '94:02:E5': 'Samsung',
  '9C:2A:70': 'Samsung', 'A0:08:A7': 'Samsung', 'A0:51:0B': 'Samsung', 'B0:75:D5': 'Samsung',
  'C8:61:95': 'Samsung', 'D0:94:66': 'Samsung', 'D4:D2:48': 'Samsung', 'DC:0C:59': 'Samsung',
  'E0:90:D8': 'Samsung', 'E0:F5:C6': 'Samsung', 'E4:8D:8C': 'Samsung', 'F0:1F:AF': 'Samsung',
  'F4:A5:09': 'Samsung', 'F8:A9:D0': 'Samsung', 'FC:03:9F': 'Samsung', '44:5A:B9': 'Huawei',
  '48:22:54': 'Huawei', '4C:74:BF': 'Huawei', '50:2B:73': 'Huawei', '54:2F:3C': 'Huawei',
  '58:17:0C': 'Huawei', '60:70:1C': 'Huawei', '64:16:7E': 'Huawei', '68:59:7A': 'Huawei',
  '70:4D:7B': 'Huawei', '74:9D:79': 'Huawei', '78:F2:9E': 'Huawei', '80:50:6D': 'Huawei',
  '84:A9:3E': 'Huawei', '8C:99:E6': 'Huawei', '8C:FD:DE': 'Huawei', '94:61:1B': 'Huawei',
  '9C:28:EF': 'Huawei', 'A0:99:9B': 'Huawei', 'A4:77:33': 'Huawei', 'B0:D2:27': 'Huawei',
  'C0:88:E3': 'Huawei', 'C4:96:88': 'Huawei', 'D8:0B:9A': 'Huawei', 'D8:15:0D': 'Huawei',
  'E0:5A:1F': 'Huawei', 'E4:81:84': 'Huawei', 'E8:6C:61': 'Huawei', '3C:8B:90': 'Xiaomi',
  '4C:FE:D0': 'Xiaomi', '50:F5:DA': 'Xiaomi', '54:8D:3A': 'Xiaomi', '64:32:A8': 'Xiaomi',
  '74:2F:68': 'Xiaomi', '78:04:73': 'Xiaomi', '7C:B5:66': 'Xiaomi', '80:AD:16': 'Xiaomi',
  '8C:68:46': 'Xiaomi', '90:3C:A4': 'Xiaomi', '94:65:2D': 'Xiaomi', '98:CF:43': 'Xiaomi',
  '9C:95:63': 'Xiaomi', 'A0:C9:A0': 'Xiaomi', 'A8:02:57': 'Xiaomi', 'B0:4E:26': 'Xiaomi',
  'B4:6C:DF': 'Xiaomi', 'C0:EE:FB': 'Xiaomi', 'C4:7D:4F': 'Xiaomi', 'D4:6A:91': 'Xiaomi',
  'E4:BE:ED': 'Xiaomi', 'E8:6C:33': 'Xiaomi', 'F0:A4:D2': 'Xiaomi', 'F4:B7:5A': 'Xiaomi',
  'F4:F9:9C': 'Xiaomi', '48:7D:2E': 'TP-Link', '50:C7:BF': 'TP-Link', '54:A6:78': 'TP-Link',
  '60:32:B1': 'TP-Link', '64:6D:B4': 'TP-Link', '6C:50:4D': 'TP-Link', '70:4F:57': 'TP-Link',
  '74:DA:38': 'TP-Link', '78:DA:BE': 'TP-Link', '84:16:F9': 'TP-Link', '8C:A6:DF': 'TP-Link',
  '90:F6:52': 'TP-Link', '94:D9:B3': 'TP-Link', 'A0:F3:C1': 'TP-Link', 'A4:2B:B0': 'TP-Link',
  'A8:5E:45': 'TP-Link', 'B0:BE:83': 'TP-Link', 'B4:A4:E3': 'TP-Link', 'B8:27:EB': 'TP-Link',
  'C0:4A:00': 'TP-Link', 'C8:3A:35': 'TP-Link', 'CC:32:E5': 'TP-Link', 'D0:37:42': 'TP-Link',
  'D4:6E:0E': 'TP-Link', 'D8:0D:17': 'TP-Link', 'D8:1C:79': 'TP-Link', 'E0:CC:F3': 'TP-Link',
  'E4:C3:2A': 'TP-Link', 'E8:48:B8': 'TP-Link', 'EC:08:6B': 'TP-Link', 'F4:3D:80': 'TP-Link',
  'F4:83:CD': 'TP-Link', 'FC:A8:4A': 'TP-Link', '00:17:9A': 'Cisco', '00:1A:6C': 'Cisco',
  '00:1E:4F': 'Cisco', '00:21:6B': 'Cisco', '00:24:50': 'Cisco', '00:26:0B': 'Cisco',
  '00:2B:8C': 'Cisco', '00:30:94': 'Cisco', '00:34:96': 'Cisco', '14:6A:A3': 'Cisco',
  '18:8B:45': 'Cisco', '1C:DE:A7': 'Cisco', '20:37:06': 'Cisco', '24:70:6E': 'Cisco',
  '2C:AB:25': 'Cisco', '30:F7:0D': 'Cisco', '34:A8:4E': 'Cisco', '3C:CE:73': 'Cisco',
  '40:3F:8B': 'Cisco', '44:D3:CA': 'Cisco', '64:16:F0': 'Cisco', '68:7A:B4': 'Cisco',
  '6C:41:6A': 'Cisco', '70:DB:98': 'Cisco', '74:A2:E6': 'Cisco', '8C:7B:9D': 'Cisco',
  '94:DE:80': 'Cisco', 'B0:4E:26': 'Cisco', 'B4:A9:FE': 'Cisco', 'BC:16:65': 'Cisco',
  'C0:56:27': 'Cisco', 'C8:E0:EB': 'Cisco', 'D4:6A:91': 'Cisco', 'DC:E8:4B': 'Cisco',
  'E0:2A:82': 'Cisco', 'E4:C7:22': 'Cisco', 'F0:4D:A2': 'Cisco', 'F8:1E:DF': 'Cisco',
  'FC:5B:26': 'Cisco', '68:72:51': 'Ubiquiti', '74:83:C2': 'Ubiquiti', '78:8A:20': 'Ubiquiti',
  '80:2A:A8': 'Ubiquiti', 'C4:6E:8E': 'Ubiquiti', 'D0:AE:EC': 'Ubiquiti', 'E0:63:DA': 'Ubiquiti',
  '00:0A:F5': 'D-Link', '00:13:46': 'D-Link', '00:15:E9': 'D-Link', '00:17:9A': 'D-Link',
  '00:1B:44': 'D-Link', '00:1C:F0': 'D-Link', '00:21:91': 'D-Link', '58:6D:8F': 'D-Link',
  '8C:09:F4': 'D-Link', 'B0:C5:54': 'D-Link', 'C0:3F:0E': 'D-Link', 'CC:B8:A8': 'D-Link',
  'E0:B9:4D': 'D-Link', '08:02:8E': 'Intel', '00:1B:21': 'Intel', '00:1E:64': 'Intel',
  '00:21:6A': 'Intel', '00:24:D6': 'Intel', '00:26:C6': 'Intel', '38:02:B8': 'Intel',
  '40:16:9F': 'Intel', '44:45:53': 'Intel', '48:45:20': 'Intel', '50:E5:49': 'Intel',
  '5C:F9:DD': 'Intel', '64:6E:69': 'Intel', '68:5D:43': 'Intel', '70:5A:0F': 'Intel',
  '74:85:2A': 'Intel', '78:24:AF': 'Intel', '80:86:F2': 'Intel', '84:7B:73': 'Intel',
  '8C:04:BA': 'Intel', '8C:70:5A': 'Intel', 'A0:36:9F': 'Intel', 'A0:88:B4': 'Intel',
  'A4:34:D9': 'Intel', 'A4:4C:11': 'Intel', 'B4:96:91': 'Intel', 'BC:77:37': 'Intel',
  'C0:CB:38': 'Intel', 'C4:85:08': 'Intel', 'C8:5B:76': 'Intel', 'D0:57:4C': 'Intel',
  'D4:6E:0E': 'Intel', 'D8:FC:38': 'Intel', 'E0:2E:2A': 'Intel', 'E4:54:E8': 'Intel',
  'E8:39:35': 'Intel', 'E8:6C:61': 'Intel', 'F0:1D:BC': 'Intel', 'F4:8E:92': 'Intel',
  'F8:BC:12': 'Intel', 'FC:F5:28': 'Intel', '00:00:5E': 'VMware', '00:0C:29': 'VMware',
  '00:50:56': 'VMware', '00:1C:42': 'Parallels', '00:15:5D': 'Hyper-V',
  '3C:D9:2B': 'HP', '3C:52:A1': 'HP', '48:0F:CF': 'HP', '64:00:6A': 'HP',
  '7C:46:85': 'HP', '00:25:90': 'HP', 'B8:31:B5': 'HP', '00:0E:C6': 'Dell',
  '00:12:3F': 'Dell', '00:14:22': 'Dell', '00:1E:C9': 'Dell', '00:21:9B': 'Dell',
  '14:18:77': 'Dell', '84:7B:73': 'Dell', 'F8:BC:12': 'Dell', 'B0:6C:BF': 'LG',
  '48:59:29': 'LG', '00:1B:BB': 'Sony', '00:22:57': 'Sony', '44:A8:42': 'Nokia',
  '10:68:8F': 'Nokia', 'A0:CE:C8': 'OnePlus', '4A:14:0A': 'OnePlus',
  'DE:AD:BE': 'Raspberry Pi', 'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi',
  'E4:5F:01': 'Raspberry Pi', '4C:ED:DE': 'Motorola', '74:F0:7D': 'ZTE',
  '64:5A:04': 'ZTE', '84:DB:2F': 'Arris', '10:17:A8': 'Arris',
};

const CLIENT_VENDORS = new Set([
  'Apple', 'Samsung', 'Huawei', 'Xiaomi', 'OnePlus', 'LG', 'Sony', 'Nokia',
  'Motorola', 'ZTE', 'Raspberry Pi',
]);

const INFRA_VENDORS = new Set([
  'MikroTik', 'TP-Link', 'Cisco', 'D-Link', 'Ubiquiti', 'HP', 'Dell',
  'VMware', 'Parallels', 'Hyper-V', 'Arris',
]);

function lookupVendor(mac) {
  if (!mac || mac === 'N/A') return 'Unknown';
  const prefix = mac.toUpperCase().split(':').slice(0, 3).join(':');
  const exact = VENDOR_DB[prefix];
  if (exact) return exact;
  const oui2 = prefix.split(':').slice(0, 2).join(':');
  const mfr2 = VENDOR_DB[oui2];
  if (mfr2) return mfr2;
  return 'Unknown';
}

function classifyDevice(host, port53DevCount = 0) {
  if (host.source === 'arp-table') return 'جهاز من ARP (غير متصل حالياً)';
  if (host.isGateway || host.openPorts.includes('8291')) return 'MikroTik';

  const ports = (host.openPorts || '').split(',').filter(Boolean).map(Number);
  const ttl = parseInt(host.ttl, 10);
  const vendor = host.mac && host.mac !== 'N/A' ? lookupVendor(host.mac) : 'Unknown';
  const isClientVendor = CLIENT_VENDORS.has(vendor);
  const isInfraVendor = INFRA_VENDORS.has(vendor);

  if (ports.includes(22) && !isClientVendor) return 'SSH Server';
  if (ports.includes(80) && ports.includes(443)) return 'Web Server';
  if (ports.includes(8080)) return 'HTTP Proxy';

  const hasPort53 = ports.includes(53);
  const hasManyDns = port53DevCount > 2;

  if (hasPort53 && !hasManyDns && !isClientVendor) return 'DNS Server';
  if (hasPort53 && !hasManyDns && isClientVendor) return 'Client Device (with DNS)';

  if (isInfraVendor) return vendor;
  if (isClientVendor) return vendor;

  if (ports.length === 0 && ttl === 128) return 'Windows Device';
  if (ports.length === 0 && ttl === 64) return 'Linux/Mac Device';

  if (host.macUnique) {
    if (vendor !== 'Unknown') return vendor;
    return 'Client Device';
  }

  return 'Behind NAT (shared MAC)';
}

function isPotentialHotspotUser(host) {
  if (!host || host.isGateway) return false;
  const mac = host.mac || '';
  if (!mac || mac === 'N/A' || mac === '00:00:00:00:00:00') return false;
  if (!host.macUnique) return false;

  const ports = (host.openPorts || '').split(',').filter(Boolean).map(Number);
  const hasServerPorts = ports.some(p => [22, 443, 8080, 8291, 21, 23, 9090].includes(p));
  if (hasServerPorts) return false;

  const vendor = lookupVendor(mac);
  if (CLIENT_VENDORS.has(vendor)) return true;
  if (INFRA_VENDORS.has(vendor)) return false;
  if (vendor !== 'Unknown') return true;

  const ttl = parseInt(host.ttl, 10);
  if (ttl === 128 || ttl === 64) return true;

  return false;
}

const deepScanner = {
  async scan(subnet, timeoutMs = 50, subnetStart = -1, subnetEnd = -1, gateway = '', ourIp = '', ourMac = '') {
    const args = [];
    if (subnet) args.push('-Subnet', subnet);
    args.push('-TimeoutMs', timeoutMs.toString());
    if (subnetStart >= 0) args.push('-SubnetStart', subnetStart.toString());
    if (subnetEnd >= 0) args.push('-SubnetEnd', subnetEnd.toString());
    if (gateway) args.push('-Gateway', gateway);
    if (ourIp) args.push('-OurIp', ourIp);
    if (ourMac) args.push('-OurMac', ourMac);

    try {
      const raw = await Promise.race([
        runPowerShell(SCAN_SCRIPT, args),
        new Promise((_, reject) => setTimeout(() => reject(new Error('Deep scan timed out')), 300000)),
      ]);
      if (!raw.success) {
        return { isSuccess: false, value: null, error: raw.error || 'Deep scan failed', statusCode: 500 };
      }

      const rawHosts = raw.hosts || [];
      const port53Count = rawHosts.filter(h => (h.openPorts || '').split(',').includes('53')).length;

      const hosts = rawHosts.map(h => {
        const isGateway = h.isGateway || false;
        const devType = h.source === 'gateway' ? 'MikroTik Router' : h.source === 'arp-client' ? classifyDevice(h, port53Count) : h.deviceType || classifyDevice(h, port53Count);
        return {
          ip: h.ip,
          mac: h.mac,
          ttl: h.ttl,
          deviceType: devType,
          vendor: isGateway ? 'MikroTik' : lookupVendor(h.mac),
          isGateway,
          hasUniqueMac: h.macUnique || false,
          openPorts: h.openPorts || '',
          portCount: h.openPortCount || 0,
          source: h.source || 'arp-client',
          subnet: h.subnet || '',
          isPotentialHotspotUser: isPotentialHotspotUser({ ...h, macUnique: h.macUnique || false, isGateway }),
        };
      });

      const liveUnique = hosts.filter(h => h.hasUniqueMac).length;
      const liveBehindNAT = hosts.filter(h => !h.hasUniqueMac && !h.isGateway).length;

      let scanSsid = config.network.ssid || '';
      try {
        const quick = await wifiManager.quickCheck();
        if (quick && quick.ssid) scanSsid = quick.ssid;
      } catch (e) {}
      if (!scanSsid || scanSsid === config.network.ssid) {
        try {
          const adapterInfo = await wifiManager.getAdapterInfo();
          if (adapterInfo && adapterInfo.ssid) scanSsid = adapterInfo.ssid;
        } catch (e) {}
      }

      return {
        isSuccess: true,
        value: {
          hosts,
          ssid: scanSsid,
          gateway: raw.gateway,
          ourIp: raw.ourIp,
          ourMac: raw.ourMac,
          totalFound: hosts.length,
          uniqueMacHosts: liveUnique,
          behindNATHosts: liveBehindNAT,
          potentialUserCount: hosts.filter(h => h.isPotentialHotspotUser).length,
          uniqueMacs: raw.subnetInfo ? raw.subnetInfo.uniqueMacClients || raw.subnetInfo.uniqueMacs || 0 : 0,
          totalProxyIps: raw.subnetInfo ? raw.subnetInfo.proxyArpIps || 0 : 0,
          totalArp: raw.subnetInfo ? raw.subnetInfo.totalArp || 0 : 0,
          networkType: 'proxy-arp',
          hotspot: raw.hotspot || { detected: false },
          note: raw.subnetInfo ? raw.subnetInfo.note : null,
        },
        error: null,
        statusCode: 200,
      };
    } catch (err) {
      logger.error('Deep scan failed', err.message);
      return { isSuccess: false, value: null, error: err.message, statusCode: 500 };
    }
  },

  async enhancedScan(subnet, timeoutMs = 50, subnetStart = -1, subnetEnd = -1) {
    const scanStart = Date.now();
    logger.info(`[SCAN] بدء الفحص المحسن: mode=enhanced, network=${subnet || 'auto'}`);
    let gateway = null, ourIp = null, ourMac = null;
    let currentSsid = config.network.ssid || '';
    try {
      const quick = await wifiManager.quickCheck();
      if (quick && quick.ssid) currentSsid = quick.ssid;
    } catch (e) {}
    if (!currentSsid || currentSsid === config.network.ssid) {
      try {
        const adapterInfo = await wifiManager.getAdapterInfo();
        if (adapterInfo && adapterInfo.ssid) currentSsid = adapterInfo.ssid;
      } catch (e) {}
    }
    logger.info(`[SCAN] SSID الحالي: ${currentSsid}`);

    const arpFast = await this.arpOnly();
    const arpDuration = Date.now() - scanStart;
    logger.info(`[SCAN] ARP السريع: ${arpDuration}ms, hosts=${arpFast.isSuccess ? arpFast.value.totalFound : 0}`);
    if (arpFast.isSuccess) { gateway = arpFast.value.gateway; ourIp = arpFast.value.ourIp; ourMac = arpFast.value.ourMac; }

    let powerScanPromise = null;
    if (subnet) {
      const [subNetAddr] = subnet.split('/');
      const pfx = subNetAddr.split('.').slice(0, 3).join('.');
      if (pfx.split('.').length === 3) {
        powerScanPromise = this.runPowerfulScan(pfx, gateway, ourIp, ourMac);
      }
    } else if (gateway || ourIp) {
      const gwPrefix = gateway ? gateway.split('.').slice(0, 3).join('.') : null;
      const ourPrefix = ourIp ? ourIp.split('.').slice(0, 3).join('.') : null;
      const powerPrefix = (gwPrefix !== ourPrefix && gwPrefix) ? gwPrefix : (ourPrefix || gwPrefix);
      powerScanPromise = this.runPowerfulScan(powerPrefix, gateway, ourIp, ourMac);
    }

    const allHosts = arpFast.isSuccess && arpFast.value.hosts ? [...arpFast.value.hosts] : [];
    let apiAvailable = false, apiError = null, routerDevices = [];

    if (gateway && (mikrotikApi.enabled || config.router.host)) {
      try {
        mikrotikApi.setEnabled(gateway, config.router.username, config.router.password);
        const routerData = await mikrotikApi.getAllDevices();
        apiAvailable = true;
        routerDevices = routerData.devices;
        if (routerData.success && routerData.devices) {
          for (const d of routerData.devices) {
            if (!d.ip || d.ip === ourIp) continue;
            const mac = d.mac || '';
            const exists = allHosts.find(h => h.ip === d.ip);
            if (exists) {
              if (!exists.mac || exists.mac === 'N/A') exists.mac = mac;
              if (!exists.vendor || exists.vendor === 'Unknown') exists.vendor = lookupVendor(mac);
              if (d.ip === gateway) exists.isGateway = true;
              if (!exists.source || exists.source === 'arp-cache') exists.source = 'router-api';
            } else {
              allHosts.push({
                ip: d.ip, mac, ttl: '', deviceType: d.ip === gateway ? 'MikroTik' : 'Client Device',
                vendor: lookupVendor(mac), isGateway: d.ip === gateway, hasUniqueMac: true,
                openPorts: '', portCount: 0, source: 'router-api', subnet: d.ip.split('.').slice(0, 3).join('.'),
                isPotentialHotspotUser: false, hostname: d.hostname || d.user || '',
              });
            }
          }
          logger.info(`[SCAN] 📡 من API الراوتر: ${routerData.devices.length} جهاز في ${Date.now()-scanStart}ms`);
        } else {
          logger.info(`[SCAN] ⚠️ API الراوتر متصل لكن لا يوجد أجهزة`);
        }
      } catch (err) {
        apiError = err.message;
        logger.warn(`[SCAN] ⚠️ API الراوتر فشل: ${err.message}`);
      }
    } else {
      logger.info(`[SCAN] ⚠️ API الراوتر غير متاح (gateway=${gateway})`);
    }

    const subnetsToScan = new Set();
    if (ourIp) subnetsToScan.add(ourIp.split('.').slice(0, 3).join('.'));
    if (gateway) subnetsToScan.add(gateway.split('.').slice(0, 3).join('.'));
    if (subnet) {
      const [subNetAddr] = subnet.split('/');
      const pfx = subNetAddr.split('.').slice(0, 3).join('.');
      if (pfx.split('.').length === 3) subnetsToScan.add(pfx);
    }
    for (const h of allHosts) {
      if (h.subnet && !h.isGateway) subnetsToScan.add(h.subnet);
    }
    const prefixes = [...subnetsToScan];

    const pingSubnet = async (prefix) => {
      const ipList = Array.from({ length: 254 }, (_, i) => `${prefix}.${i + 1}`);
      const found = [];
      for (let b = 0; b < ipList.length; b += 30) {
        const batch = ipList.slice(b, b + 30);
        const res = await Promise.all(batch.map(ip => new Promise(r => {
          execFile('ping', ['-n', '1', '-w', '300', ip], { timeout: 1000 }, e => r(!e));
        })));
        for (let j = 0; j < res.length; j++) { if (res[j]) found.push(batch[j]); }
      }
      return found;
    };

    if (prefixes.length > 0) {
      logger.info(`[SCAN] بدء ICMP Ping Sweep لـ ${prefixes.join(', ')}...`);
      const results = await Promise.all(prefixes.map(p => pingSubnet(p)));
      for (let pi = 0; pi < prefixes.length; pi++) {
        const prefix = prefixes[pi];
        for (const ip of results[pi]) {
          if (!allHosts.find(h => h.ip === ip)) {
            allHosts.push({ ip, mac: 'N/A', ttl: '', deviceType: 'Client Device',
              vendor: 'Unknown', isGateway: false, hasUniqueMac: false,
              openPorts: '', portCount: 0, source: 'icmp-sweep', subnet: prefix,
              isPotentialHotspotUser: true });
          }
        }
        logger.info(`[SCAN] ✅ ICMP Sweep ${prefix}.0/24: +${results[pi].length} جهاز`);
      }
    }

    const tcpSubnet = async (prefix) => {
      const ipList = Array.from({ length: 254 }, (_, i) => `${prefix}.${i + 1}`);
      const found = [];
      for (let b = 0; b < ipList.length; b += 30) {
        const batch = ipList.slice(b, b + 30);
        const res = await Promise.all(batch.map(ip => new Promise(r => {
          const sock = new net.Socket();
          sock.setTimeout(400);
          sock.on('connect', () => { sock.destroy(); r(ip); });
          sock.on('error', () => { sock.destroy(); r(null); });
          sock.on('timeout', () => { sock.destroy(); r(null); });
          sock.connect(80, ip);
        })));
        for (const ip of res) { if (ip) found.push(ip); }
      }
      return found;
    };

    if (prefixes.length > 0) {
      logger.info(`[SCAN] بدء TCP Port Scan لـ ${prefixes.join(', ')}...`);
      const results = await Promise.all(prefixes.map(p => tcpSubnet(p)));
      for (let pi = 0; pi < prefixes.length; pi++) {
        const prefix = prefixes[pi];
        for (const ip of results[pi]) {
          if (!allHosts.find(h => h.ip === ip)) {
            allHosts.push({ ip, mac: 'N/A', ttl: '', deviceType: 'Client Device',
              vendor: 'Unknown', isGateway: false, hasUniqueMac: false,
              openPorts: '80', portCount: 1, source: 'tcp-scan', subnet: prefix,
              isPotentialHotspotUser: true });
          }
        }
        logger.info(`[SCAN] ✅ TCP Port Scan ${prefix}.0/24: +${results[pi].length} جهاز`);
      }
    }

    if (gateway) {
      const hotspotPaths = ['/status', '/hotspot/status', '/hotspotlog', '/log', '/hotspot/users'];
      let hotspotFound = false;
      const checkPath = async (spath) => {
        const statusUrl = `http://${gateway}${spath}`;
        try {
          const statusHtml = await new Promise(r => execFile('powershell.exe', ['-NoProfile', '-Command',
            `try{$c=New-Object System.Net.WebClient;$c.Timeout=2000;$t=$c.DownloadString('${statusUrl}');Write-Output $t}catch{}`
          ], { timeout: 3000 }, (e, o) => r(e ? '' : (o||''))));
          return { spath, statusHtml, statusUrl };
        } catch { return { spath, statusHtml: '', statusUrl }; }
      };
      logger.info(`[SCAN] فحص ${hotspotPaths.length} مسار hotspot بالتوازي...`);
      const results = await Promise.allSettled(hotspotPaths.map(checkPath));
      for (const { value } of results) {
        if (!value || !value.statusHtml || value.statusHtml.length <= 50) continue;
        const { statusHtml, statusUrl, spath } = value;
        hotspotFound = true;
            const ipMacPairs = [];
            const ipMacRegex = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*[-:]\s*([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})/g;
            let m;
            while ((m = ipMacRegex.exec(statusHtml)) !== null) {
              ipMacPairs.push({ ip: m[1], mac: m[2].replace(/-/g, ':').toUpperCase() });
            }
            const tableRows = statusHtml.match(/<tr[^>]*>[\s\S]*?<\/tr>/gi) || [];
            for (const row of tableRows) {
              const cells = row.match(/<td[^>]*>([\s\S]*?)<\/td>/gi) || [];
              const vals = cells.map(c => c.replace(/<\/?[^>]+>/g, '').trim()).filter(Boolean);
              if (vals.length >= 2) {
                const ipMatch = vals[0].match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
                const macMatch = vals[1].match(/([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})/);
                if (ipMatch && macMatch) {
                  ipMacPairs.push({ ip: ipMatch[1], mac: macMatch[1].replace(/-/g, ':').toUpperCase() });
                }
              }
            }
            const seen = new Set();
            for (const { ip, mac } of ipMacPairs) {
              if (seen.has(ip) || ip === gateway || ip === ourIp) continue;
              seen.add(ip);
              const exists = allHosts.find(h => h.ip === ip);
              if (exists) {
                if (!exists.mac || exists.mac === 'N/A') exists.mac = mac;
                if (!exists.source || exists.source === 'arp-cache') exists.source = 'hotspot-status';
                exists.hasUniqueMac = true;
              } else {
                allHosts.push({ ip, mac, ttl: '', deviceType: 'Client Device', vendor: lookupVendor(mac),
                  isGateway: false, hasUniqueMac: true, openPorts: '', portCount: 0,
                  source: 'hotspot-status', subnet: ip.split('.').slice(0, 3).join('.'),
                  isPotentialHotspotUser: true });
              }
            }
            if (seen.size > 0) logger.info(`[SCAN] ✅ من ${statusUrl}: +${seen.size} جهاز`);
          }
    }

    const dnsSubnet = async (prefix) => {
      const ipList = Array.from({ length: 254 }, (_, i) => `${prefix}.${i + 1}`);
      const found = [];
      for (let b = 0; b < ipList.length; b += 20) {
        const batch = ipList.slice(b, b + 20);
        const res = await Promise.all(batch.map(ip => new Promise(r => {
          execFile('nslookup', [ip], { timeout: 1000 }, (e, o) => {
            if (!e && o && (o.includes('Name:') || o.includes('الاسم:'))) r(ip);
            else r(null);
          });
        })));
        for (const ip of res) { if (ip) found.push(ip); }
      }
      return found;
    };

    if (prefixes.length > 0) {
      try {
        logger.info(`[SCAN] بدء DNS Reverse Lookup لـ ${prefixes.join(', ')}...`);
        const results = await Promise.all(prefixes.map(p => dnsSubnet(p)));
        for (let pi = 0; pi < prefixes.length; pi++) {
          const prefix = prefixes[pi];
          for (const ip of results[pi]) {
            if (!allHosts.find(h => h.ip === ip)) {
              allHosts.push({ ip, mac: 'N/A', ttl: '', deviceType: 'Client Device',
                vendor: 'Unknown', isGateway: false, hasUniqueMac: false,
                openPorts: '', portCount: 0, source: 'dns-reverse', subnet: prefix,
                isPotentialHotspotUser: true });
            }
          }
          logger.info(`[SCAN] ✅ DNS Sweep ${prefix}.0/24: +${results[pi].length} اسم مضيف`);
        }
      } catch (e) { logger.warn(`[SCAN] ⚠️ DNS Reverse فشل: ${e.message}`); }
    }

    // ====== ARP MAC RESOLUTION: بعد TCP/ICMP الـ ARP cache فيه MACs ======
    if (allHosts.length > 0) {
      try {
        const arpOut = await new Promise(r => execFile('arp', ['-a'], { timeout: 5000 }, (e, o) => r(e ? '' : (o || ''))));
        let resolved = 0;
        for (const line of arpOut.split('\n')) {
          const m = line.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})/);
          if (!m) continue;
          const ip = m[1], mac = m[2].toUpperCase().replace(/-/g, ':');
          if (mac === '00:00:00:00:00:00' || mac.startsWith('01:00:5E') || mac === 'FF:FF:FF:FF:FF:FF') continue;
          const host = allHosts.find(h => h.ip === ip);
          if (host && (!host.hasUniqueMac || host.mac === 'N/A')) {
            const isRouterMac = mac === ourMac || mac === 'D4:01:C3:87:AC:69';
            host.mac = mac; host.vendor = lookupVendor(mac); host.source = 'arp-resolve';
            if (!isRouterMac) { host.hasUniqueMac = true; resolved++; }
          }
        }
        logger.info(`[SCAN] ✅ ARP MAC Resolution: +${resolved} MAC (إجمالي ${allHosts.filter(h => h.hasUniqueMac).length})`);
      } catch (e) { logger.warn(`[SCAN] ⚠️ ARP MAC Resolution فشل: ${e.message}`); }
    }

    // ====== POWER SCAN (ننتظر النتيجة بمهلة 180s) ======
    if (powerScanPromise) {
      try {
        const powerResult = await Promise.race([
          powerScanPromise,
          new Promise((_, reject) => setTimeout(() => reject(new Error('Power scan طويل جداً')), 180000)),
        ]);
        if (powerResult && powerResult.hosts.length > 0) {
          let added = 0;
          for (const ph of powerResult.hosts) {
            const exists = allHosts.find(h => h.ip === ph.ip || (h.mac !== 'N/A' && ph.mac !== 'N/A' && h.mac === ph.mac));
            if (!exists && ph.ip) {
              allHosts.push(ph); added++;
            } else if (exists && ph.mac && ph.mac !== 'N/A' && (exists.mac === 'N/A' || exists.mac === '00:00:00:00:00:00')) {
              exists.mac = ph.mac; exists.vendor = lookupVendor(ph.mac); exists.hasUniqueMac = true; exists.hostname = ph.hostname || exists.hostname;
            }
          }
          logger.info(`[SCAN] ✅ الفحص الخارق: +${added} جهاز جديد (إجمالي ${allHosts.length}), ports=${(powerResult.gatewayPorts||[]).length}, SNMP=${powerResult.snmpCount}, REST=${powerResult.restCount}, Web=${powerResult.webCount}, mDNS=${powerResult.mdnsCount}, NetBIOS=${powerResult.netbiosCount}, DNS=${powerResult.dnsCount}`);
        } else {
          logger.info(`[SCAN] ℹ️ الفحص الخارق: ${powerResult ? 'لا أجهزة' : 'فشل'}`);
        }
      } catch (e) {
        logger.warn(`[SCAN] ⚠️ الفحص الخارق: ${e.message}`);
      }
    }

    if (gateway && !allHosts.find(h => h.ip === gateway)) {
      allHosts.unshift({ ip: gateway, mac: ourMac || 'N/A', ttl: '', deviceType: 'MikroTik Router',
        vendor: 'MikroTik', isGateway: true, hasUniqueMac: false, isPotentialHotspotUser: false,
        openPorts: '', portCount: 0, source: 'gateway', subnet: gateway.split('.').slice(0, 3).join('.') });
    }

    const beforeFilter = allHosts.length;
    const filteredHosts = allHosts.filter(h => h.isGateway || h.hasUniqueMac || h.portCount > 0);

    const filteredCount = beforeFilter - filteredHosts.length;
    if (filteredCount > 0) logger.info(`[SCAN] تم تصفية ${filteredCount} جهاز (بدون MAC ولا بورت)`, filteredCount);

    filteredHosts.sort((a, b) => {
      if (a.isGateway) return -1;
      if (b.isGateway) return 1;
      if (a.hasUniqueMac && !b.hasUniqueMac) return -1;
      if (!a.hasUniqueMac && b.hasUniqueMac) return 1;
      return 0;
    });

    const uniqueCount = filteredHosts.filter(h => h.hasUniqueMac).length;
    const behindNAT = filteredHosts.filter(h => !h.hasUniqueMac && !h.isGateway).length;
    const duration = Date.now() - scanStart;
    logger.info(`[SCAN] ✅ الفحص المحسن: ${filteredHosts.length} جهاز (${uniqueCount} unique) في ${duration}ms`);
    return {
      isSuccess: true,
      value: { hosts: filteredHosts, ssid: currentSsid, gateway, ourIp, ourMac,
        totalFound: filteredHosts.length, uniqueMacHosts: uniqueCount, behindNATHosts: behindNAT,
        networkType: filteredHosts.length > 1 ? 'discovered' : 'arp-cache', source: filteredHosts.length > 1 ? 'multi' : 'gateway',
        routerDevices, apiAvailable, apiError, hotspot: { detected: false },
        _scanDuration: duration, _scanStart: new Date(scanStart).toLocaleTimeString('ar-SA'), _scanEnd: new Date().toLocaleTimeString('ar-SA') },
      error: null, statusCode: 200,
    };
  },

  async scanWithPorts(subnet) {
    return this.scan(subnet, 50);
  },

  async arpOnly() {
    const start = Date.now();
    logger.info(`[SCAN] بدء ARP Only...`);
    try {
      const hosts = [];
      let gateway = null, ourIp = null, ourMac = null;

      const tryGateway = (timeout) => new Promise(r => execFile('powershell.exe', ['-NoProfile', '-Command',
        '$r=Get-NetRoute -DestinationPrefix "0.0.0.0/0"|Where-Object NextHop -ne "0.0.0.0"|Select-Object -First 1; if($r){$g=$r.NextHop;$i=Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4|Where-Object{$_.IPAddress -match "^\\d+\\.\\d+\\.\\d+\\.\\d+$"}|Select-Object -First 1; $a=Get-NetAdapter -InterfaceIndex $r.InterfaceIndex|Select-Object -First 1; $info=@{}; $info.gateway=$g; $info.ip=$($i.IPAddress); $info.mac=$($a.MacAddress); Write-Output ($info|ConvertTo-Json -Compress)}else{Write-Output "{}"}'
      ], { timeout }, (err, stdout) => {
        if (err) { r({}); return; }
        try { r(JSON.parse((stdout || '').trim() || '{}')); } catch (e) { r({}); }
      }));
      const gwInfo = await Promise.race([
        tryGateway(5000),
        new Promise(r => setTimeout(() => r({}), 5000)),
      ]);
      if (gwInfo.gateway) {
        gateway = gwInfo.gateway; ourIp = gwInfo.ip || null; ourMac = gwInfo.mac || null;
        logger.info(`[SCAN] Gateway: ${gateway}, IP: ${ourIp || '?'}, MAC: ${ourMac || '?'}`);
      } else {
        try {
          const ipc = await new Promise(r => execFile('ipconfig', [], { timeout: 5000 }, (e, o) => r(e ? '' : (o || ''))));
          const dm = ipc.match(/Default Gateway[.\s]*: ([^\r\n]+)/);
          const im = ipc.match(/IPv4 Address[.\s]*: ([^\r\n]+)/);
          if (dm && dm[1] && dm[1] !== '0.0.0.0') { gateway = dm[1].trim(); }
          if (im && im[1]) { ourIp = im[1].trim(); }
          if (gateway) logger.info(`[SCAN] Gateway (ipconfig): ${gateway}, IP: ${ourIp || '?'}`);
        } catch (e) {}
      }

      // TCP sweep skipped: causes hang on Proxy-ARP networks (router responds for all IPs).
      // ARP cache read below provides existing entries without active scanning.

      const arpMap = await new Promise(r => execFile('arp', ['-a'], { timeout: 5000 }, (err, out) => {
        if (err) { r(new Map()); return; }
        const seen = new Set(), map = new Map();
        for (const line of ((out || '').split('\n'))) {
          const m = line.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})/);
          if (m && !seen.has(m[1])) { seen.add(m[1]); map.set(m[1], m[2].toUpperCase().replace(/-/g, ':')); }
        } r(map);
      }));

      const gwMac = gateway ? arpMap.get(gateway) : null;
      for (const [ip, mac] of arpMap) {
        if (ip === gateway || ip === ourIp) continue;
        if (!macIsUsable(mac)) continue;
        const isProxy = gwMac && mac === gwMac && ip !== gateway;
        hosts.push({
          ip, mac: isProxy ? 'N/A' : mac, ttl: '',
          deviceType: isProxy ? 'Behind Proxy-ARP' : (parseInt(mac.split(':')[0], 16) & 2 ? 'Random MAC' : 'Client Device'),
          vendor: 'Unknown', isGateway: false, hasUniqueMac: !isProxy,
          openPorts: '', portCount: 0, source: 'arp-cache', subnet: ip.split('.').slice(0, 3).join('.'),
          isPotentialHotspotUser: false,
        });
      }
      if (gateway) {
        hosts.unshift({ ip: gateway, mac: gwMac || 'N/A', ttl: '', deviceType: 'MikroTik Router',
          vendor: 'MikroTik', isGateway: true, hasUniqueMac: false, isPotentialHotspotUser: false,
          openPorts: '', portCount: 0, source: 'gateway', subnet: gateway.split('.').slice(0, 3).join('.') });
      }

      let scanSsid = '';
      try { const q = await wifiManager.quickCheck(); if (q && q.ssid) scanSsid = q.ssid; } catch {}
      if (scanSsid) {
        try {
          const info = await wifiManager.getAdapterInfo();
          const wg = info.gateway;
          const wi = info.ipAddress;
          const wm = info.macAddress;
          if (wg && wi) {
            gateway = wg; ourIp = wi; ourMac = wm || ourMac;
            logger.info(`[SCAN] WiFi override — Gateway: ${gateway}, IP: ${ourIp}`);
          } else if (wi) {
            ourIp = wi; ourMac = wm || ourMac;
            const parts = wi.split('.'); gateway = parts.slice(0,3).join('.')+'.1';
            logger.info(`[SCAN] WiFi override (derived) — Gateway: ${gateway}, IP: ${ourIp}`);
          } else logger.warn('[SCAN] WiFi override: no gateway/IP from adapter info');
        } catch (e) { logger.warn(`[SCAN] WiFi override error: ${e.message}`); }
      }
      const uniqueCount = hosts.filter(h => h.hasUniqueMac).length;
      logger.info(`[SCAN] ✅ ARP Only: ${hosts.length} أجهزة في ${Date.now()-start}ms`);
      return {
        isSuccess: true,
        value: { hosts, ssid: scanSsid, gateway, ourIp, ourMac, totalFound: hosts.length,
          uniqueMacHosts: uniqueCount, behindNATHosts: hosts.filter(h => !h.hasUniqueMac && !h.isGateway).length,
          source: 'arp-only', networkType: 'arp-cache', hotspot: { detected: false }, apiAvailable: false,
          _scanDuration: Date.now()-start, _scanStart: new Date(start).toLocaleTimeString('ar-SA'), _scanEnd: new Date().toLocaleTimeString('ar-SA') },
        error: null, statusCode: 200,
      };
    } catch (err) {
      logger.error(`[SCAN] ❌ ARP Only فشل: ${err.message}`);
      return { isSuccess: false, value: null, error: err.message, statusCode: 500 };
    }
  },

  async runPowerfulScan(subnet, gateway, ourIp, ourMac) {
    const start = Date.now();
    logger.info(`[POWERSCAN] بدء الفحص الخارق للشبكة ${subnet || gateway}...`);
    try {
      const powerArgs = ['-Gateway', gateway || '', '-Subnet', subnet || '', '-TimeoutMs', '500'];
      if (ourIp) { powerArgs.push('-OurIp', ourIp); }
      if (ourMac) { powerArgs.push('-OurMac', ourMac); }
      const raw = await Promise.race([
        runPowerShell(POWER_SCRIPT, powerArgs),
        new Promise((_, reject) => setTimeout(() => reject(new Error('Power scan timed out')), 300000)),
      ]);
      if (!raw.success) {
        logger.warn(`[POWERSCAN] ❌ فشل: ${raw.error}`);
        return null;
      }
      const rawHosts = raw.hosts || [];
      const gwPorts = (raw.gatewayPorts || []).join(',');
      const banners = raw.banners || {};
      const duration = Date.now() - start;
      logger.info(`[POWERSCAN] ✅ ${rawHosts.length} جهاز, ${raw.gatewayPorts.length} منفذ بوابة, SNMP:${(raw.snmpDevices||[]).length}, REST:${(raw.restDevices||[]).length}, Web:${(raw.webDevices||[]).length}, mDNS:${Object.keys(raw.mdnsNames||{}).length}, NetBIOS:${Object.keys(raw.netbiosNames||{}).length}, DNS:${Object.keys(raw.dnsNames||{}).length}, Ping:${(raw.pingIps||[]).length} في ${duration}ms`);
      if (banners && Object.keys(banners).length > 0) {
        logger.info('[POWERSCAN] 🏷️  البانرات:', JSON.stringify(banners));
      }

      const prefix = (subnet || gateway || '').split('.').slice(0, 3).join('.');
      const hosts = rawHosts.map(h => {
        const mac = h.mac || 'N/A';
        const vendor = lookupVendor(mac);
        const isMikrotikMac = mac !== 'N/A' && vendor === 'MikroTik';
        const isGW = h.ip === gateway;
        return {
          ip: h.ip || '',
          mac,
          ttl: h.ttl || '',
          deviceType: h.hostname ? h.hostname : (isGW ? 'MikroTik Router' : (isMikrotikMac ? 'MikroTik Device' : classifyDevice({ ...h, mac, openPorts: gwPorts, macUnique: mac !== 'N/A' && mac !== '00:00:00:00:00:00' }, 0))),
          vendor,
          isGateway: isGW,
          hasUniqueMac: mac !== 'N/A' && mac !== '00:00:00:00:00:00',
          openPorts: isGW ? gwPorts : '',
          portCount: isGW ? (raw.gatewayPorts || []).length : 0,
          source: h.source || 'power-scan',
          subnet: h.ip ? h.ip.split('.').slice(0, 3).join('.') : prefix,
          isPotentialHotspotUser: !isGW && !isMikrotikMac && mac !== 'N/A' && mac !== '00:00:00:00:00:00',
          hostname: h.hostname || '',
        };
      });

      return {
        hosts,
        gatewayPorts: raw.gatewayPorts || [],
        banners,
        snmpCount: (raw.snmpDevices || []).length,
        restCount: (raw.restDevices || []).length,
        webCount: (raw.webDevices || []).length,
        mdnsCount: Object.keys(raw.mdnsNames || {}).length,
        netbiosCount: Object.keys(raw.netbiosNames || {}).length,
        dnsCount: Object.keys(raw.dnsNames || {}).length,
        pingCount: (raw.pingIps || []).length,
        hotspot: raw.hotspot || { detected: false },
        _scanDuration: duration,
      };
    } catch (err) {
      logger.warn(`[POWERSCAN] ❌ استثناء: ${err.message}`);
      return null;
    }
  },

  async checkHotspot() {
    try {
      await new Promise((resolve, reject) => {
        execFile('powershell.exe', [
          '-NoProfile', '-ExecutionPolicy', 'Bypass',
          '-Command',
          'try { $c=New-Object System.Net.WebClient; $c.Timeout=5000; $h=$c.DownloadString(\"http://www.h.net/index.html\"); if($h -match \"remain_bytes_total|تم تسجيل|status\.html\"){Write-Output \"SESSION_ACTIVE\"} elseif($h -match \"username\"){Write-Output \"LOGIN_PAGE\"} else{Write-Output \"UNKNOWN\"} } catch{Write-Output \"UNREACHABLE\"}',
        ], { timeout: 10000 }, (err, stdout) => {
          if (err) reject(err);
          else resolve(stdout ? stdout.trim() : 'UNKNOWN');
        });
      }).then(result => ({
        isSuccess: true,
        value: { status: result, isLoggedIn: result === 'SESSION_ACTIVE' },
        error: null,
        statusCode: 200,
      }));
    } catch (err) {
      return { isSuccess: false, value: null, error: err.message, statusCode: 500 };
    }
  },

  async probeRealDevices(subnet) {
    const start = Date.now();
    logger.info(`[PROBE] بدء المسح اليقيني للأجهزة الحقيقية: subnet=${subnet || 'auto'}`);

    let ourIp = null, gateway = null, ourMac = null, arpRet = null;
    let currentSsid = '';
    try {
      const q = await wifiManager.quickCheck();
      if (q && q.ssid) currentSsid = q.ssid;
    } catch (e) {}
    try {
      arpRet = await this.arpOnly();
      if (arpRet.isSuccess) {
        gateway = arpRet.value.gateway;
        ourIp = arpRet.value.ourIp;
        ourMac = arpRet.value.ourMac;
      }
    } catch (e) {}

    // ===== سياق الشبكة الحقيقي: قناع الشبكة + Gateway + جدول الجيران =====
    const netCtx = await getNetworkContext();
    const adapter = pickAdapter(netCtx.adapters, gateway, ourIp);
    if (adapter) {
      if (adapter.gateway && adapter.gateway !== '0.0.0.0') gateway = adapter.gateway;
      if (adapter.ip) ourIp = adapter.ip;
      if (adapter.ssid) currentSsid = adapter.ssid;
      logger.info(`[PROBE] سياق الشبكة: ${adapter.alias} ${adapter.ip}/${adapter.prefixLength} بوابة=${adapter.gateway || '-'}`);
    }

    let favoriteIps = [];
    try {
      const favoriteStore = require('./favorite-store');
      favoriteIps = (favoriteStore.getWithIp ? favoriteStore.getWithIp() : []).filter(f => f && f.ip);
    } catch (e) { /* favorite store unavailable */ }

    const scope = buildScanScope({
      gateway, ourIp, subnet, adapter,
      neighbors: netCtx.neighbors, favorites: favoriteIps,
    });
    logger.info(`[PROBE] نطاق الفحص من قناع الشبكة: ${scope.cidr} (${scope.totalSubnetPrefixes} شبكة /24 محتملة)`);

    // شبكات الهوتسبوت غالباً /16 كامل: 256 شبكة /24 موزعة على أقسام مختلفة
    // (اللابتوب 172.21.43.x والجوال 172.21.3.x والبوابة 172.21.15.1).
    // لذلك نمسح كل /24 داخل القناع الحقيقي بدل حد 48 شبكة.
    const MAX_SWEEP_PREFIXES = 256;
    const isValidPrefix = (pfx) => {
      if (!/^\d{1,3}(\.\d{1,3}){2}$/.test(String(pfx || ''))) return false;
      const parts = pfx.split('.').map(x => parseInt(x, 10));
      if (parts.some(x => isNaN(x) || x < 0 || x > 255)) return false;
      return parts[0] < 224;
    };

    const scopePrefixes = (scope.sweepPrefixes && scope.sweepPrefixes.length)
      ? scope.sweepPrefixes
      : (scope.priorityPrefixes || []);
    const prefixesToScan = new Set(scopePrefixes.filter(isValidPrefix).slice(0, MAX_SWEEP_PREFIXES));

    // أي عنوان في جدول الجيران يعني شبكة /24 نشطة — حتى لو كان الـ MAC محجوباً
    for (const n of netCtx.neighbors) {
      if (prefixesToScan.size >= MAX_SWEEP_PREFIXES) break;
      if (!isValidIPv4(n.ip)) continue;
      const p = n.ip.split('.').slice(0, 3).join('.');
      if (scope.subnetPrefixes.includes(p) && isValidPrefix(p)) prefixesToScan.add(p);
    }

    // شبكات الأجهزة المفضلة داخل القناع تُفحص دائماً (خارج القناع لا فائدة من فحصها،
    // وتُضاف نتائجها من مسار الـ API كجهاز مفضل)
    for (const f of favoriteIps) {
      if (prefixesToScan.size >= MAX_SWEEP_PREFIXES) break;
      const p = String(f.ip).split('.').slice(0, 3).join('.');
      if (isValidPrefix(p) && scope.subnetPrefixes.includes(p)) prefixesToScan.add(p);
    }

    // مسح تمثيلي سريع للشبكات غير المشمولة بالفحص الكامل (قناع أوسع من /16
    // أو عند اقتطاع القائمة). إن كنا نفحص كل الشبكات فالمسح التمثيلي بلا فائدة.
    if (scope.subnetPrefixes.length > prefixesToScan.size) {
      const probeHosts = [1, 2, 3, 4, 5, 10, 20, 50, 100, 150, 200, 254];
      const allProbeIps = [];
      const ipToPrefix = new Map();
      for (const p of scope.subnetPrefixes) {
        if (!isValidPrefix(p)) continue;
        for (const h of probeHosts) {
          const ip = `${p}.${h}`;
          allProbeIps.push(ip);
          ipToPrefix.set(ip, p);
        }
      }
      const responding = await pingIpsBatch(allProbeIps, 150);
      const discovered = new Set();
      for (const ip of responding) {
        const p = ipToPrefix.get(ip);
        if (!p) continue;
        discovered.add(p);
        if (prefixesToScan.size < MAX_SWEEP_PREFIXES) prefixesToScan.add(p);
      }
      logger.info(`[PROBE] اكتشاف الشبكات: ${discovered.size} شبكة نشطة داخل ${scope.cidr} (مسح تمثيلي ${allProbeIps.length} عنوان)`);
    }

    const prefixes = [...prefixesToScan].filter(isValidPrefix).slice(0, MAX_SWEEP_PREFIXES);

    if (prefixes.length === 0) {
      return { isSuccess: false, value: null, error: 'لا توجد شبكات لفحصها', statusCode: 400 };
    }

    const gwMac = gateway && arpRet && arpRet.value.hosts
      ? (arpRet.value.hosts.find(h => h.ip === gateway) || {}).mac : null;
    const arpHosts = (arpRet && arpRet.isSuccess && arpRet.value.hosts) ? arpRet.value.hosts : [];
    const uniqueArpHosts = arpHosts.filter(h => !h.isGateway && h.hasUniqueMac && h.mac !== gwMac);

    const gwPrefix = gateway ? gateway.split('.').slice(0, 3).join('.') : null;
    const PROBE_PORTS_LAN = [21, 22, 23, 53, 80, 135, 139, 443, 445, 8080, 8443, 3389, 5900, 9090, 10000, 3000, 5000];
    const PROBE_PORTS_OTHER = [22, 53, 80, 443, 8080, 8443, 3000, 5000, 9090];

    const probeIP = (ip, isLan = false) => new Promise(res => {
      let done = false;
      const openPorts = [];
      const ports = isLan ? PROBE_PORTS_LAN : PROBE_PORTS_OTHER;
      const timeout = isLan ? 100 : 200;
      let remaining = ports.length;
      const checkDone = () => { if (--remaining <= 0 && !done) { done = true; res(openPorts.length > 0 ? { ip, openPorts: openPorts.join(','), portCount: openPorts.length } : null); } };
      for (const port of ports) {
        const sock = new net.Socket();
        sock.setTimeout(timeout);
        let portDone = false;
        sock.on('connect', () => { sock.destroy(); if (!portDone) { portDone = true; openPorts.push(port); checkDone(); } });
        sock.on('error', () => { sock.destroy(); if (!portDone) { portDone = true; checkDone(); } });
        sock.on('timeout', () => { sock.destroy(); if (!portDone) { portDone = true; checkDone(); } });
        sock.connect(port, ip);
      }
    });

    const confirmedSet = new Set();
    let allDevices = [];

    for (const h of uniqueArpHosts) {
      const devPrefix = h.subnet || (h.ip ? h.ip.split('.').slice(0, 3).join('.') : null);
      allDevices.push({
        ip: h.ip, mac: h.mac, openPorts: '', portCount: 0,
        deviceType: h.deviceType, vendor: h.vendor,
        isGateway: false, subnet: devPrefix, hasUniqueMac: true,
        source: 'arp-cache',
        confirmation: ['arp-unique-mac'],
        networkTag: devPrefix ? `${devPrefix}.x` : 'Unknown',
        isSameSubnetAsGateway: !!(devPrefix && gwPrefix && devPrefix === gwPrefix),
      });
      confirmedSet.add(h.ip);
    }

    const inScope = (ip) => isValidIPv4(ip) &&
      (scope.subnetPrefixes.length === 0 || scope.subnetPrefixes.includes(ip.split('.').slice(0, 3).join('.')));

    // جدول الجيران في النظام: يكشف الأجهزة التي لا ترد على Ping، والعناوين
    // التي يخفي الهوتسبوت MAC الحقيقي لها (MAC وهمي مشترك بينها).
    const neighborHosts = [];
    let proxyPlaceholderCount = 0;
    for (const n of netCtx.neighbors) {
      if (!isValidIPv4(n.ip) || n.ip === gateway || n.ip === ourIp) continue;
      if (!inScope(n.ip)) continue;
      const mac = normalizeMac(n.mac);
      const kind = macKind(mac);
      // MAC وهمي مشترك = عنوان يعنيه الراوتر بدلاً من الأجهزة التى لا تملك MAC حقيقى
      if (kind === 'multicast' || kind === 'none') continue;
      if (kind === 'fake') { proxyPlaceholderCount++; continue; }
      neighborHosts.push({ ip: n.ip, mac, kind, state: n.state || '' });
    }
    if (neighborHosts.length) {
      logger.info(`[PROBE] جدول الجيران: ${neighborHosts.length} عنوان بـ MAC حقيقي`);
    }

    // نقاط البث (BSSID) المجاورة: MACs حقيقية لأجهزة شبكية موجودة فعلاً حولك،
    // وهي متاحة حتى لو كان الهوتسبوت يخفي عناوين المشتركين.
    const wifiApDevices = [];
    const seenBssid = new Set();
    for (const ap of (netCtx.wifiAps || [])) {
      const mac = normalizeMac(ap.bssid);
      if (!macIsUsable(mac) || seenBssid.has(mac)) continue;
      if (ap.bssid && netCtx.bssid && mac === normalizeMac(netCtx.bssid)) continue;
      seenBssid.add(mac);
      wifiApDevices.push({
        ip: 'AP', mac, openPorts: '', portCount: 0,
        deviceType: 'Access Point (Wi-Fi)', vendor: lookupVendor(mac),
        isGateway: false, subnet: 'wifi', hasUniqueMac: true,
        macKind: macKind(mac), source: 'wifi-bssid', confirmation: ['wifi-bssid'],
        hostname: ap.ssid || '', ssid: ap.ssid || '',
        wifiSignal: ap.signal || '', wifiChannel: ap.channel || '',
        networkTag: 'wifi-ap',
        isSameSubnetAsGateway: false,
      });
    }
    if (wifiApDevices.length) {
      logger.info(`[PROBE] 📶 ${wifiApDevices.length} نقطة بث مجاورة بـ MAC حقيقي`);
      for (const ap of wifiApDevices) {
        allDevices.push(ap);
        confirmedSet.add(`wifi:${ap.mac}`);
      }
    }
    if (proxyPlaceholderCount > 0) {
      logger.info(`[PROBE] ${proxyPlaceholderCount} عنوان يخفي الراوتر MAC الخاصة به (proxy-ARP) — تُكشف عبر API الراوتر أو التفضيل`);
    }

    // من الراوتر نفسه (DHCP leases + ARP + Hotspot): الطريقة الوحيدة لرؤية
    // الأجهزة المعزولة عن بعضها (client-isolation) في شبكات الهوتسبوت.
    let routerDevices = [];
    let routerApiError = null;
    let routerApiAvailable = false;
    if (gateway) {
      try {
        mikrotikApi.setEnabled(gateway, config.router.username, config.router.password);
        const routerData = await mikrotikApi.getAllDevices();
        routerDevices = routerData.devices || [];
        routerApiAvailable = routerDevices.length > 0;
        if (!routerApiAvailable && routerData.errors && routerData.errors.length) routerApiError = routerData.errors[0];
        logger.info(`[PROBE] من راوتر ${gateway}: ${routerDevices.length} جهاز${routerApiError ? ' (' + routerApiError + ')' : ''}`);
      } catch (e) {
        routerApiError = e.message;
        logger.info(`[PROBE] واجهة الراوتر غير متاحة: ${e.message}`);
      }
    }

    const deviceIndex = (ip) => allDevices.find(d => d.ip === ip);
    const mergeDevice = (dev) => {
      if (!isValidIPv4(dev.ip) || dev.ip === ourIp || dev.ip === gateway) return;
      const existing = deviceIndex(dev.ip);
      if (existing) {
        if (dev.mac && dev.mac !== 'N/A' && (!existing.mac || existing.mac === 'N/A')) {
          existing.mac = dev.mac;
          existing.hasUniqueMac = true;
          existing.macKind = macKind(dev.mac);
          existing.vendor = lookupVendor(dev.mac);
        }
        if (dev.hostname && !existing.hostname) existing.hostname = dev.hostname;
        if (!existing.confirmation.includes(dev.confirmation[0])) existing.confirmation.push(...dev.confirmation);
        return;
      }
      allDevices.push(dev);
      confirmedSet.add(dev.ip);
    };

    // 1.b) SNMP v2c: بديل يعمل على كثير من راوترات MikroTik حين يكون REST/API
    // مغلقاً. يقرأ جدول ARP/DHCP/Hotspot من الراوتر ويكشف MACs الحقيقية التي
    // يخفيها proxy-ARP — وهو المصدر الوحيد الممكن للأجهزة على شبكة معزولة.
    let snmpDevices = [];
    let snmpAvailable = false;
    let snmpError = null;
    try {
      const hostsToTry = [];
      if (gateway) hostsToTry.push(gateway);
      const extraHosts = [];
      if (gwPrefix) extraHosts.push(`${gwPrefix}.1`);
      if (ourIp) extraHosts.push(`${ourIp.split('.').slice(0, 3).join('.')}.1`);
      for (const f of favoriteIps) extraHosts.push(`${String(f.ip).split('.').slice(0, 3).join('.')}.1`);
      for (const ip of extraHosts) {
        if (hostsToTry.length >= 4) break;
        if (isValidIPv4(ip) && !hostsToTry.includes(ip)) hostsToTry.push(ip);
      }
      const snmpRes = await snmpClient.discoverFromRouter(hostsToTry, { timeout: 800 });
      snmpDevices = (snmpRes.devices || []).filter(d => d.ip && isValidIPv4(d.ip));
      snmpAvailable = snmpDevices.length > 0;
      if (snmpRes.routerInfo) logger.info(`[PROBE] SNMP ${snmpRes.host}: ${snmpRes.routerInfo}`);
      if (snmpDevices.length) {
        logger.info(`[PROBE] ✅ SNMP: ${snmpDevices.length} جهاز بـ MAC حقيقي من ${snmpRes.host} (${snmpRes.community})`);
      } else if (snmpRes.error) {
        snmpError = snmpRes.error;
        logger.info(`[PROBE] SNMP غير متاح: ${snmpRes.error}`);
      }
    } catch (e) {
      snmpError = e.message;
      logger.warn(`[PROBE] خطأ SNMP: ${e.message}`);
    }

    for (const d of snmpDevices) {
      const prefix = d.ip.split('.').slice(0, 3).join('.');
      const mac = macIsUsable(d.mac) ? normalizeMac(d.mac) : 'N/A';
      mergeDevice({
        ip: d.ip, mac, openPorts: '', portCount: 0,
        hostname: d.hostname || '',
        deviceType: mac === 'N/A' ? 'جهاز (MAC محجوب)' : 'Client Device',
        vendor: mac === 'N/A' ? 'Unknown' : lookupVendor(mac),
        isGateway: false, subnet: prefix, hasUniqueMac: mac !== 'N/A',
        macKind: mac === 'N/A' ? 'fake' : macKind(mac),
        source: 'snmp-router',
        confirmation: mac === 'N/A' ? ['snmp-router-no-mac'] : ['snmp-router'],
        networkTag: `${prefix}.x`,
        isSameSubnetAsGateway: !!(gwPrefix && prefix === gwPrefix),
        routerStatus: 'active',
      });
    }

    // 1) أجهزة جدول الجيران (تعمل مع الشبكات التي تحجب ICMP / تفصل الأجهزة)
    for (const n of neighborHosts) {
      const prefix = n.ip.split('.').slice(0, 3).join('.');
      const isReal = n.kind === 'unicast' || n.kind === 'random';
      mergeDevice({
        ip: n.ip, mac: n.mac, openPorts: '', portCount: 0,
        deviceType: isReal ? 'Client Device' : 'جهاز (MAC محجوب)',
        vendor: isReal ? lookupVendor(n.mac) : 'Unknown',
        isGateway: false, subnet: prefix, hasUniqueMac: isReal,
        macKind: n.kind,
        source: 'neighbor-table',
        confirmation: [isReal ? 'neighbor-table' : 'mac-hidden'],
        networkTag: `${prefix}.x`,
        isSameSubnetAsGateway: !!(gwPrefix && prefix === gwPrefix),
        neighborState: n.state,
      });
    }

    // 2) أجهزة الراوتر (DHCP/ARP/Hotspot) — تتفوق على أي مصدر محلي
    let routerAdded = 0;
    for (const d of routerDevices) {
      if (!isValidIPv4(d.ip)) continue;
      const mac = macIsUsable(d.mac) ? normalizeMac(d.mac) : 'N/A';
      const prefix = d.ip.split('.').slice(0, 3).join('.');
      mergeDevice({
        ip: d.ip, mac, openPorts: '', portCount: 0,
        hostname: d.hostname || d.user || '',
        deviceType: mac === 'N/A' ? 'جهاز (MAC محجوب)' : 'Client Device',
        vendor: mac === 'N/A' ? 'Unknown' : lookupVendor(mac),
        isGateway: false, subnet: prefix, hasUniqueMac: mac !== 'N/A',
        macKind: mac === 'N/A' ? 'fake' : macKind(mac),
        source: 'router-api',
        confirmation: ['router-api'],
        networkTag: `${prefix}.x`,
        isSameSubnetAsGateway: !!(gwPrefix && prefix === gwPrefix),
        routerStatus: d.status || (d.active ? 'active' : 'inactive'),
      });
      routerAdded++;
    }
    if (routerAdded) logger.info(`[PROBE] ✅ أجهزة الراوتر المدمجة: ${routerAdded}`);

            logger.info(`[PROBE] ICMP Ping Sweep لـ ${prefixes.length} شبكة...`);
    // Combine all prefixes into ONE ping-batch invocation to avoid per-process
    // PowerShell/C# startup overhead.
    const prefixByIp = new Map();
    const allSweepIps = [];
    for (const prefix of prefixes) {
      const isLan = !!(gwPrefix && prefix === gwPrefix);
      for (let i = 1; i <= 254; i++) {
        const ip = `${prefix}.${i}`;
        allSweepIps.push(ip);
        prefixByIp.set(ip, { prefix, isLan });
      }
    }
    // 600ms يساعد Windows على إكمال ARP مع أجهزة Wi-Fi في وضع توفير الطاقة،
    // ونقصّرها في المسح الواسع (/16) للحفاظ على زمن مسح معقول.
    const sweepTimeout = allSweepIps.length > 8192 ? 300 : 600;
    logger.info(`[PROBE] ICMP لـ ${allSweepIps.length} عنوان بمهلة ${sweepTimeout}ms...`);
    const sweepResponding = await pingIpsBatch(allSweepIps, sweepTimeout);
    for (const ip of sweepResponding) {
      const info = prefixByIp.get(ip);
      if (!info) continue;
      const { prefix, isLan } = info;
      if (!confirmedSet.has(ip)) {
        allDevices.push({
          ip, mac: 'N/A', openPorts: '', portCount: 0,
          deviceType: 'Client Device', vendor: 'Unknown',
          isGateway: false, subnet: prefix, hasUniqueMac: false,
          source: 'icmp-sweep',
          confirmation: ['icmp-reply'],
          networkTag: `${prefix}.x`,
          isSameSubnetAsGateway: isLan,
        });
        confirmedSet.add(ip);
      } else {
        const ex = allDevices.find(d => d.ip === ip);
        if (ex) {
          ex.confirmation.push('icmp-reply');
          if (!ex.networkTag) ex.networkTag = `${prefix}.x`;
          if (isLan) ex.isSameSubnetAsGateway = true;
        }
      }
    }

    // مسح ARP مباشر: يقرأ MAC لكل عنوان حتى لو لم يرد على ICMP أو لم يفتح منفذاً.
    // يعمل فقط حين لا تكون الشبكة proxy-ARP (وإلا فكل الإجابات MAC وهمي واحد).
    if (proxyPlaceholderCount < 20) {
      const activePrefixes = new Set();
      for (const ip of sweepResponding) {
        const info = prefixByIp.get(ip);
        if (info) activePrefixes.add(info.prefix);
      }
      if (ourIp) activePrefixes.add(ourIp.split('.').slice(0, 3).join('.'));
      const arpPrefixes = [...activePrefixes].slice(0, 16);
      if (arpPrefixes.length) {
        const arpIps = [];
        for (const prefix of arpPrefixes) {
          for (let i = 1; i <= 254; i++) arpIps.push(`${prefix}.${i}`);
        }
        logger.info(`[PROBE] مسح ARP مباشر لـ ${arpIps.length} عنوان في ${arpPrefixes.length} شبكة...`);
        const arpResults = await arpScanIps(arpIps, 128);
        let arpAdded = 0;
        for (const { ip, mac } of arpResults) {
          if (!macIsUsable(mac) || ip === gateway || ip === ourIp) continue;
          const existing = allDevices.find(d => d.ip === ip);
          if (existing) {
            if (!existing.hasUniqueMac) {
              existing.mac = mac;
              existing.macKind = macKind(mac);
              existing.hasUniqueMac = true;
              existing.vendor = lookupVendor(mac);
              existing.deviceType = 'Client Device';
              existing.source = 'arp-scan';
              existing.confirmation = ['arp-scan'];
              existing.isProxySuspected = false;
              arpAdded++;
            }
            continue;
          }
          const prefix = ip.split('.').slice(0, 3).join('.');
          allDevices.push({
            ip, mac, openPorts: '', portCount: 0,
            deviceType: 'Client Device', vendor: lookupVendor(mac),
            isGateway: false, subnet: prefix, hasUniqueMac: true,
            macKind: macKind(mac), source: 'arp-scan', confirmation: ['arp-scan'],
            networkTag: `${prefix}.x`,
            isSameSubnetAsGateway: !!(gwPrefix && prefix === gwPrefix),
          });
          confirmedSet.add(ip);
          arpAdded++;
        }
        logger.info(`[PROBE] ✅ ARP مباشر: ${arpAdded} جهاز بـ MAC حقيقي`);
      }
    }

    logger.info(`[PROBE] مسح ${prefixes.length} شبكة TCP: ${prefixes.join(', ')}`);
    for (const prefix of prefixes) {
      const isLan = !!(gwPrefix && prefix === gwPrefix);
      // Skip TCP port probing on non-LAN (hotspot) subnets to keep scan time
      // reasonable; those devices are still discovered via ICMP + ARP sweep.
      if (!isLan) continue;
      const batchSize = isLan ? 10 : 15;
      const ipList = Array.from({ length: 254 }, (_, i) => `${prefix}.${i + 1}`);
      for (let b = 0; b < ipList.length; b += batchSize) {
        const batch = ipList.slice(b, b + batchSize);
        const results = await Promise.all(batch.map(ip => probeIP(ip, isLan)));
        for (const r of results) {
          if (r && !confirmedSet.has(r.ip)) {
            r.mac = 'N/A'; r.deviceType = ''; r.vendor = 'Unknown';
            r.isGateway = false; r.subnet = prefix;
            r.source = 'tcp-probe';
            r.hasUniqueMac = false;
            r.confirmation = ['tcp-connect'];
            r.networkTag = `${prefix}.x`;
            r.isSameSubnetAsGateway = isLan;
            allDevices.push(r);
            confirmedSet.add(r.ip);
          }
        }
      }
    }

    // Force ARP population for discovered devices with missing MACs
    logger.info(`[PROBE] إجبار ARP على التعرف على الأجهزة المكتشفة...`);
    // Force ARP population only for devices that may yield a unique MAC (skip
    // proxy-ARP entries, which are answered by the gateway and never resolve).
    const devicesNeedingMAC = allDevices.filter(d => d.mac === 'N/A' && d.ip !== gateway && d.ip !== ourIp && d.source !== 'arp-proxy');
        if (devicesNeedingMAC.length > 0) {
      logger.info(`[PROBE] إرسال ping لـ ${devicesNeedingMAC.length} جهاز لملء ARP cache...`);
      await pingIpsBatch(devicesNeedingMAC.map(d => d.ip), 200);
      await new Promise(r => setTimeout(r, 500));
      logger.info(`[PROBE] انتظار 500ms لتحديث ARP cache...`);
    }

    logger.info(`[PROBE] إعادة قراءة ARP cache للأجهزة الصامتة...`);
    try {
      const arpAfter = await new Promise(r => execFile('arp', ['-a'], { timeout: 5000 }, (err, out) => {
        if (err) { r(new Map()); return; }
        const seen = new Set(), map = new Map();
        for (const line of ((out || '').split('\n'))) {
          const m = line.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})/);
          if (m && !seen.has(m[1])) { seen.add(m[1]); map.set(m[1], m[2].toUpperCase().replace(/-/g, ':')); }
        } r(map);
      }));
      for (const [ip, mac] of arpAfter) {
        if (ip === gateway || ip === ourIp) continue;
        // MAC وهمي (00:00:00:00:00:0E ...) = إجابة proxy-ARP: العنوان موجود في
        // الكاش لكن MACه مخفي. لا نشترط معرفة MAC البوابة مسبقاً، وإلا اختفت
        // كل صفوف الشبكة حين لا يكون MAC البوابة مقروءاً.
        const isProxyArp = !macIsUsable(mac) || (!!gwMac && mac === gwMac);
        // لا نعرض عناوين multicast/broadcast كأجهزة (224.0.0.x وغيرها).
        const firstOctet = parseInt(ip.split('.')[0], 10);
        const lastOctet = parseInt(ip.split('.')[3], 10);
        if (isProxyArp && (firstOctet >= 224 || firstOctet === 0 || firstOctet === 127 || lastOctet === 0 || lastOctet === 255)) continue;
        if (isProxyArp) {
          if (!confirmedSet.has(ip)) {
            const prefix = ip.split('.').slice(0, 3).join('.');
            const isLan = !!(gwPrefix && prefix === gwPrefix);
            allDevices.push({
              ip, mac: 'N/A', openPorts: '', portCount: 0,
              deviceType: 'Behind Proxy-ARP', vendor: 'Unknown',
              isGateway: false, subnet: prefix, hasUniqueMac: false,
              source: 'arp-proxy',
              confirmation: ['arp-proxy'],
              networkTag: `${prefix}.x`,
              isSameSubnetAsGateway: isLan,
            });
            confirmedSet.add(ip);
          }
          continue;
        }
        if (!confirmedSet.has(ip)) {
          const prefix = ip.split('.').slice(0, 3).join('.');
          const isLan = !!(gwPrefix && prefix === gwPrefix);
          allDevices.push({
            ip, mac, openPorts: '', portCount: 0,
            deviceType: (parseInt(mac.split(':')[0], 16) & 2) ? 'Random MAC' : 'Client Device',
            vendor: lookupVendor(mac),
            isGateway: false, subnet: prefix, hasUniqueMac: true,
            source: 'arp-after-sweep',
            confirmation: ['arp-after-sweep'],
            networkTag: `${prefix}.x`,
            isSameSubnetAsGateway: isLan,
          });
          confirmedSet.add(ip);
        } else if (!isProxyArp) {
          const ex = allDevices.find(d => d.ip === ip && d.mac === 'N/A');
          if (ex && mac && mac !== '00:00:00:00:00:00') {
            ex.mac = mac;
            ex.vendor = lookupVendor(mac);
            ex.hasUniqueMac = true;
            ex.confirmation.push('arp-after-sweep');
          }
        }
      }
    } catch (e) {
      logger.warn(`[PROBE] فشل إعادة قراءة ARP: ${e.message}`);
    }

    // (Convergence pass removed: discovery now uses adjacent window + fast parallel
    //  representative probing of the whole /16, which is faster and avoids pulling
    //  in multicast/broadcast noise prefixes like 224.0.0 or *.255.)

    // تصنيف البوابة وجهازنا: لا يجب أن يظهرا كأجهزة عادية مكتشفة
    allDevices = allDevices.filter(d => d.ip !== ourIp);
    // البوابة قد لا ترد على ICMP ولا تفتح أي منفذ، لكنها موجودة دائماً.
    if (gateway && isValidIPv4(gateway) && !allDevices.find(d => d.ip === gateway)) {
      allDevices.unshift({
        ip: gateway,
        mac: macIsUsable(gwMac) ? normalizeMac(gwMac) : 'N/A',
        openPorts: '', portCount: 0,
        deviceType: 'MikroTik Router', vendor: 'MikroTik',
        isGateway: true, subnet: gateway.split('.').slice(0, 3).join('.'), hasUniqueMac: false,
        macKind: macKind(gwMac || ''), source: 'gateway', confirmation: ['gateway'],
        networkTag: `${gateway.split('.').slice(0, 3).join('.')}.x`, isSameSubnetAsGateway: true,
      });
    }
    const gwHost = gateway ? allDevices.find(d => d.ip === gateway) : null;
    if (gwHost) {
      gwHost.isGateway = true;
      gwHost.deviceType = 'MikroTik Router';
      gwHost.vendor = 'MikroTik';
      if (macIsUsable(gwMac)) gwHost.mac = normalizeMac(gwMac);
      gwHost.hasUniqueMac = macIsUsable(gwHost.mac);
      gwHost.macKind = macIsUsable(gwHost.mac) ? macKind(gwHost.mac) : (macKind(gwMac || '') === 'fake' ? 'fake' : 'none');
      gwHost.isConfirmed = true;
      gwHost.source = 'gateway';
      gwHost.confirmation = ['gateway'];
      gwHost.isSameSubnetAsGateway = true;
    }

    // Analyze port frequency to detect phantom responses
    const totalIps = prefixes.reduce((sum) => sum + 254, 0);
    const portCounts = {};
    for (const d of allDevices) {
      if (d.openPorts) {
        for (const p of d.openPorts.split(',').filter(Boolean).map(Number)) {
          portCounts[p] = (portCounts[p] || 0) + 1;
        }
      }
    }
    const phantomThreshold = Math.max(Math.round(totalIps * 0.25), 30);
    const phantomPorts = new Set();
    for (const [port, count] of Object.entries(portCounts)) {
      if (count > phantomThreshold) phantomPorts.add(Number(port));
    }
    if (phantomPorts.size > 0) {
      logger.info(`[PROBE] منافذ خادعة: ${[...phantomPorts].join(', ')} (تظهر في ${[...phantomPorts].map(p => `${p}:${portCounts[p]}`).join(', ')} من أصل ${totalIps} عنوان)`);
    }

    // في شبكة proxy-ARP ترد البوابة على اتصال TCP لأي عنوان غير مستخدم، فتظهر
    // أجهزة وهمية بلا MAC. نعتبرها خادعة ولا نعرضها كأجهزة حقيقية.
    const proxyDominated = proxyPlaceholderCount >= 20;
    for (const d of allDevices) {
      d.confirmMethod = d.confirmation.join('+');
      // البوابة مؤكدة دائماً بوجودها (لا تحتاج ICMP/ARP/منفذ)، ولا تُصنّف خادعة.
      if (d.isGateway) {
        d.isConfirmed = true;
        d.isPhantom = false;
        if (!d.macKind) d.macKind = macKind(d.mac);
        d.confirmMethod = 'gateway';
        continue;
      }
      const hasArpConfirm = d.confirmation.includes('arp-unique-mac') || d.confirmation.includes('arp-after-sweep') || d.confirmation.includes('neighbor-table');
      const hasRouterConfirm = d.confirmation.includes('router-api') || d.confirmation.includes('snmp-router');
      let isPhantom = false;

      if (hasRouterConfirm) {
        d.isConfirmed = true;
      } else if (hasArpConfirm) {
        d.isConfirmed = !!d.hasUniqueMac && (d.source !== 'neighbor-table' || d.neighborState === 'Reachable');
      } else if (d.openPorts) {
        const ports = d.openPorts.split(',').filter(Boolean).map(Number);
        const hasRealPort = ports.some(p => !phantomPorts.has(p));
        d.isConfirmed = hasRealPort || !!d.hasUniqueMac;
        if (!hasRealPort && !d.hasUniqueMac) isPhantom = true;
      } else if (d.hasUniqueMac) {
        d.isConfirmed = true;
      } else {
        // MAC محجوب من الهوتسبوت ولا يرد على أي منفذ: يبقى معروضاً كجهاز غير مؤكد
        d.isConfirmed = false;
      }

      if (proxyDominated && d.source === 'tcp-probe' && !d.hasUniqueMac) {
        d.isConfirmed = false;
        isPhantom = true;
      }

      if (!d.macKind) d.macKind = macKind(d.mac);
      d.isPhantom = isPhantom;
    }

    // لا نحذف العناوين التي أخفى الهوتسبوت MACها: المستخدم يريد رؤية كل الأجهزة
    // الموجودة، فتبقى الصفوف معروضة بوسم "مشتبه (proxy-ARP)" وغير مؤكدة.
    let proxySuspectedCount = 0;
    for (const d of allDevices) {
      // البوابة تُعرض دائماً ومؤكدة، ولا تُعامل أبداً كعنوان غير مستخدم.
      if (d.isGateway) continue;
      const isProxyPlaceholder = (d.macKind === 'fake' || d.source === 'arp-proxy') && !d.openPorts && !d.hasUniqueMac;
      if (!isProxyPlaceholder && d.isPhantom !== true) continue;
      if (isProxyPlaceholder) proxyPlaceholderCount++;
      d.isProxySuspected = true;
      d.isPhantom = false;
      d.isConfirmed = false;
      d.mac = 'N/A';
      d.macKind = 'none';
      d.hasUniqueMac = false;
      d.vendor = '';
      d.deviceType = 'Behind Proxy-ARP';
      d.confirmMethod = 'proxy-arp';
      proxySuspectedCount++;
    }
    allDevices = allDevices.filter(d => !d.isPhantom);
    if (proxySuspectedCount > 0) {
      logger.info(`[PROBE] 🕵️ ${proxySuspectedCount} عنوان غير مؤكد (MAC مخفي عبر proxy-ARP) — تُعرض مع تعليمها`);
    }

    // Classify device type properly for probe-discovered devices
    for (const d of allDevices) {
      if (!d.isProxySuspected && (d.source === 'icmp-sweep' || d.source === 'tcp-probe')) {
        d.deviceType = classifyDevice({
          ip: d.ip, mac: d.mac, ttl: d.ttl || '',
          openPorts: d.openPorts || '', source: d.source,
          isGateway: false, macUnique: d.mac && d.mac !== 'N/A',
        }, 0);
      }
    }

    allDevices.sort((a, b) => {
      if (a.isSameSubnetAsGateway !== b.isSameSubnetAsGateway) return a.isSameSubnetAsGateway ? -1 : 1;
      if (a.isConfirmed !== b.isConfirmed) return a.isConfirmed ? -1 : 1;
      if (a.hasUniqueMac !== b.hasUniqueMac) return a.hasUniqueMac ? -1 : 1;
      const order = { 'tcp-connect': 0, 'arp-unique-mac': 1, 'icmp-reply': 2 };
      const aa = order[a.confirmation[0]] || 9;
      const bb = order[b.confirmation[0]] || 9;
      return aa - bb;
    });

    // شبكة معزولة: كل عناوين القناع تُجاب بـ MAC وهمي واحد (proxy-ARP) ولا
    // يوجد جهاز واحد بـ MAC حقيقي — عندها لا يمكن كشف MACs محلياً إطلاقاً.
    const uniqueClientMacs = allDevices.filter(d => d.hasUniqueMac && !d.isGateway && d.source !== 'wifi-bssid').length;
    const networkIsolated = proxyPlaceholderCount >= 20 && uniqueClientMacs === 0;
    if (networkIsolated) {
      logger.info(`[PROBE] 🔒 شبكة معزولة/proxy-ARP: ${proxyPlaceholderCount} عنوان بـ MAC وهمي — MACs مخفية، تُرفع من الراوتر أو من التفضيل`);
    }

    const duration = Date.now() - start;
    const confirmedCount = allDevices.filter(d => d.isConfirmed).length;

    const sameSubnetCount = allDevices.filter(d => d.isSameSubnetAsGateway).length;
    const otherSubnetCount = allDevices.length - sameSubnetCount;
    const networkStats = {};
    allDevices.forEach(d => {
      const tag = d.networkTag || 'Unknown';
      networkStats[tag] = (networkStats[tag] || 0) + 1;
    });
    logger.info(`[PROBE] ✅ المسح اليقيني: ${allDevices.length} جهاز (${confirmedCount} مؤكد, ${sameSubnetCount} على شبكة الهوتسبوت) في ${duration}ms`);

    return {
      isSuccess: true,
      value: {
        hosts: allDevices,
        gateway, ourIp, ourMac,
        ssid: currentSsid,
        totalFound: allDevices.length,
        confirmedCount,
        sameSubnetCount,
        otherSubnetCount,
        networkStats,
        hotspotSubnet: gwPrefix ? `${gwPrefix}.x` : null,
        scanScope: scope.cidr,
        prefixesScanned: prefixes.length,
        apBssid: netCtx.bssid ? normalizeMac(netCtx.bssid) : null,
        networkIsolated,
        proxyPlaceholderCount,
        proxySuspectedCount,
        wifiAccessPointCount: allDevices.filter(d => d.source === 'wifi-bssid').length,
        hiddenMacCount: allDevices.filter(d => !d.isGateway && (d.macKind === 'fake' || d.isProxySuspected)).length,
        randomMacCount: allDevices.filter(d => d.macKind === 'random').length,
        routerApiAvailable,
        routerApiError,
        snmpAvailable,
        snmpDeviceCount: snmpDevices.length,
        snmpError,
        source: 'real-probe',
        _scanDuration: duration,
        _scanStart: new Date(start).toLocaleTimeString('ar-SA'),
        _scanEnd: new Date().toLocaleTimeString('ar-SA'),
      },
      error: null,
      statusCode: 200,
    };
  },

  getMikrotikApi() {
    return mikrotikApi;
  },
};

function getOui(mac) {
  if (!mac || mac === 'N/A' || mac === 'unknown') return null;
  const clean = mac.toUpperCase().replace(/[-:]/g, '');
  if (clean.length < 6) return null;
  return clean.substring(0, 6);
}

function filterDuplicateOui(result) {
  if (!result || !result.isSuccess || !result.value) return result;
  const hosts = result.value.hosts;
  if (!Array.isArray(hosts) || hosts.length === 0) return result;

  const fullMacCounts = {};
  hosts.forEach(h => {
    if (h.mac && h.mac !== 'N/A' && h.mac !== 'unknown') {
      const clean = h.mac.toUpperCase().replace(/[-:]/g, '');
      if (clean.length >= 12) fullMacCounts[clean] = (fullMacCounts[clean] || 0) + 1;
    }
  });

  const dupMacs = new Set();
  Object.entries(fullMacCounts).forEach(([mac, count]) => {
    if (count >= 2) dupMacs.add(mac);
  });

  let filteredCount = 0;
  hosts.forEach(h => {
    if (h.mac && h.mac !== 'N/A' && h.mac !== 'unknown') {
      const clean = h.mac.toUpperCase().replace(/[-:]/g, '');
      if (clean.length >= 12 && dupMacs.has(clean)) {
        h.duplicateOui = true;
        filteredCount++;
        return;
      }
    }
    h.duplicateOui = false;
  });

  result.value._ouiStats = {
    totalUniqueMacs: Object.keys(fullMacCounts).length,
    duplicateMacs: dupMacs.size,
    hostsWithDupMac: filteredCount,
  };

  return result;
}

module.exports = deepScanner;
module.exports.filterDuplicateOui = filterDuplicateOui;

// دالة جديدة لتصفية وعرض الأجهزة ذات MAC الحقيقي فقط
function filterRealMacDevices(result) {
  if (!result || !result.isSuccess || !result.value) return result;
  const hosts = result.value.hosts;
  if (!Array.isArray(hosts) || hosts.length === 0) return result;
  
  const invalidMacPatterns = [
    '00:00:00:00:00:00',
    'FF:FF:FF:FF:FF:FF',
    '01:00:5E',
    '33:33:',
    '01:80:C2:00:00:00',
    '01:00:0C:CC:CC:CC',
    '01:00:0C:CC:CC:CD'
  ];
  
  const realDevices = [];
  let realMacCount = 0;
  let randomMacCount = 0;
  let vendorStats = {};
  
  for (const host of hosts) {
    // تخطي الأجهزة بدون MAC
    if (!host.mac || host.mac === 'N/A' || host.mac === 'unknown') continue;
    
    const mac = host.mac.toUpperCase();
    let isValidMac = true;
    
    // التحقق من صحة تنسيق MAC
    if (!/^([0-9A-F]{2}[:-]){5}[0-9A-F]{2}$/.test(mac)) {
      isValidMac = false;
    }
    
    // التحقق من MACs غير صالحة
    for (const pattern of invalidMacPatterns) {
      if (mac.startsWith(pattern)) {
        isValidMac = false;
        break;
      }
    }
    
    // تخطي MACs متعددة الإرسال (multicast)
    if (isValidMac) {
      const firstOctet = parseInt(mac.substring(0, 2), 16);
      if ((firstOctet & 0x01) === 0x01) {
        isValidMac = false; // multicast MAC
      }
    }
    
    if (isValidMac) {
      // إضافة معلومات إضافية
      host.hasRealMac = true;
      host.macType = 'Real';
      host.displayMac = mac; // تأكد من عرض MAC بشكل صحيح
      
      // تحديد نوع الجهاز بناءً على الـ OUI
      const oui = mac.substring(0, 8);
      let vendor = 'Unknown';
      let deviceType = 'Client Device';
      
      // البحث في قاعدة بيانات البائعين
      for (const [prefix, vendorName] of Object.entries(VENDOR_DB)) {
        if (mac.startsWith(prefix)) {
          vendor = vendorName;
          break;
        }
      }
      
      // تحديد نوع الجهاز بناءً على البائع
      if (vendor.includes('Apple')) deviceType = 'Apple Device';
      else if (vendor.includes('MikroTik')) deviceType = 'Router';
      else if (vendor.includes('Samsung')) deviceType = 'Samsung Device';
      else if (vendor.includes('Intel') || vendor.includes('Dell') || vendor.includes('HP') || vendor.includes('Lenovo')) deviceType = 'Computer';
      else if (vendor.includes('TP-Link') || vendor.includes('D-Link') || vendor.includes('Netgear') || vendor.includes('Cisco')) deviceType = 'Network Device';
      else if (vendor.includes('Google')) deviceType = 'Google Device';
      else if (vendor.includes('Amazon')) deviceType = 'Amazon Device';
      else if (vendor.includes('Microsoft')) deviceType = 'Microsoft Device';
      
      host.vendor = vendor;
      host.deviceType = deviceType;
      
      // تحديد إذا كان MAC عشوائي (البت الثاني من أول أوكتت هو 1)
      const firstOctet = parseInt(mac.substring(0, 2), 16);
      const isRandomMac = ((firstOctet & 0x02) === 0x02);
      host.isRandomMac = isRandomMac;
      
      if (isRandomMac) randomMacCount++;
      
      // تحديث إحصائيات البائعين
      vendorStats[vendor] = (vendorStats[vendor] || 0) + 1;
      
      realDevices.push(host);
      realMacCount++;
    }
  }
  
  // ترتيب الأجهزة
  realDevices.sort((a, b) => {
    // الأجهزة المؤكدة أولاً
    if (a.isConfirmed !== b.isConfirmed) return a.isConfirmed ? -1 : 1;
    
    // الأجهزة المفضلة ثانياً
    if (a.isFavorite !== b.isFavorite) return a.isFavorite ? -1 : 1;
    
    // الأجهزة غير العشوائية قبل العشوائية
    if (a.isRandomMac !== b.isRandomMac) return a.isRandomMac ? 1 : -1;
    
    // ثم حسب نوع التأكيد
    const order = {
      'arp-unique-mac': 0,
      'tcp-connect': 1,
      'arp-after-sweep': 2,
      'icmp-reply': 3,
      'favorite': 4,
      'arp-proxy': 5
    };
    
    const aConf = a.confirmation ? a.confirmation[0] : '';
    const bConf = b.confirmation ? b.confirmation[0] : '';
    return (order[aConf] || 99) - (order[bConf] || 99);
  });
  
  // تحديث النتيجة
  result.value.hosts = realDevices;
  result.value.totalFound = realDevices.length;
  result.value.realMacCount = realMacCount;
  result.value.randomMacCount = randomMacCount;
  result.value.vendorStats = vendorStats;
  result.value.filtered = true;
  
  return result;
}

// تصدير الدالة الجديدة
module.exports.filterRealMacDevices = filterRealMacDevices;

// دالة مساعدة لعرض الأجهزة بتنسيق محسن
function formatDeviceDisplay(devices, showDetails = true) {
  if (!devices || !Array.isArray(devices)) return '';
  
  let output = '';
  let counter = 1;
  
  for (const device of devices) {
    const icon = device.isFavorite ? '⭐' : '📱';
    const confirmed = device.isConfirmed ? '✅' : '⚠️';
    const random = device.isRandomMac ? '🎲' : '';
    
    output += `${icon} ${counter}. ${device.ip.padEnd(15)} ${device.displayMac || device.mac || 'N/A'}\n`;
    
    if (showDetails) {
      output += `   ├─ النوع: ${device.deviceType || 'Client Device'}\n`;
      if (device.vendor && device.vendor !== 'Unknown') {
        output += `   ├─ البائع: ${device.vendor}\n`;
      }
      if (device.isRandomMac) {
        output += `   ├─ MAC عشوائي: نعم ${random}\n`;
      }
      if (device.confirmation && device.confirmation.length > 0) {
        output += `   ├─ المصدر: ${device.confirmation.join(', ')}\n`;
      }
      output += `   └─ الحالة: ${confirmed} ${device.isConfirmed ? 'مؤكد' : 'غير مؤكد'}\n`;
    }
    
    output += '\n';
    counter++;
  }
  
  return output;
}

module.exports.formatDeviceDisplay = formatDeviceDisplay;
