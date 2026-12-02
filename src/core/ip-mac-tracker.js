const path = require('path');
const fs = require('fs');
const logger = require('../utils/logger');
const adapterStore = require('./adapter-store');

const DATA_FILE = path.join(__dirname, '..', '..', 'data', 'ip-mac-pairs.json');

class IpMacTracker {
  constructor() {
    this.pairs = new Map(); // ip -> {mac, deviceName, network, timestamp, hijacked}
    this.hijackHistory = []; // تاريخ عمليات الانتحال
    this.load();
  }

  load() {
    try {
      if (fs.existsSync(DATA_FILE)) {
        const data = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
        this.pairs = new Map(data.pairs || []);
        this.hijackHistory = data.hijackHistory || [];
        logger.info(`Loaded ${this.pairs.size} IP-MAC pairs and ${this.hijackHistory.length} hijack records`);
      }
    } catch (err) {
      logger.warn('Failed to load IP-MAC pairs', err.message);
    }
  }

  save() {
    try {
      const data = {
        pairs: Array.from(this.pairs.entries()),
        hijackHistory: this.hijackHistory,
        lastUpdated: new Date().toISOString()
      };
      fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
    } catch (err) {
      logger.error('Failed to save IP-MAC pairs', err.message);
    }
  }

  /**
   * تسجيل زوج IP-MAC جديد أو تحديثه
   */
  recordPair(ip, mac, deviceName = '', network = '') {
    if (!ip || !mac) return false;
    
    const key = ip.trim();
    const existing = this.pairs.get(key);
    const tag = adapterStore.getAdapterTag();
    
    this.pairs.set(key, {
      mac: mac.trim().toUpperCase(),
      deviceName: deviceName || existing?.deviceName || '',
      network: network || existing?.network || '',
      adapter: tag.adapter || existing?.adapter || '',
      adapterMac: tag.adapterMac || existing?.adapterMac || '',
      timestamp: new Date().toISOString(),
      hijacked: existing?.hijacked || false
    });
    
    this.save();
    return true;
  }

  /**
   * تسجيل عملية انتحال جهاز
   */
  recordHijack(ip, targetMac, hijackedMac, network = '', result = {}) {
    if (!ip || !targetMac) return false;
    const tag = adapterStore.getAdapterTag();
    
    // تحديث الزوج لتسجيل أنه تم انتحاله
    const pair = this.pairs.get(ip);
    if (pair) {
      pair.hijacked = true;
      pair.hijackedAt = new Date().toISOString();
      pair.hijackedBy = hijackedMac;
      if (tag.adapter) pair.adapter = tag.adapter;
    } else {
      this.pairs.set(ip, {
        mac: targetMac,
        hijacked: true,
        hijackedAt: new Date().toISOString(),
        hijackedBy: hijackedMac,
        network,
        adapter: tag.adapter || '',
        adapterMac: tag.adapterMac || '',
        timestamp: new Date().toISOString()
      });
    }
    
    // إضافة إلى سجل الانتحال
    this.hijackHistory.unshift({
      ip,
      targetMac,
      hijackedMac,
      network,
      adapter: tag.adapter || '',
      adapterMac: tag.adapterMac || '',
      timestamp: new Date().toISOString(),
      result
    });
    
    // حفظ آخر 100 عملية فقط
    if (this.hijackHistory.length > 100) {
      this.hijackHistory = this.hijackHistory.slice(0, 100);
    }
    
    this.save();
    return true;
  }

  /**
   * الحصول على معلومات IP-MAC لجهاز
   */
  getPair(ip) {
    return this.pairs.get(ip.trim());
  }

  /**
   * الحصول على جميع الأزواج
   */
  getAllPairs() {
    return Array.from(this.pairs.entries()).map(([ip, data]) => ({ ip, ...data }));
  }

  /**
   * البحث عن IP بواسطة MAC
   */
  findIpByMac(mac) {
    const targetMac = mac.trim().toUpperCase();
    for (const [ip, data] of this.pairs.entries()) {
      if (data.mac === targetMac) {
        return ip;
      }
    }
    return null;
  }

  /**
   * الحصول على أجهزة الشبكة الحالية
   */
  getNetworkDevices(network = '') {
    const devices = [];
    for (const [ip, data] of this.pairs.entries()) {
      if (!network || data.network === network) {
        devices.push({ ip, ...data });
      }
    }
    return devices;
  }

  /**
   * الحصول على سجل الانتحال
   */
  getHijackHistory(limit = 20) {
    return this.hijackHistory.slice(0, limit);
  }

  /**
   * الحصول على إحصائيات
   */
  getStats() {
    const totalPairs = this.pairs.size;
    const hijackedCount = Array.from(this.pairs.values()).filter(p => p.hijacked).length;
    const networks = new Set();
    
    for (const data of this.pairs.values()) {
      if (data.network) networks.add(data.network);
    }
    
    return {
      totalPairs,
      hijackedCount,
      networkCount: networks.size,
      lastUpdated: this.hijackHistory[0]?.timestamp || null
    };
  }

  /**
   * مسح البيانات
   */
  clear() {
    this.pairs.clear();
    this.hijackHistory = [];
    this.save();
    return true;
  }
}

module.exports = new IpMacTracker();