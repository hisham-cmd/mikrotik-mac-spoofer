const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const logger = require('../utils/logger');

const DATA_FILE = path.join(__dirname, '..', '..', 'data', 'adapter-store.json');

// الحالة المحفوظة:
//   selected       → كرت الشبكة المختار حالياً { name, macAddress, permanentAddress, ... }
//   spoofAttempts  → سجل محاولات تغيير MAC لكل كرت: { [adapterName]: { [MAC]: {...} } }
let state = { selected: null, spoofAttempts: {} };

function ensureDataDir() {
  const dir = path.dirname(DATA_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function load() {
  try {
    ensureDataDir();
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf-8');
      const data = JSON.parse(raw);
      state.selected = data.selected || null;
      state.spoofAttempts = data.spoofAttempts || {};
    }
  } catch (err) {
    logger.error('Failed to load adapter store', err.message);
    state = { selected: null, spoofAttempts: {} };
  }
}

function save() {
  try {
    ensureDataDir();
    fs.writeFileSync(DATA_FILE, JSON.stringify(state, null, 2), 'utf-8');
  } catch (err) {
    logger.error('Failed to save adapter store', err.message);
  }
}

function normalizeMac(mac) {
  if (!mac) return '';
  return String(mac).toUpperCase().replace(/[-:]/g, '');
}

function formatMac(mac) {
  const n = normalizeMac(mac);
  if (!/^[0-9A-F]{12}$/.test(n)) return mac || '';
  return (n.match(/.{2}/g) || []).join(':');
}

load();

const LIST_PS = [
  "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
  "$wlan = @{}",
  "try { $cur=$null; foreach($line in (netsh wlan show interfaces 2>$null)) { if($line -match '^\\s+Name\\s+:\\s+(.+)$'){$cur=$Matches[1].Trim()} elseif($line -match '^\\s+SSID\\s+:\\s+(.+)$' -and $cur){$wlan[$cur]=$Matches[1].Trim()} } } catch {}",
  "$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Wireless|WiFi|WLAN|802\\.11' })",
  "$out = @()",
  "foreach ($a in $adapters) {",
  "  $ip = (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress",
  "  $gw = (Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop",
  "  $perm = $a.PermanentAddress; if (-not $perm) { $perm = $a.MacAddress }",
  "  $ssid = if ($wlan.ContainsKey($a.Name)) { $wlan[$a.Name] } else { '' }",
  "  $out += [pscustomobject]@{ name=$a.Name; description=$a.InterfaceDescription; status=$a.Status; macAddress=$a.MacAddress; permanentAddress=$perm; ipAddress=$ip; gateway=$gw; ssid=$ssid; interfaceIndex=$a.ifIndex }",
  "}",
  "if ($out.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($out) -Compress -Depth 3 }",
  "exit 0",
].join('; ');

function runPowerShell(command, timeout = 15000) {
  return new Promise((resolve, reject) => {
    execFile('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', command], { timeout }, (err, stdout) => {
      if (err) { reject(new Error(err.message)); return; }
      resolve((stdout || '').trim());
    });
  });
}

const adapterStore = {
  normalizeMac,
  formatMac,

  /**
   * قراءة قائمة كروت الشبكة اللاسلكية المتوفرة على الجهاز
   */
  async listAdapters() {
    try {
      const raw = await runPowerShell(LIST_PS);
      let parsed = [];
      try { parsed = JSON.parse(raw || '[]'); } catch { parsed = []; }
      if (!Array.isArray(parsed)) parsed = [parsed];
      return parsed
        .filter(a => a && a.name)
        .map(a => ({
          name: a.name,
          description: a.description || '',
          status: a.status || '',
          macAddress: formatMac(a.macAddress) || a.macAddress || '',
          permanentAddress: formatMac(a.permanentAddress) || '',
          ipAddress: a.ipAddress || '',
          gateway: a.gateway || '',
          ssid: a.ssid || '',
          interfaceIndex: a.interfaceIndex || null,
        }));
    } catch (err) {
      logger.warn('listAdapters failed', err.message);
      return [];
    }
  },

  getSelected() {
    return state.selected;
  },

  /**
   * حفظ الكرت المختار
   */
  setSelected(adapter) {
    if (!adapter || !adapter.name) {
      // إلغاء التحديد → عرض كل الكروت
      state.selected = null;
      save();
      logger.info('Adapter selection cleared');
      return { isSuccess: true, value: null, error: null, statusCode: 200 };
    }
    state.selected = {
      name: adapter.name,
      description: adapter.description || '',
      macAddress: formatMac(adapter.macAddress) || adapter.macAddress || '',
      permanentAddress: formatMac(adapter.permanentAddress) || '',
      ipAddress: adapter.ipAddress || '',
      gateway: adapter.gateway || '',
      ssid: adapter.ssid || '',
      interfaceIndex: adapter.interfaceIndex || null,
      selectedAt: new Date().toISOString(),
    };
    save();
    logger.info(`Adapter selected: ${state.selected.name} (${state.selected.macAddress || 'no-mac'})`);
    return { isSuccess: true, value: state.selected, error: null, statusCode: 200 };
  },

  /**
   * وسم يُلحق بسجلات البيانات: اسم الكرت + عنوانه
   */
  getAdapterTag() {
    const s = state.selected;
    if (!s || !s.name) return { adapter: '', adapterMac: '' };
    return { adapter: s.name, adapterMac: s.permanentAddress || s.macAddress || '' };
  },

  /**
   * تسجيل نتيجة محاولة تغيير MAC لهدف معيّن على الكرت الحالي
   */
  recordSpoofAttempt(mac, success, error, adapterName) {
    const n = normalizeMac(mac);
    if (!n) return;
    const key = adapterName || (state.selected && state.selected.name) || '';
    if (!state.spoofAttempts[key]) state.spoofAttempts[key] = {};
    const prev = state.spoofAttempts[key][n] || { failCount: 0, successCount: 0 };
    state.spoofAttempts[key][n] = {
      mac: formatMac(n),
      success: !!success,
      error: success ? null : (error || 'فشل غير معروف'),
      lastAt: new Date().toISOString(),
      failCount: (prev.failCount || 0) + (success ? 0 : 1),
      successCount: (prev.successCount || 0) + (success ? 1 : 0),
    };
    save();
  },

  /**
   * استرجاع آخر محاولة لتغيير MAC هدف على الكرت المحدد
   */
  getSpoofAttempt(mac, adapterName) {
    const n = normalizeMac(mac);
    if (!n) return null;
    const key = adapterName !== undefined ? adapterName : ((state.selected && state.selected.name) || '');
    const bucket = state.spoofAttempts[key];
    if (!bucket || !bucket[n]) return null;
    return { ...bucket[n], adapter: key || 'غير معروف' };
  },

  /**
   * ملخّص المحاولة السابقة لأجل نافذة الاختراق (known=false → غير معروف)
   */
  getPriorAttempt(mac, adapterName) {
    const rec = this.getSpoofAttempt(mac, adapterName);
    const s = state.selected;
    if (!rec) {
      return {
        known: false,
        adapter: (s && s.name) || (adapterName || ''),
        success: null,
        error: null,
        lastAt: null,
        failCount: 0,
        successCount: 0,
      };
    }
    return {
      known: true,
      adapter: rec.adapter,
      success: rec.success,
      error: rec.error,
      lastAt: rec.lastAt,
      failCount: rec.failCount,
      successCount: rec.successCount,
    };
  },

  getState() {
    return { selected: state.selected };
  },

  clearAttempts() {
    state.spoofAttempts = {};
    save();
  },
};

module.exports = adapterStore;
