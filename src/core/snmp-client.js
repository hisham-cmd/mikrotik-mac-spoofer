'use strict';

// ============================================================
// عميل SNMP v2c خفيف (بدون أي مكتبة خارجية)
// الهدف: قراءة جداول ARP / DHCP / Hotspot من الراوتر للحصول على
// عناوين MAC الحقيقية التي يخفيها proxy-ARP في شبكات الهوتسبوت.
// للقراءة فقط (GET / GETBULK) — لا يغيّر أي إعداد.
// ============================================================

const dgram = require('dgram');
const logger = require('../utils/logger');

const OID_ARP_TABLE = '1.3.6.1.2.1.4.22.1';            // ipNetToMediaTable
const OID_SYS_DESCR = '1.3.6.1.2.1.1.1.0';
const OID_MIKROTIK_DHCP = '1.3.6.1.4.1.14988.1.1.2.1.1';    // mtxrDHCPLeaseTable
const OID_MIKROTIK_HOTSPOT = '1.3.6.1.4.1.14988.1.1.4.1.1'; // mtxrHotspotActiveTable

const COMMUNITIES = ['public', 'private'];

const FAKE_MACS = new Set([
  '00:00:00:00:00:00',
  '00:00:00:00:00:0E',
  'FF:FF:FF:FF:FF:FF',
  '02:00:00:00:00:00',
]);

// ---------- BER/DER encoding ----------

function encLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), encLen(content.length), content]);
}

const seq = (items) => tlv(0x30, Buffer.concat(items));

function encInt(value) {
  let v = Math.trunc(value) || 0;
  const negative = v < 0;
  if (negative) v = -v;
  const bytes = [];
  if (v === 0) bytes.push(0);
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  if (negative) {
    for (let i = 0; i < bytes.length; i++) bytes[i] = ~bytes[i] & 0xff;
    let carry = 1;
    for (let i = bytes.length - 1; i >= 0 && carry; i--) {
      const s = bytes[i] + carry;
      bytes[i] = s & 0xff;
      carry = s > 0xff ? 1 : 0;
    }
    if (bytes[0] & 0x80) bytes.unshift(0xff);
  } else if (bytes[0] & 0x80) {
    bytes.unshift(0);
  }
  return tlv(0x02, Buffer.from(bytes));
}

function encOid(oidStr) {
  const parts = String(oidStr).split('.').map((x) => parseInt(x, 10));
  const out = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    const stack = [v & 0x7f];
    v = Math.floor(v / 128);
    while (v > 0) {
      stack.unshift((v & 0x7f) | 0x80);
      v = Math.floor(v / 128);
    }
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}

// ---------- BER decoding ----------

function readTlv(buf, off) {
  if (off + 2 > buf.length) return null;
  const tag = buf[off];
  let len = buf[off + 1];
  let p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || p + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p + i];
    p += n;
  }
  if (p + len > buf.length) return null;
  return { tag, contentStart: p, contentEnd: p + len, end: p + len };
}

function children(buf, node) {
  const out = [];
  let off = node.contentStart;
  while (off < node.contentEnd) {
    const child = readTlv(buf, off);
    if (!child) break;
    out.push(child);
    off = child.end;
  }
  return out;
}

function readInt(buf, node) {
  let v = 0;
  for (let i = node.contentStart; i < node.contentEnd; i++) v = v * 256 + buf[i];
  return v;
}

function readUInt(buf, node) {
  let v = 0;
  for (let i = node.contentStart; i < node.contentEnd; i++) v = v * 256 + buf[i];
  return v;
}

function readOid(buf, node) {
  const parts = [];
  let first = buf[node.contentStart];
  parts.push(Math.floor(first / 40), first % 40);
  let v = 0;
  for (let i = node.contentStart + 1; i < node.contentEnd; i++) {
    const b = buf[i];
    v = v * 128 + (b & 0x7f);
    if (!(b & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

function bytesOf(buf, node) {
  return buf.slice(node.contentStart, node.contentEnd);
}

function decodeValue(tag, buf, node) {
  switch (tag) {
    case 0x02: return readInt(buf, node);
    case 0x04: return bytesOf(buf, node);
    case 0x40: return bytesOf(buf, node); // IpAddress
    case 0x41:
    case 0x42:
    case 0x43:
    case 0x46:
    case 0x47: return readUInt(buf, node);
    case 0x05: return null;
    default: return tag >= 0x80 ? null : bytesOf(buf, node);
  }
}

function parseResponse(buf) {
  const top = readTlv(buf, 0);
  if (!top || top.tag !== 0x30) return null;
  const topKids = children(buf, top);
  if (topKids.length < 3) return null;
  const pdu = topKids[2];
  if (pdu.tag !== 0xA2) return null; // GetResponse only
  const pduKids = children(buf, pdu);
  if (pduKids.length < 4) return null;
  const reqId = readInt(buf, pduKids[0]);
  const errStatus = readInt(buf, pduKids[1]);
  const vbList = pduKids[3];
  const varbinds = [];
  for (const vb of children(buf, vbList)) {
    const kv = children(buf, vb);
    if (kv.length < 2) continue;
    const oid = readOid(buf, kv[0]);
    const valueNode = kv[1];
    varbinds.push({
      oid,
      tag: valueNode.tag,
      value: decodeValue(valueNode.tag, buf, valueNode),
    });
  }
  return { reqId, errStatus, varbinds };
}

// ---------- transport ----------

function buildRequest(community, pduTag, oids, opts = {}) {
  const reqId = (Math.floor(Math.random() * 0x7ffffff0) + 1) | 0;
  const vbItems = oids.map((o) => seq([encOid(o), tlv(0x05, Buffer.alloc(0))]));
  let pduContent;
  if (pduTag === 0xA5) {
    pduContent = Buffer.concat([
      encInt(reqId), encInt(0), encInt(opts.maxRep || 20), seq(vbItems),
    ]);
  } else {
    pduContent = Buffer.concat([
      encInt(reqId), encInt(0), encInt(0), seq(vbItems),
    ]);
  }
  const message = seq([
    encInt(1), // SNMPv2c
    tlv(0x04, Buffer.from(community, 'ascii')),
    tlv(pduTag, pduContent),
  ]);
  return { reqId, message };
}

function send(host, community, pduTag, oids, timeoutMs, maxRep) {
  return new Promise((resolve) => {
    let sock;
    let settled = false;
    let timer = null;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try { sock.close(); } catch (e) { /* ignore */ }
      resolve(res);
    };
    try {
      sock = dgram.createSocket('udp4');
    } catch (e) {
      resolve(null);
      return;
    }
    const { reqId, message } = buildRequest(community, pduTag, oids, { maxRep });
    timer = setTimeout(() => finish(null), timeoutMs);
    sock.on('message', (msg) => {
      const parsed = parseResponse(msg);
      if (parsed && parsed.reqId === reqId) finish(parsed);
    });
    sock.on('error', () => finish(null));
    sock.send(message, 161, host, (err) => { if (err) finish(null); });
  });
}

// GETBULK walk: أسرع بكثير من GET لكل OID
async function walk(host, community, baseOid, { timeout = 800, maxRep = 20, maxRows = 600 } = {}) {
  const rows = [];
  let cursor = baseOid;
  for (let round = 0; round < 40 && rows.length < maxRows; round++) {
    const res = await send(host, community, 0xA5, [cursor], timeout, maxRep);
    if (!res || !res.varbinds || res.varbinds.length === 0) break;
    let advanced = false;
    let stop = false;
    for (const vb of res.varbinds) {
      if (vb.tag >= 0x80) { stop = true; break; }         // endOfMibView / noSuchObject
      if (vb.oid !== baseOid && !vb.oid.startsWith(baseOid + '.')) { stop = true; break; }
      rows.push(vb);
      if (vb.oid !== cursor) { cursor = vb.oid; advanced = true; }
    }
    if (stop || !advanced) break;
  }
  return rows;
}

// ---------- table parsing ----------

function macFromBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== 6) return null;
  const mac = Array.from(buf).map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
  if (FAKE_MACS.has(mac)) return null;
  if (parseInt(mac.slice(0, 2), 16) & 1) return null; // multicast/broadcast
  return mac;
}

function ipFromValue(value) {
  if (Buffer.isBuffer(value) && value.length === 4) {
    const ip = Array.from(value).join('.');
    if (/^0\./.test(ip)) return null;
    return ip;
  }
  if (Buffer.isBuffer(value) || typeof value === 'string') {
    const s = Buffer.isBuffer(value) ? value.toString('ascii') : value;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s.trim())) return s.trim();
  }
  return null;
}

function hostnameFromValue(value, ip, mac) {
  if (!Buffer.isBuffer(value) || value.length < 1 || value.length > 64) return null;
  const s = value.toString('ascii');
  if (!s || s === ip || s === mac) return null;
  if (!/^[\x20-\x7E]+$/.test(s)) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return null;
  return s.trim() || null;
}

// يحوّل varbinds إلى صفوف: { index -> { col -> value } } ثم يستخرج ip/mac/hostname
function parseTable(baseOid, varbinds) {
  const rows = new Map();
  for (const vb of varbinds) {
    if (!Buffer.isBuffer(vb.value) && typeof vb.value !== 'number') continue;
    const suffix = vb.oid.slice(baseOid.length + 1);
    if (!suffix) continue;
    const parts = suffix.split('.');
    const col = parts[0];
    const index = parts.slice(1).join('.') || '0';
    if (!rows.has(index)) rows.set(index, {});
    rows.get(index)[col] = vb.value;
  }
  const devices = [];
  for (const cols of rows.values()) {
    let mac = null, ip = null, hostname = null;
    for (const col of Object.keys(cols)) {
      const val = cols[col];
      if (!mac) mac = macFromBuffer(val);
      if (!ip) ip = ipFromValue(val);
      if (!hostname) hostname = hostnameFromValue(val, ip, mac);
    }
    if (mac && ip) devices.push({ ip, mac, hostname });
    else if (mac) devices.push({ ip: null, mac, hostname });
  }
  return devices;
}

// ---------- public API ----------

async function probeHost(host, community, timeout) {
  const res = await send(host, community, 0xA0, [OID_SYS_DESCR], timeout);
  if (!res || !res.varbinds || !res.varbinds.length) return null;
  const vb = res.varbinds[0];
  if (vb.tag >= 0x80) return null;
  const descr = Buffer.isBuffer(vb.value) ? vb.value.toString('utf8').trim() : String(vb.value || '');
  if (!descr) return null;
  return descr.slice(0, 120);
}

/**
 * يقرأ جداول أجهزة الراوتر عبر SNMP v2c.
 * @param {string[]} hosts عناوين مرشّحة (بوابة الشبكة وأقرب عنوان .1 لكل نطاق)
 * @param {{timeout?:number}} opts
 * @returns {Promise<{devices:Array,host:string|null,community:string|null,routerInfo:string|null,error:string|null}>}
 */
async function discoverFromRouter(hosts, opts = {}) {
  const timeout = opts.timeout || 800;
  const out = { devices: [], host: null, community: null, routerInfo: null, error: null };
  const seen = new Set();
  const tries = [];
  for (const h of hosts || []) {
    if (!h || seen.has(h)) continue;
    seen.add(h);
    tries.push(h);
  }
  if (tries.length === 0) return out;

  let answered = false;
  for (const host of tries) {
    for (const community of COMMUNITIES) {
      const descr = await probeHost(host, community, timeout);
      if (!descr) continue;
      answered = true;
      out.host = host;
      out.community = community;
      out.routerInfo = descr;

      const tables = [
        { base: OID_ARP_TABLE, label: 'ARP' },
        { base: OID_MIKROTIK_DHCP, label: 'DHCP' },
        { base: OID_MIKROTIK_HOTSPOT, label: 'Hotspot' },
      ];
      const found = new Map(); // ip|mac -> device
      for (const t of tables) {
        let rows = [];
        try {
          rows = await walk(host, community, t.base, { timeout, maxRows: 600 });
        } catch (e) {
          logger.debug(`[SNMP] فشل قراءة جدول ${t.label}: ${e.message}`);
        }
        if (!rows.length) continue;
        const devs = parseTable(t.base, rows);
        if (devs.length) {
          logger.info(`[SNMP] ${t.label}: ${devs.length} صف من ${host}`);
        }
        for (const d of devs) {
          if (d.ip) {
            const key = d.ip;
            const prev = found.get(key);
            if (!prev || (!prev.mac && d.mac)) found.set(key, { ...d, source: t.label });
          } else {
            found.set(`${t.label}:${d.mac}`, d);
          }
        }
      }
      for (const d of found.values()) {
        if (!d.mac) continue;
        out.devices.push(d);
      }
      return out;
    }
  }
  if (!answered) out.error = `لا استجابة SNMP من ${tries.length} عنوان (الخدمة مغلقة أو المجتمع مختلف)`;
  return out;
}

module.exports = {
  discoverFromRouter,
  probeHost,
  walk,
  parseTable,
  // للاختبارات
  _internals: { buildRequest, parseResponse, encOid, readOid, macFromBuffer, ipFromValue, encInt, seq, tlv, parseTable },
};
