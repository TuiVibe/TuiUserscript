// ==UserScript==
// @name         Cloudflare ZeroTrust MASQUE Config
// @namespace    siritami
// @version      1.0.0
// @description  Extracts the ZeroTrust team JWT from Cloudflare Access /warp, enrolls a MASQUE P-256 device key
// @run-at       document-idle
// @grant        GM_xmlhttpRequest
// @connect      api.cloudflareclient.com
// @noframes
// @license      GPL-3.0
// @downloadURL  https://raw.githubusercontent.com/TuiVibe/TuiUserscript/refs/heads/main/cf-zerotrust-config.user.js
// @updateURL    https://raw.githubusercontent.com/TuiVibe/TuiUserscript/refs/heads/main/cf-zerotrust-config.user.js
// ==/UserScript==

(function () {
  'use strict';

  const API_url = 'https://api.cloudflareclient.com/v0a4471/reg';
  const CF_CLIENT_VERSION = 'a-6.35-4471';

  // ---------- ASN.1 / DER helpers ----------

  function concat(...parts) {
    const total = parts.reduce((s, p) => s + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }
  function encLen(n) {
    if (n < 0x80) return Uint8Array.of(n);
    const bytes = [];
    while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
    return Uint8Array.of(0x80 | bytes.length, ...bytes);
  }
  function tlv(tag, content) {
    return concat(Uint8Array.of(tag), encLen(content.length), content);
  }
  const seq = (...args) => tlv(0x30, concat(...args));
  function int(v) {
    let b;
    if (v instanceof Uint8Array || Array.isArray(v)) {
      b = Uint8Array.from(v);
      if (!b.length) b = Uint8Array.of(0);
    } else {
      const a = [];
      let n = v;
      while (n > 0) { a.unshift(n & 0xff); n >>= 8; }
      b = Uint8Array.from(a.length ? a : [0]);
    }
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.slice(i);
    if (b[0] & 0x80) b = concat(Uint8Array.of(0), b);
    return tlv(0x02, b);
  }
  function oid(str) {
    const p = str.split('.').map(Number);
    const arr = [p[0] * 40 + p[1]];
    for (let i = 2; i < p.length; i++) {
      let v = p[i];
      const chunks = [v & 0x7f];
      v >>= 7;
      while (v > 0) { chunks.unshift(0x80 | (v & 0x7f)); v >>= 7; }
      arr.push(...chunks);
    }
    return tlv(0x06, Uint8Array.from(arr));
  }
  function bitString(bytes) {
    return tlv(0x03, concat(Uint8Array.of(0), bytes));
  }
  function asn1Time(d) {
    const pad = (n, w = 2) => String(Math.abs(n)).padStart(w, '0');
    const y = d.getUTCFullYear();
    const base = `${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
    const s = y >= 2050 ? `${pad(y, 4)}${base}` : `${pad(y % 100)}${base}`;
    return tlv(y >= 2050 ? 0x18 : 0x17, new TextEncoder().encode(s));
  }
  function readDer(u8, off) {
    if (off >= u8.length) throw new Error('truncated DER');
    const tag = u8[off++];
    let len = u8[off++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4) throw new Error('bad DER length');
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | u8[off++];
    }
    return { tag, contentStart: off, contentEnd: off + len, end: off + len };
  }
  // usque expects SEC1 EC private key DER with curve OID + public key. WebCrypto's
  // PKCS#8 inner key omits the [0] curve parameters, so rebuild a full SEC1 key.
  function buildSec1PrivateKey(pkcs8, spki) {
    const outer = readDer(pkcs8, 0);
    if (outer.tag !== 0x30) throw new Error('bad PKCS#8');
    let off = outer.contentStart;
    off = readDer(pkcs8, off).end; // version
    off = readDer(pkcs8, off).end; // algorithmIdentifier
    const octet = readDer(pkcs8, off);
    if (octet.tag !== 0x04) throw new Error('bad PKCS#8 private key');

    const inner = readDer(pkcs8, octet.contentStart);
    if (inner.tag !== 0x30) throw new Error('bad SEC1 key');
    let noff = inner.contentStart;
    noff = readDer(pkcs8, noff).end; // version
    const priv = readDer(pkcs8, noff);
    if (priv.tag !== 0x04) throw new Error('bad SEC1 private key');
    const privBytes = pkcs8.slice(priv.contentStart, priv.contentEnd);

    const spkiSeq = readDer(spki, 0);
    if (spkiSeq.tag !== 0x30) throw new Error('bad SPKI');
    const algEnd = readDer(spki, spkiSeq.contentStart).end;
    const pubBit = readDer(spki, algEnd);
    if (pubBit.tag !== 0x03) throw new Error('bad SPKI public key');
    const pubBytes = spki.slice(pubBit.contentStart + 1, pubBit.contentEnd);

    return seq(
      int(1),
      tlv(0x04, privBytes),
      tlv(0xa0, oid('1.2.840.10045.3.1.7')),
      tlv(0xa1, bitString(pubBytes)),
    );
  }

  // ---------- Encoding helpers ----------

  function toB64(buf) {
    let bin = '';
    const u8 = new Uint8Array(buf);
    for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    return btoa(bin);
  }
  function fromB64(str) {
    const bin = atob(str.replace(/\s+/g, ''));
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  }
  function toPem(label, der) {
    const b64 = toB64(der).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
  }
  function pemToDer(pem) {
    return fromB64(pem.replace(/-----[^-]+-----/g, ''));
  }
  function randomHex(bytes) {
    const u8 = new Uint8Array(bytes);
    crypto.getRandomValues(u8);
    return Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
  }
  function cfTime(d = new Date()) {
    const pad = (n, w = 2) => String(Math.abs(n)).padStart(w, '0');
    const offMin = d.getTimezoneOffset();
    const sign = offMin <= 0 ? '+' : '-';
    const abs = Math.abs(offMin);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
      `T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}` +
      `${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
  }

  // ---------- Crypto: P-256 keypair + self-signed X.509 cert ----------

  async function generateP256Identity() {
    const subtle = crypto.subtle;
    const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
    const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));

    const ecdsaSha256 = seq(oid('1.2.840.10045.4.3.2'));
    const now = Date.now();
    const tbs = seq(
      tlv(0xa0, int(2)), // version v3
      int(1), // serialNumber
      ecdsaSha256,
      seq(), // empty issuer
      seq(
        asn1Time(new Date(now - 60 * 1000)),
        asn1Time(new Date(now + 10 * 365 * 24 * 3600 * 1000)),
      ),
      seq(), // empty subject
      spki,
    );
    const sigRaw = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, tbs));
    const sigDer = seq(int(sigRaw.slice(0, 32)), int(sigRaw.slice(32, 64)));
    const cert = seq(tbs, ecdsaSha256, bitString(sigDer));

    return {
      privateKeyPem: toPem('PRIVATE KEY', pkcs8),
      privateKeySec1B64: toB64(buildSec1PrivateKey(pkcs8, spki)),
      certificatePem: toPem('CERTIFICATE', cert),
      spkiDer: spki,
      spkiB64: toB64(spki),
    };
  }

  async function spkiSha256Pin(publicKeyPem) {
    const der = pemToDer(publicKeyPem);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', der));
    return toB64(digest);
  }

  function normalizePem(text) {
    const trimmed = String(text || '').trim();
    if (trimmed.startsWith('-----BEGIN')) return trimmed.endsWith('\n') ? trimmed : trimmed + '\n';
    return toPem('PUBLIC KEY', fromB64(trimmed));
  }

  // ---------- Cloudflare API (GM_xmlhttpRequest bypasses CORS) ----------

  function gmRequest(opts) {
    return new Promise((resolve, reject) => {
      GM_xmlhttpRequest({
        method: opts.method,
        url: opts.url,
        headers: opts.headers,
        data: opts.data,
        timeout: 30000,
        onload: resolve,
        onerror: () => reject(new Error('network error contacting api.cloudflareclient.com')),
        ontimeout: () => reject(new Error('request timed out')),
      });
    });
  }

  function parseApiResponse(res, what) {
    let json;
    try { json = JSON.parse(res.responseText); } catch (_) {
      throw new Error(`${what} failed (HTTP ${res.status}): ${res.responseText.slice(0, 300)}`);
    }
    if (res.status < 200 || res.status >= 300 || json === null || typeof json !== 'object' || json.success === false) {
      const errs = json && json.errors;
      let msg;
      if (Array.isArray(errs)) {
        msg = errs.map(e => (e && typeof e === 'object') ? (e.message || JSON.stringify(e)) : String(e)).join('; ');
      } else if (errs) {
        msg = String(errs);
      } else {
        msg = String(res.responseText).slice(0, 300);
      }
      throw new Error(`${what} failed (HTTP ${res.status}): ${msg}`);
    }
    return Object.prototype.hasOwnProperty.call(json, 'result') ? json.result : json;
  }

  async function registerAccount(jwt) {
    const headers = {
      'Content-Type': 'application/json; charset=UTF-8',
      'CF-Client-Version': CF_CLIENT_VERSION,
      'CF-Access-Jwt-Assertion': jwt,
    };
    const body = {
      key: toB64(crypto.getRandomValues(new Uint8Array(32))),
      install_id: '',
      fcm_token: '',
      tos: cfTime(),
      model: 'PC',
      serial_number: randomHex(8),
      os_version: '',
      key_type: 'curve25519',
      tunnel_type: 'wireguard',
      locale: 'en_US',
    };
    const res = await gmRequest({ method: 'POST', url: API_url, headers, data: JSON.stringify(body) });
    return parseApiResponse(res, 'Registration');
  }

  async function enrollMasqueKey(account, spkiB64, deviceName) {
    const headers = {
      'Content-Type': 'application/json; charset=UTF-8',
      'CF-Client-Version': CF_CLIENT_VERSION,
      'Authorization': `Bearer ${account.token}`,
    };
    const body = { key: spkiB64, key_type: 'secp256r1', tunnel_type: 'masque' };
    if (deviceName) body.name = deviceName;
    const res = await gmRequest({
      method: 'PATCH',
      url: `${API_url}/${encodeURIComponent(account.id)}`,
      headers,
      data: JSON.stringify(body),
    });
    return parseApiResponse(res, 'Key enrollment');
  }

  // ---------- sing-box config builders ----------

  function buildEndpoint(identity, accountData) {
    const peer = accountData.config.peers[0];
    const endpointPubKey = normalizePem(peer.public_key);

    let server = (peer.endpoint && peer.endpoint.v4 ? peer.endpoint.v4 : '').replace(/:0$/, '');
    if (!server && peer.endpoint && peer.endpoint.host) {
      server = peer.endpoint.host.replace(/:443$/, '');
    }
    if (!server) server = '162.159.197.2';

    const addresses = [];
    const v4 = accountData.config.interface.addresses.v4;
    const v6 = accountData.config.interface.addresses.v6;
    if (v4) addresses.push(`${v4.split('/')[0]}/32`);
    if (v6) addresses.push(`${v6.split('/')[0]}/128`);

    return spkiSha256Pin(endpointPubKey).then(pin => ({
      type: 'masque-client',
      tag: 'masque',
      server,
      server_port: 443,
      protocol: 'cf-connect-ip',
      path: '/',
      headers: { Host: 'cloudflareaccess.com' },
      version: 3,
      disable_version_fallback: true,
      mtu: 1280,
      address: addresses,
      keep_alive_period: '30s',
      initial_packet_size: 1350,
      tls: {
        enabled: true,
        server_name: 'zt-masque.cloudflareclient.com',
        certificate_public_key_sha256: [pin],
        client_certificate: [identity.certificatePem],
        client_key: [identity.privateKeyPem],
      },
    }));
  }

  function buildDesktopConfig(endpoint) {
    return {
      log: { level: 'info', timestamp: true },
      dns: {
        servers: [
          { type: 'udp', tag: 'dns-remote', server: '9.9.9.9', detour: 'masque' },
          { type: 'local', tag: 'dns-local' },
        ],
        final: 'dns-remote',
      },
      endpoints: [endpoint],
      inbounds: [
        { type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 1080 },
      ],
      outbounds: [{ type: 'direct', tag: 'direct' }],
      route: {
        rules: [
          { inbound: ['mixed-in'], outbound: 'masque' },
          { inbound: ['masque'], outbound: 'direct' },
        ],
        final: 'masque',
        default_domain_resolver: 'dns-local',
      },
    };
  }

  function buildAndroidConfig(endpoint) {
    return {
      log: { disabled: true },
      dns: {
        servers: [{ type: 'local', tag: 'dns-local' }],
        final: 'dns-local',
      },
      endpoints: [endpoint],
      inbounds: [
        {
          type: 'tun',
          tag: 'tun-in',
          address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
          auto_route: true,
          strict_route: true,
          mtu: 1280,
          dns_mode: 'hijack',
        },
      ],
      outbounds: [{ type: 'direct', tag: 'direct' }],
      route: {
        rules: [
          { inbound: ['tun-in'], outbound: 'masque' },
          { inbound: ['masque'], outbound: 'direct' },
        ],
        final: 'masque',
        default_domain_resolver: 'dns-local',
        auto_detect_interface: true,
      },
    };
  }

  function parseEndpointAddr(value) {
    let s = String(value || '').trim();
    if (!s) return '';
    if (s.startsWith('[')) {
      const close = s.indexOf(']');
      if (close > 0) s = s.slice(1, close);
    } else {
      const i = s.lastIndexOf(':');
      if (i > 0 && s.indexOf(':') === i) s = s.slice(0, i); // strip :port on IPv4
    }
    return s;
  }

  function buildUsqueConfig(identity, account, accountData) {
    const peer = accountData.config.peers[0] || {};
    const ep = peer.endpoint || {};
    let endpointV4 = parseEndpointAddr(ep.v4);
    if (!endpointV4 && ep.host) endpointV4 = parseEndpointAddr(ep.host);
    if (!endpointV4) endpointV4 = '162.159.197.2';
    return {
      private_key: identity.privateKeySec1B64,
      endpoint_v4: endpointV4,
      endpoint_v6: parseEndpointAddr(ep.v6),
      endpoint_h2_v4: '162.159.198.2',
      endpoint_h2_v6: '',
      endpoint_pub_key: peer.public_key ? normalizePem(peer.public_key) : '',
      id: accountData.id || account.id,
      access_token: account.token,
      ipv4: accountData.config.interface.addresses.v4,
      ipv6: accountData.config.interface.addresses.v6,
    };
  }

  // ---------- JWT extraction from /warp page ----------

  function extractJwt() {
    const meta = document.querySelector("meta[http-equiv='refresh']");
    if (!meta) return '';
    const content = meta.getAttribute('content') || '';
    const idx = content.toLowerCase().indexOf('token=');
    if (idx < 0) return '';
    let token = content.slice(idx + 6).split('&')[0];
    try { token = decodeURIComponent(token); } catch (_) {}
    return token.trim();
  }

  // ---------- UI ----------

  const style = document.createElement('style');
  style.textContent = `
    #sb-masque-btn{position:fixed;right:16px;bottom:16px;z-index:2147483646;background:#f6821f;color:#fff;
      border:none;border-radius:8px;padding:10px 14px;font:600 13px/1.2 system-ui,sans-serif;cursor:pointer;
      box-shadow:0 4px 14px rgba(0,0,0,.35)}
    #sb-masque-panel{position:fixed;right:16px;bottom:64px;z-index:2147483647;width:440px;max-width:calc(100vw - 32px);
      max-height:80vh;overflow:auto;background:#17191d;color:#e8eaed;border:1px solid #33363d;border-radius:12px;
      padding:14px;font:13px/1.45 system-ui,sans-serif;box-shadow:0 12px 40px rgba(0,0,0,.5)}
    #sb-masque-panel.sb-hidden{display:none}
    #sb-masque-panel h3{margin:0 0 8px;font-size:14px;text-align:center}
    #sb-masque-panel .sb-field{text-align:left}
    #sb-masque-panel label{display:block;margin:8px 0 4px;color:#a8adb7;font-size:12px;text-align:left}
    #sb-masque-panel input,#sb-masque-panel textarea{width:100%;box-sizing:border-box;background:#0f1114;color:#e8eaed;
      border:1px solid #3a3f47;border-radius:6px;padding:6px 8px;font:12px/1.4 ui-monospace,Consolas,monospace}
    #sb-masque-panel .sb-select{position:relative}
    #sb-masque-panel .sb-select-btn{width:100%;box-sizing:border-box;display:flex;align-items:center;justify-content:space-between;gap:8px;
      background:#0f1114;color:#e8eaed;border:1px solid #3a3f47;border-radius:6px;padding:6px 8px;
      font:12px/1.4 ui-monospace,Consolas,monospace;text-align:left;cursor:pointer}
    #sb-masque-panel .sb-select-btn::after{content:'';width:6px;height:6px;flex:none;margin-top:-3px;
      border-right:2px solid #a8adb7;border-bottom:2px solid #a8adb7;transform:rotate(45deg)}
    #sb-masque-panel .sb-select.sb-open .sb-select-btn{border-color:#2f6fed}
    #sb-masque-panel .sb-select.sb-open .sb-select-btn::after{margin-top:2px;transform:rotate(225deg)}
    #sb-masque-panel .sb-select-list{display:none;position:absolute;left:0;right:0;top:calc(100% + 4px);z-index:10;
      background:#17191d;border:1px solid #3a3f47;border-radius:6px;padding:4px;box-shadow:0 8px 24px rgba(0,0,0,.5)}
    #sb-masque-panel .sb-select.sb-open .sb-select-list{display:block}
    #sb-masque-panel .sb-select-option{padding:6px 8px;border-radius:4px;cursor:pointer;
      font:12px/1.4 ui-monospace,Consolas,monospace;color:#e8eaed;text-align:left}
    #sb-masque-panel .sb-select-option.sb-selected{background:#252a33;color:#fff}
    #sb-masque-panel .sb-select-option:hover,#sb-masque-panel .sb-select-option.sb-selected:hover{background:#2f6fed;color:#fff}
    #sb-masque-panel textarea{resize:vertical}
    .sb-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;justify-content:flex-start}
    .sb-actions button{background:#2f6fed;color:#fff;border:none;border-radius:6px;padding:7px 11px;
      font:600 12px system-ui,sans-serif;cursor:pointer}
    .sb-actions button.sb-secondary{background:#3a3f47}
    .sb-actions button:disabled{opacity:.5;cursor:default}
    #sb-masque-log{margin-top:10px;max-height:140px;overflow:auto;background:#0f1114;border:1px solid #2b2f36;
      border-radius:6px;padding:6px 8px;font:11.5px/1.4 ui-monospace,Consolas,monospace;white-space:pre-wrap;color:#c8cdd6;text-align:left}
    #sb-masque-log .sb-err{color:#ff6b6b}
    #sb-masque-log .sb-ok{color:#5cd68d}
    #sb-masque-panel .sb-warn{margin-top:8px;color:#f6821f;font-size:11.5px;text-align:center}
  `;
  document.head.appendChild(style);

  const btn = document.createElement('button');
  btn.id = 'sb-masque-btn';
  btn.textContent = 'sing-box config';
  document.body.appendChild(btn);

  const panel = document.createElement('div');
  panel.id = 'sb-masque-panel';
  panel.className = 'sb-hidden';
  panel.innerHTML = `
    <h3>Cloudflare ZeroTrust &rarr; sing-box MASQUE</h3>
    <div class="sb-field">
      <label id="sb-mode-label">sing-box mode</label>
      <div class="sb-select" id="sb-mode">
        <button type="button" class="sb-select-btn" id="sb-mode-btn" aria-haspopup="listbox" aria-expanded="false" aria-labelledby="sb-mode-label sb-mode-value"><span id="sb-mode-value">Proxy (desktop, 127.0.0.1:1080)</span></button>
        <div class="sb-select-list" role="listbox" aria-labelledby="sb-mode-label">
          <div class="sb-select-option sb-selected" role="option" data-value="proxy" aria-selected="true">Proxy (desktop, 127.0.0.1:1080)</div>
          <div class="sb-select-option" role="option" data-value="vpn" aria-selected="false">VPN (TUN, Android/desktop)</div>
        </div>
      </div>
    </div>
    <div class="sb-field">
      <label for="sb-name">Device name (optional)</label>
      <input id="sb-name" type="text" placeholder="e.g. my-laptop">
    </div>
    <div class="sb-actions">
      <button id="sb-run">Register &amp; Generate</button>
      <button id="sb-copy-singbox" class="sb-secondary" disabled>Copy config for SingBox</button>
      <button id="sb-copy-usque" class="sb-secondary" disabled>Copy config for Usque</button>
    </div>
    <div id="sb-masque-log"></div>
    <div class="sb-warn">Configs contain your private key. Keep them local. Each run enrolls a new device in ZeroTrust.</div>
  `;
  document.body.appendChild(panel);

  const $ = id => panel.querySelector(id);
  const modeSelect = $('#sb-mode');
  const modeBtn = $('#sb-mode-btn');
  const modeValueEl = $('#sb-mode-value');
  const modeOptions = [...modeSelect.querySelectorAll('.sb-select-option')];
  const nameInput = $('#sb-name');
  const logEl = $('#sb-masque-log');
  const runBtn = $('#sb-run');

  let modeValue = 'proxy';
  let desktopText = '';
  let androidText = '';
  let usqueText = '';

  function setMode(value) {
    const opt = modeOptions.find(o => o.dataset.value === value) || modeOptions[0];
    modeValue = opt.dataset.value;
    modeValueEl.textContent = opt.textContent;
    for (const o of modeOptions) {
      const on = o === opt;
      o.classList.toggle('sb-selected', on);
      o.setAttribute('aria-selected', String(on));
    }
  }

  function closeMode() {
    modeSelect.classList.remove('sb-open');
    modeBtn.setAttribute('aria-expanded', 'false');
  }

  modeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const open = modeSelect.classList.toggle('sb-open');
    modeBtn.setAttribute('aria-expanded', String(open));
  });

  for (const opt of modeOptions) {
    opt.addEventListener('click', (e) => {
      e.stopPropagation();
      setMode(opt.dataset.value);
      closeMode();
    });
  }

  document.addEventListener('click', (e) => {
    if (!modeSelect.contains(e.target)) closeMode();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeMode();
  });

  function log(msg, cls) {
    const line = document.createElement('div');
    if (cls) line.className = cls;
    line.textContent = msg;
    logEl.appendChild(line);
    logEl.scrollTop = logEl.scrollHeight;
  }

  async function copy(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      log(`Copied ${label}`, 'sb-ok');
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      log(`Copied ${label}`, 'sb-ok');
    }
  }

  btn.addEventListener('click', () => {
    panel.classList.toggle('sb-hidden');
  });

  runBtn.addEventListener('click', async () => {
    const jwt = extractJwt().trim();
    if (!jwt) {
      log('No JWT found. Open /warp and complete Cloudflare Access login first.', 'sb-err');
      return;
    }
    runBtn.disabled = true;
    logEl.textContent = '';
    try {
      log('1/4 Generating P-256 device key and self-signed certificate...');
      const identity = await generateP256Identity();
      log('2/4 Registering ZeroTrust device...');
      const account = await registerAccount(jwt);
      log(`Device registered: ${account.id}`, 'sb-ok');

      log('3/4 Enrolling MASQUE key...');
      const updated = await enrollMasqueKey(account, identity.spkiB64, nameInput.value.trim());
      const peer = updated.config.peers[0];
      log(`Assigned ${updated.config.interface.addresses.v4} / ${updated.config.interface.addresses.v6}`, 'sb-ok');

      log('4/4 Building sing-box and usque configs...');
      const endpoint = await buildEndpoint(identity, updated);
      desktopText = JSON.stringify(buildDesktopConfig(endpoint), null, 2) + '\n';
      androidText = JSON.stringify(buildAndroidConfig(endpoint), null, 2) + '\n';
      usqueText = JSON.stringify(buildUsqueConfig(identity, account, updated), null, 2) + '\n';
      log(`Endpoint ${endpoint.server}, pin ${endpoint.tls.certificate_public_key_sha256[0]}`, 'sb-ok');
      log('Done. Use Copy buttons.', 'sb-ok');

      $('#sb-copy-singbox').disabled = false;
      $('#sb-copy-usque').disabled = false;
    } catch (err) {
      log(String(err && err.message ? err.message : err), 'sb-err');
    } finally {
      runBtn.disabled = false;
    }
  });

  $('#sb-copy-singbox').addEventListener('click', () => {
    if (modeValue === 'vpn') copy(androidText, 'SingBox VPN (TUN) config');
    else copy(desktopText, 'SingBox Proxy config');
  });
  $('#sb-copy-usque').addEventListener('click', () => copy(usqueText, 'Usque config'));
})();
