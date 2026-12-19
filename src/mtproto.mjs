/**
 * Zero-dependency Telegram MTProto FakeTLS (0xee + SNI) secret parser & generator.
 * Works in browsers (Web Crypto API) and Node.js 18+.
 */

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    out[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function base64UrlToBytes(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_\-+/=]+$/.test(str)) return null;
  try {
    let b64 = str.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(b64, 'base64'));
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function bytesToBase64Url(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function inspectSecret(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return { ok: false, error: 'empty_secret', message: 'Secret is empty' };
  if (/\s/.test(s)) return { ok: false, error: 'whitespace', message: 'Secret contains whitespace' };

  let bytes = hexToBytes(s);
  let encoding = 'hex';
  if (!bytes && s.length >= 22) {
    bytes = base64UrlToBytes(s);
    encoding = 'base64url';
  }
  if (!bytes) {
    return { ok: false, error: 'invalid_encoding', message: 'Secret must be valid hex or base64url' };
  }

  if (bytes.length >= 18 && bytes[0] === 0xee) {
    const sniBytes = bytes.slice(17);
    const ascii = Array.from(sniBytes).every((b) => b >= 32 && b <= 126);
    const sni = ascii ? Array.from(sniBytes, (b) => String.fromCharCode(b)).join('') : '';
    return {
      ok: true,
      mode: 'faketls',
      prefix: 'ee',
      encoding,
      rawSecretHex: bytesToHex(bytes.slice(1, 17)),
      sni,
    };
  }
  if (bytes.length === 17 && bytes[0] === 0xdd) {
    return {
      ok: true,
      mode: 'padded',
      prefix: 'dd',
      encoding,
      rawSecretHex: bytesToHex(bytes.slice(1, 17)),
      sni: null,
    };
  }
  if (bytes.length === 16) {
    return {
      ok: true,
      mode: 'classic',
      prefix: '',
      encoding,
      rawSecretHex: bytesToHex(bytes),
      sni: null,
    };
  }
  return {
    ok: false,
    error: 'invalid_length',
    message: `Unexpected secret byte length: ${bytes.length}`,
  };
}

export function inspectProxyUrl(rawUrl) {
  const s = String(rawUrl ?? '').trim();
  if (!s) return { ok: false, error: 'empty_url' };
  if (/socks/i.test(s) && !/proxy/i.test(s)) {
    return { ok: false, error: 'socks_url', message: 'SOCKS5 link, not MTProto proxy' };
  }
  const qi = s.indexOf('?');
  const params = new URLSearchParams(qi >= 0 ? s.slice(qi + 1) : s);
  const server = (params.get('server') || '').trim();
  const portRaw = (params.get('port') || '').trim();
  const secret = (params.get('secret') || '').trim();
  const port = Number.parseInt(portRaw, 10);
  if (!server) return { ok: false, error: 'missing_server' };
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, error: 'invalid_port' };
  const sec = inspectSecret(secret);
  if (!sec.ok) return { ok: false, server, port, ...sec };
  const q = `server=${encodeURIComponent(server)}&port=${encodeURIComponent(String(port))}&secret=${encodeURIComponent(secret)}`;
  return {
    ok: true,
    server,
    port,
    ...sec,
    tgUrl: `tg://proxy?${q}`,
    webUrl: `https://t.me/proxy?${q}`,
  };
}

export function generateFakeTlsSecret(sniDomain = 'www.microsoft.com', rawSecretBytes = null) {
  const sni = String(sniDomain).trim().replace(/^https?:\/\//i, '').split('/')[0];
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(sni)) {
    throw new Error(`Invalid SNI domain: ${sniDomain}`);
  }
  let secret;
  if (rawSecretBytes) {
    if (rawSecretBytes.length !== 16) throw new Error('rawSecretBytes must be 16 bytes');
    secret = new Uint8Array(rawSecretBytes);
  } else {
    secret = new Uint8Array(16);
    globalThis.crypto.getRandomValues(secret);
  }
  const sniBytes = Uint8Array.from(sni, (ch) => ch.charCodeAt(0) & 0x7f);
  const full = new Uint8Array(1 + 16 + sniBytes.length);
  full[0] = 0xee;
  full.set(secret, 1);
  full.set(sniBytes, 17);
  return {
    sni,
    rawSecretHex: bytesToHex(secret),
    hex: bytesToHex(full),
    base64url: bytesToBase64Url(full),
  };
}
