/**
 * Zero-dependency Node.js live TCP + MTProto FakeTLS (0xee) handshake prober & batch ranker.
 *
 * Performs local-only probes directly from the user's machine:
 *   1. DNS lookup timing (optional) + TCP connect RTT
 *   2. For FakeTLS (0xee) links: sends an authentic HMAC-SHA256-signed TLS 1.3 ClientHello
 *      carrying the link's SNI domain, measures exact ServerHello RTT, and cryptographically
 *      verifies the MTProto FakeTLS ServerHello HMAC when returned.
 *   3. Distinguishes:
 *      - faketls_verified: server accepted this exact 0xee secret (ServerHello HMAC verified)
 *      - tls_only:         server returned a TLS ServerHello (cover domain / wrong or expired secret / HTTPS server)
 *      - tcp_only:         TCP connected (for 0xdd padded or classic 16-byte MTProto secrets)
 *      - dead:             DNS error, refused, reset, or timeout
 */
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { performance } from 'node:perf_hooks';
import { hexToBytes, inspectProxyUrl } from './mtproto.mjs';

const PROXY_URL_RE = /(?:tg:\/\/proxy\?[^\s<>"')]+|(?:https?:\/\/)?t\.me\/proxy\?[^\s<>"')]+)/gi;

function u16(n) {
  return Buffer.from([(n >> 8) & 0xff, n & 0xff]);
}

function u24(n) {
  return Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}

function ext(type, body) {
  return Buffer.concat([u16(type), u16(body.length), body]);
}

/**
 * Build a 517-byte TLS 1.3 ClientHello record signed with MTProto FakeTLS HMAC-SHA256.
 * Spec (Telegram / mtg / telemt):
 *   digest = HMAC-SHA256(secret16, fullRecordWithZeroClientRandom)
 *   digest[28..31] ^= uint32le(unixTimestamp)
 *   put digest into ClientRandom (record bytes 11..42).
 */
export function buildFakeTlsClientHello(sni, rawSecretHex, nowSec = Math.floor(Date.now() / 1000)) {
  const secret = Buffer.from(hexToBytes(rawSecretHex));
  if (secret.length !== 16) throw new Error('rawSecretHex must be 16 bytes (32 hex chars)');

  const sniBuf = Buffer.from(String(sni || 'www.microsoft.com'), 'ascii');
  const sniEntry = Buffer.concat([Buffer.from([0x00]), u16(sniBuf.length), sniBuf]);
  const sniExt = ext(0x0000, Buffer.concat([u16(sniEntry.length), sniEntry]));

  const ecPointFormats = ext(0x000b, Buffer.from([0x01, 0x00]));
  const supportedGroups = ext(0x000a, Buffer.from([0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]));
  const sigAlgs = ext(0x000d, Buffer.from([
    0x00, 0x10,
    0x04, 0x03, 0x05, 0x03, 0x06, 0x03,
    0x08, 0x07, 0x08, 0x08, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
  ]));
  const supportedVersions = ext(0x002b, Buffer.from([0x04, 0x03, 0x04, 0x03, 0x03]));
  const pskKeyExchange = ext(0x002d, Buffer.from([0x01, 0x01]));
  const { publicKey } = crypto.generateKeyPairSync('x25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const x25519Pub = spki.subarray(spki.length - 32);
  const keyShareEntry = Buffer.concat([u16(0x001d), u16(x25519Pub.length), x25519Pub]);
  const keyShare = ext(0x0033, Buffer.concat([u16(keyShareEntry.length), keyShareEntry]));
  const sessionTicket = ext(0x0023, Buffer.alloc(0));

  const cipherSuites = Buffer.from([
    0x00, 0x10,
    0x13, 0x01, 0x13, 0x02, 0x13, 0x03,
    0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x13,
  ]);
  const sessionId = crypto.randomBytes(32);
  const baseExts = Buffer.concat([
    sniExt, ecPointFormats, supportedGroups, sigAlgs,
    supportedVersions, pskKeyExchange, keyShare, sessionTicket,
  ]);

  // Pad ClientHello record to standard 517 bytes (record payload = 512 bytes)
  const fixedHeaderLen = 2 + 32 + 1 + 32 + cipherSuites.length + 2 + 2; // version..extLen
  const handshakeNoPad = 4 + fixedHeaderLen + baseExts.length;
  const padNeeded = Math.max(0, 512 - handshakeNoPad - 4);
  const paddingExt = padNeeded > 0 ? ext(0x0015, Buffer.alloc(padNeeded)) : Buffer.alloc(0);
  const allExts = Buffer.concat([baseExts, paddingExt]);

  const clientRandomZero = Buffer.alloc(32);
  const chBody = Buffer.concat([
    Buffer.from([0x03, 0x03]), // legacy_version TLS 1.2
    clientRandomZero,
    Buffer.from([sessionId.length]),
    sessionId,
    cipherSuites,
    Buffer.from([0x01, 0x00]), // compression methods: null
    u16(allExts.length),
    allExts,
  ]);
  const handshake = Buffer.concat([Buffer.from([0x01]), u24(chBody.length), chBody]);
  const record = Buffer.concat([Buffer.from([0x16, 0x03, 0x01]), u16(handshake.length), handshake]);

  // Compute MTProto FakeTLS ClientRandom = HMAC-SHA256(secret, record_with_zero_random) with ts XOR at [28..31]
  const digest = crypto.createHmac('sha256', secret).update(record).digest();
  const ts = (nowSec >>> 0);
  digest[28] ^= ts & 0xff;
  digest[29] ^= (ts >>> 8) & 0xff;
  digest[30] ^= (ts >>> 16) & 0xff;
  digest[31] ^= (ts >>> 24) & 0xff;
  digest.copy(record, 11);

  return { record, clientRandom: Buffer.from(digest) };
}

/**
 * Parse TLS records from a server response buffer and verify MTProto FakeTLS ServerHello HMAC.
 * FakeTLS ServerHello format (Telegram / mtg / telemt):
 *   Record 1: 0x16 0x03 0x03 <len> (ServerHello, bytes 11..42 = serverRandom)
 *   Record 2: 0x14 0x03 0x03 0x00 0x01 0x01 (ChangeCipherSpec)
 *   Record 3: 0x17 0x03 0x03 <len> <payload> (ApplicationData)
 *   Verification: HMAC-SHA256(secret, clientRandom || (all 3 records with serverRandom zeroed)) == serverRandom
 */
export function inspectTlsServerResponse(buf, rawSecretHex, clientRandom) {
  if (!buf || buf.length < 5) {
    return { tlsOk: false, faketlsVerified: false, records: 0, complete: false };
  }
  if (buf[0] !== 0x16 || buf[1] !== 0x03) {
    return { tlsOk: false, faketlsVerified: false, records: 0, complete: true, alert: buf[0] === 0x15 };
  }

  let offset = 0;
  const records = [];
  while (offset + 5 <= buf.length) {
    const contentType = buf[offset];
    const major = buf[offset + 1];
    const len = (buf[offset + 3] << 8) | buf[offset + 4];
    if (major !== 0x03 || offset + 5 + len > buf.length) break;
    records.push({ type: contentType, start: offset, end: offset + 5 + len, len });
    offset += 5 + len;
    if (records.length >= 3) break;
  }

  if (records.length === 0) {
    return { tlsOk: false, faketlsVerified: false, records: 0, complete: false };
  }

  const first = records[0];
  const isServerHello = first.type === 0x16 && first.len >= 38 && buf[5] === 0x02;
  if (!isServerHello) {
    return { tlsOk: false, faketlsVerified: false, records: records.length, complete: true };
  }

  let faketlsVerified = false;
  let complete = false;
  if (records.length >= 3 && records[1].type === 0x14 && records[2].type === 0x17 && rawSecretHex && clientRandom) {
    complete = true;
    const totalEnd = records[2].end;
    const slice = Buffer.from(buf.subarray(0, totalEnd));
    const serverRandom = Buffer.from(slice.subarray(11, 43));
    slice.fill(0, 11, 43);
    const secret = Buffer.from(hexToBytes(rawSecretHex));
    const expected = crypto.createHmac('sha256', secret).update(clientRandom).update(slice).digest();
    faketlsVerified = crypto.timingSafeEqual(serverRandom, expected);
  } else if (records.length >= 2 && records[1].type !== 0x14) {
    // Standard TLS 1.2 cover site (Certificate record 0x16 follows ServerHello)
    complete = true;
  }

  return { tlsOk: true, faketlsVerified, records: records.length, complete };
}

export function extractProxyLinks(text) {
  const seen = new Set();
  const out = [];
  for (const m of String(text || '').matchAll(PROXY_URL_RE)) {
    const clean = m[0].replace(/[.,;:!?]+$/, '');
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

export async function probeProxy(rawUrl, { timeoutMs = 4000, localAddress = undefined } = {}) {
  const parsed = inspectProxyUrl(rawUrl);
  if (!parsed.ok) {
    return {
      ok: false,
      status: 'invalid',
      error: parsed.error || 'invalid_url',
      input: rawUrl,
    };
  }

  const base = {
    input: rawUrl,
    server: parsed.server,
    port: parsed.port,
    mode: parsed.mode,
    sni: parsed.sni,
    webUrl: parsed.webUrl,
    tgUrl: parsed.tgUrl,
  };

  let resolvedIp = parsed.server;
  let dnsMs = 0;
  if (!net.isIP(parsed.server)) {
    const tDns = performance.now();
    try {
      const lookup = await Promise.race([
        dns.lookup(parsed.server, { family: 0 }),
        new Promise((_, rej) => setTimeout(() => rej(new Error('DNS_TIMEOUT')), timeoutMs)),
      ]);
      resolvedIp = lookup.address;
      dnsMs = Math.round(performance.now() - tDns);
    } catch (err) {
      return { ...base, ok: false, status: 'dead', error: err.code || err.message || 'dns_error', dnsMs: Math.round(performance.now() - tDns) };
    }
  }

  return new Promise((resolve) => {
    const started = performance.now();
    let tcpMs = null;
    let settled = false;
    let chunks = [];
    let totalBytes = 0;
    let clientRandom = null;

    const sock = net.createConnection({
      host: resolvedIp,
      port: parsed.port,
      localAddress,
      noDelay: true,
    });

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      resolve({ ...base, ip: resolvedIp, dnsMs, ...result });
    };

    const timer = setTimeout(() => {
      if (tcpMs !== null && chunks.length > 0) {
        const buf = Buffer.concat(chunks);
        const check = inspectTlsServerResponse(buf, parsed.rawSecretHex, clientRandom);
        if (check.tlsOk) {
          return finish({
            ok: true,
            status: check.faketlsVerified ? 'faketls_verified' : 'tls_only',
            tcpMs,
            tlsMs: Math.round(performance.now() - started),
          });
        }
      }
      finish({ ok: false, status: 'dead', error: tcpMs === null ? 'connect_timeout' : 'tls_timeout', tcpMs });
    }, timeoutMs);

    sock.on('error', (err) => {
      finish({ ok: false, status: 'dead', error: err.code || err.message || 'socket_error', tcpMs });
    });

    sock.on('connect', () => {
      tcpMs = Math.round(performance.now() - started);
      if (parsed.mode !== 'faketls') {
        return finish({ ok: true, status: 'tcp_only', tcpMs, tlsMs: null });
      }
      const ch = buildFakeTlsClientHello(parsed.sni || 'www.microsoft.com', parsed.rawSecretHex);
      clientRandom = ch.clientRandom;
      sock.write(ch.record);
    });

    sock.on('data', (chunk) => {
      chunks.push(chunk);
      totalBytes += chunk.length;
      const buf = Buffer.concat(chunks);
      const check = inspectTlsServerResponse(buf, parsed.rawSecretHex, clientRandom);
      if (check.faketlsVerified) {
        return finish({ ok: true, status: 'faketls_verified', tcpMs, tlsMs: Math.round(performance.now() - started) });
      }
      if (check.complete || totalBytes >= 16384) {
        if (check.tlsOk) {
          return finish({ ok: true, status: 'tls_only', tcpMs, tlsMs: Math.round(performance.now() - started) });
        }
        return finish({ ok: false, status: 'dead', error: check.alert ? 'tls_alert' : 'non_tls_response', tcpMs });
      }
    });

    sock.on('end', () => {
      if (settled) return;
      if (chunks.length > 0) {
        const buf = Buffer.concat(chunks);
        const check = inspectTlsServerResponse(buf, parsed.rawSecretHex, clientRandom);
        if (check.tlsOk) {
          return finish({
            ok: true,
            status: check.faketlsVerified ? 'faketls_verified' : 'tls_only',
            tcpMs,
            tlsMs: Math.round(performance.now() - started),
          });
        }
      }
      finish({ ok: false, status: 'dead', error: 'closed_early', tcpMs });
    });
  });
}

const STATUS_RANK = { faketls_verified: 0, tls_only: 1, tcp_only: 2, dead: 3, invalid: 4 };

export async function probeBatch(urls, { concurrency = 8, timeoutMs = 4000, sort = true, localAddress = undefined } = {}) {
  const unique = Array.from(new Set(urls.map((u) => String(u).trim()).filter(Boolean)));
  const results = new Array(unique.length);
  let cursor = 0;

  async function worker() {
    while (cursor < unique.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await probeProxy(unique[idx], { timeoutMs, localAddress });
    }
  }

  const workers = Array.from({ length: Math.min(Math.max(1, concurrency), unique.length || 1) }, worker);
  await Promise.all(workers);

  if (sort) {
    results.sort((a, b) => {
      const ra = STATUS_RANK[a.status] ?? 9;
      const rb = STATUS_RANK[b.status] ?? 9;
      if (ra !== rb) return ra - rb;
      const la = a.tlsMs ?? a.tcpMs ?? 1e9;
      const lb = b.tlsMs ?? b.tcpMs ?? 1e9;
      return la - lb;
    });
  }
  return results;
}
