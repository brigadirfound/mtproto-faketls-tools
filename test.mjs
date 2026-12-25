import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import test from 'node:test';
import { generateFakeTlsSecret, hexToBytes, inspectProxyUrl, inspectSecret } from './src/mtproto.mjs';
import {
  buildFakeTlsClientHello,
  extractProxyLinks,
  inspectTlsServerResponse,
  probeBatch,
  probeProxy,
} from './src/probe.mjs';

function makeFakeTlsServerReply(clientHelloBuf, secretBytes, validSecret = true) {
  const clientRandom = clientHelloBuf.subarray(11, 43);
  const shBody = Buffer.concat([
    Buffer.from([0x03, 0x03]), // TLS 1.2 legacy
    Buffer.alloc(32),          // serverRandom placeholder
    Buffer.from([0x20]),
    clientHelloBuf.subarray(44, 76), // echo session_id
    Buffer.from([0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]),
  ]);
  const shHs = Buffer.concat([Buffer.from([0x02, 0x00, 0x00, shBody.length]), shBody]);
  const rec1 = Buffer.concat([Buffer.from([0x16, 0x03, 0x03, 0x00, shHs.length]), shHs]);
  const rec2 = Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
  const appPayload = crypto.randomBytes(64);
  const rec3 = Buffer.concat([Buffer.from([0x17, 0x03, 0x03, 0x00, appPayload.length]), appPayload]);
  const full = Buffer.concat([rec1, rec2, rec3]);
  const key = validSecret ? secretBytes : crypto.randomBytes(16);
  const serverRandom = crypto.createHmac('sha256', key).update(clientRandom).update(full).digest();
  serverRandom.copy(full, 11);
  return full;
}

function listenMock(handler) {
  return new Promise((resolve) => {
    const srv = net.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      resolve({ server: srv, port: srv.address().port });
    });
  });
}

test('generates and round-trips FakeTLS secret in hex and base64url', () => {
  const gen = generateFakeTlsSecret('www.microsoft.com');
  assert.equal(gen.hex.startsWith('ee'), true);
  assert.equal(gen.rawSecretHex.length, 32);

  const fromHex = inspectSecret(gen.hex);
  assert.equal(fromHex.ok, true);
  assert.equal(fromHex.mode, 'faketls');
  assert.equal(fromHex.encoding, 'hex');
  assert.equal(fromHex.sni, 'www.microsoft.com');
  assert.equal(fromHex.rawSecretHex, gen.rawSecretHex);

  const fromB64 = inspectSecret(gen.base64url);
  assert.equal(fromB64.ok, true);
  assert.equal(fromB64.mode, 'faketls');
  assert.equal(fromB64.encoding, 'base64url');
  assert.equal(fromB64.sni, 'www.microsoft.com');
});

test('detects dd padded and classic 16-byte secrets', () => {
  const dd = inspectSecret('dd' + 'ab'.repeat(16));
  assert.equal(dd.ok, true);
  assert.equal(dd.mode, 'padded');

  const classic = inspectSecret('cd'.repeat(16));
  assert.equal(classic.ok, true);
  assert.equal(classic.mode, 'classic');
});

test('parses tg://proxy and t.me/proxy links and rejects SOCKS5 links', () => {
  const gen = generateFakeTlsSecret('cloudflare.com');
  const res = inspectProxyUrl(`https://t.me/proxy?server=edge.example.com&port=443&secret=${gen.hex}`);
  assert.equal(res.ok, true);
  assert.equal(res.server, 'edge.example.com');
  assert.equal(res.port, 443);
  assert.equal(res.sni, 'cloudflare.com');
  assert.equal(res.tgUrl.startsWith('tg://proxy?'), true);

  const socks = inspectProxyUrl('tg://socks?server=1.2.3.4&port=1080');
  assert.equal(socks.ok, false);
  assert.equal(socks.error, 'socks_url');
});

test('extractProxyLinks pulls unique links from messy text dumps', () => {
  const gen = generateFakeTlsSecret('www.microsoft.com');
  const text = `
    Fast proxy: https://t.me/proxy?server=1.2.3.4&port=443&secret=${gen.hex},
    Backup: tg://proxy?server=5.6.7.8&port=8443&secret=dd${'ab'.repeat(16)}.
    Duplicate: https://t.me/proxy?server=1.2.3.4&port=443&secret=${gen.hex}
  `;
  const links = extractProxyLinks(text);
  assert.equal(links.length, 2);
  assert.ok(links[0].startsWith('https://t.me/proxy?server=1.2.3.4'));
  assert.ok(links[1].startsWith('tg://proxy?server=5.6.7.8'));
});

test('buildFakeTlsClientHello builds a 517-byte HMAC-signed TLS record carrying SNI', () => {
  const gen = generateFakeTlsSecret('cdn.example.com');
  const { record, clientRandom } = buildFakeTlsClientHello('cdn.example.com', gen.rawSecretHex, 1800000000);
  assert.equal(record.length, 517);
  assert.equal(record[0], 0x16);
  assert.equal(record[1], 0x03);
  assert.equal(record[2], 0x01);
  assert.equal(record[5], 0x01);
  assert.ok(record.includes(Buffer.from('cdn.example.com', 'ascii')));
  assert.deepEqual(record.subarray(11, 43), clientRandom);

  // Verify ServerHello round-trip HMAC check
  const secretBytes = Buffer.from(hexToBytes(gen.rawSecretHex));
  const goodReply = makeFakeTlsServerReply(record, secretBytes, true);
  assert.equal(inspectTlsServerResponse(goodReply, gen.rawSecretHex, clientRandom).faketlsVerified, true);

  const wrongReply = makeFakeTlsServerReply(record, secretBytes, false);
  const wrongCheck = inspectTlsServerResponse(wrongReply, gen.rawSecretHex, clientRandom);
  assert.equal(wrongCheck.tlsOk, true);
  assert.equal(wrongCheck.faketlsVerified, false);
});

test('probeProxy & probeBatch cryptographically distinguish verified FakeTLS, TLS fallback, TCP-only, and dead proxies', async () => {
  const gen = generateFakeTlsSecret('www.microsoft.com');
  const secretBytes = Buffer.from(hexToBytes(gen.rawSecretHex));

  const mockVerified = await listenMock((sock) => {
    sock.once('data', (data) => {
      sock.write(makeFakeTlsServerReply(data, secretBytes, true));
    });
  });

  const mockFallback = await listenMock((sock) => {
    sock.once('data', (data) => {
      sock.write(makeFakeTlsServerReply(data, secretBytes, false));
    });
  });

  const mockTcp = await listenMock(() => {});

  try {
    const verifiedUrl = `https://t.me/proxy?server=127.0.0.1&port=${mockVerified.port}&secret=${gen.hex}`;
    const fallbackUrl = `https://t.me/proxy?server=127.0.0.1&port=${mockFallback.port}&secret=${gen.hex}`;
    const ddUrl = `tg://proxy?server=127.0.0.1&port=${mockTcp.port}&secret=dd${'11'.repeat(16)}`;
    const deadUrl = `https://t.me/proxy?server=127.0.0.1&port=1&secret=${gen.hex}`;

    const results = await probeBatch([deadUrl, ddUrl, fallbackUrl, verifiedUrl], { timeoutMs: 1200, concurrency: 4 });
    assert.equal(results[0].status, 'faketls_verified');
    assert.equal(results[0].ok, true);
    assert.equal(results[1].status, 'tls_only');
    assert.equal(results[1].ok, true);
    assert.equal(results[2].status, 'tcp_only');
    assert.equal(results[2].ok, true);
    assert.equal(results[3].status, 'dead');
    assert.equal(results[3].ok, false);
  } finally {
    mockVerified.server.close();
    mockFallback.server.close();
    mockTcp.server.close();
  }
});
