import assert from 'node:assert/strict';
import test from 'node:test';
import { generateFakeTlsSecret, inspectProxyUrl, inspectSecret } from './src/mtproto.mjs';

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
