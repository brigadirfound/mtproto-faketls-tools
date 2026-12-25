#!/usr/bin/env node
import fs from 'node:fs';
import { generateFakeTlsSecret, inspectProxyUrl } from './mtproto.mjs';
import { extractProxyLinks, probeBatch } from './probe.mjs';

const args = process.argv.slice(2);

if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  console.log(`mtproto-faketls-tools CLI (zero dependencies, local-only)

Usage:
  node src/cli.mjs "https://t.me/proxy?server=...&port=443&secret=ee..."
  node src/cli.mjs --file proxies.txt [--concurrency 10] [--timeout 4000] [--alive-only] [--json]
  node src/cli.mjs --generate www.microsoft.com
  node src/cli.mjs --inspect "tg://proxy?..."

Options:
  --file <path>         Read proxy links from any text file (even messy Telegram channel dumps)
  --concurrency <n>     Parallel probes in batch mode (default: 8)
  --timeout <ms>        Per-proxy timeout in ms (default: 4000)
  --bind <ip>           Bind local source IP (e.g. physical NIC IP)
  --alive-only          Output only reachable https://t.me/proxy?... links, fastest first
  --json                Output machine-readable JSON
  --generate <sni>      Generate a fresh 0xee FakeTLS secret (hex + base64url)
  --inspect <url>       Offline syntax & FakeTLS SNI inspection without network requests`);
  process.exit(0);
}

const getArg = (flag) => {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
};

const genSni = getArg('--generate');
if (genSni) {
  const out = generateFakeTlsSecret(genSni);
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}

const inspectTarget = getArg('--inspect');
if (inspectTarget) {
  console.log(JSON.stringify(inspectProxyUrl(inspectTarget), null, 2));
  process.exit(0);
}

const filePath = getArg('--file');
const concurrency = Number.parseInt(getArg('--concurrency') || '8', 10) || 8;
const timeoutMs = Number.parseInt(getArg('--timeout') || '4000', 10) || 4000;
const localAddress = getArg('--bind') || undefined;
const aliveOnly = args.includes('--alive-only');
const asJson = args.includes('--json');

let links = [];
if (filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  links = extractProxyLinks(raw);
} else {
  const positional = [];
  for (let i = 0; i < args.length; i += 1) {
    if (['--file', '--concurrency', '--timeout', '--bind'].includes(args[i])) {
      i += 1;
      continue;
    }
    if (args[i].startsWith('--')) continue;
    positional.push(args[i]);
  }
  links = positional.flatMap((p) => {
    const found = extractProxyLinks(p);
    return found.length ? found : [p];
  });
}

if (links.length === 0) {
  console.error('No tg://proxy or t.me/proxy links found.');
  process.exit(1);
}

const results = await probeBatch(links, { concurrency, timeoutMs, localAddress, sort: true });

if (asJson) {
  console.log(JSON.stringify(results, null, 2));
  process.exit(results.some((r) => r.ok) ? 0 : 2);
}

if (aliveOnly) {
  for (const r of results) {
    if (r.ok && r.webUrl) console.log(r.webUrl);
  }
  process.exit(results.some((r) => r.ok) ? 0 : 2);
}

const pad = (s, w) => String(s ?? '-').padEnd(w);
console.log(
  `${pad('STATUS', 18)} ${pad('TCP', 7)} ${pad('TLS', 7)} ${pad('MODE', 8)} ${pad('SNI', 22)} SERVER:PORT`
);
console.log('-'.repeat(86));
for (const r of results) {
  const status = r.ok ? r.status.toUpperCase() : `DEAD(${r.error})`;
  const tcp = r.tcpMs != null ? `${r.tcpMs}ms` : '-';
  const tls = r.tlsMs != null ? `${r.tlsMs}ms` : '-';
  console.log(
    `${pad(status, 18)} ${pad(tcp, 7)} ${pad(tls, 7)} ${pad(r.mode || '-', 8)} ${pad(r.sni || '-', 22)} ${r.server || r.input}:${r.port || ''}`
  );
}
const alive = results.filter((r) => r.ok).length;
const verified = results.filter((r) => r.status === 'faketls_verified').length;
console.log(`\nChecked: ${results.length} | Alive: ${alive} (FakeTLS HMAC verified: ${verified})`);
process.exit(alive > 0 ? 0 : 2);
