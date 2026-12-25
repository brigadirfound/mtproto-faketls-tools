# mtproto-faketls-tools

[![Tests](https://github.com/brigadirfound/mtproto-faketls-tools/actions/workflows/test.yml/badge.svg)](https://github.com/brigadirfound/mtproto-faketls-tools/actions/workflows/test.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Zero-dependency JavaScript toolkit for inspecting, generating, and **live-probing** Telegram **MTProto FakeTLS (`0xee` + SNI)** proxy secrets and `tg://proxy` / `t.me/proxy` links.

- **Live Browser Checker, FakeTLS SNI Decoder & Local QR:** https://ladno-proxy.cloud/proverit-proxy-telegram/
- **Live FakeTLS Key & Config Generator + QR:** https://ladno-proxy.cloud/generator-mtproto-proxy/
- **Telegram Bot (forward any `tg://proxy` link to inspect):** https://t.me/ladno_proxybot?start=c_site_gh
- **Live Node Status:** https://ladno-proxy.cloud/status/
- **Author:** [Max Brigadir (brigadirfound.ru)](https://brigadirfound.ru/)

## Features

- **Offline Parser & Generator (`src/mtproto.mjs`):**
  - Parses both `tg://proxy?...` and `https://t.me/proxy?...` URLs in **hex** and **base64url**.
  - Detects `0xee` **FakeTLS** (decodes ASCII SNI domain), `0xdd` **Random Padding**, and classic 16-byte secrets.
  - Generates cryptographically secure `0xee` FakeTLS keys via Web Crypto / Node `crypto`.
- **Live Local FakeTLS Latency Prober & Batch Ranker (`src/probe.mjs` + `src/cli.mjs`):**
  - Runs 100% locally from your own machine (zero SSRF risk, zero keys sent to third-party servers).
  - Builds an authentic 517-byte **HMAC-SHA256-signed MTProto FakeTLS ClientHello** carrying the link's SNI domain and cryptographically verifies the server's **FakeTLS ServerHello HMAC**.
  - Distinguishes `FAKETLS_VERIFIED` (exact secret accepted by MTProto server), `TLS_ONLY` (cover-domain fallback / wrong secret / HTTPS server), `TCP_ONLY` (`0xdd` / classic), and `DEAD`.
  - Extracts links from messy Telegram channel dumps (`--file proxies.txt`), probes in parallel, and ranks working proxies fastest-first.

## CLI Quick Start (Node.js 18+)

```bash
# Probe a single proxy link (measures TCP + FakeTLS ServerHello RTT + verifies secret HMAC)
node src/cli.mjs "https://t.me/proxy?server=proxy.example.com&port=443&secret=ee..."

# Extract & benchmark all proxy links from a Telegram channel export, print only live fastest-first
node src/cli.mjs --file proxies.txt --concurrency 10 --timeout 3500 --alive-only

# Machine-readable JSON output
node src/cli.mjs --file proxies.txt --json

# Generate a fresh 0xee FakeTLS key
node src/cli.mjs --generate www.microsoft.com
```

## Programmatic API

```js
import { generateFakeTlsSecret, inspectProxyUrl } from './src/mtproto.mjs';
import { probeBatch, probeProxy } from './src/probe.mjs';

const generated = generateFakeTlsSecret('www.microsoft.com');
const url = `https://t.me/proxy?server=proxy.example.com&port=443&secret=${generated.hex}`;

console.log(inspectProxyUrl(url));
// { ok: true, server: 'proxy.example.com', port: 443, mode: 'faketls', sni: 'www.microsoft.com', ... }

const result = await probeProxy(url, { timeoutMs: 3500 });
// { ok: true, status: 'faketls_verified', tcpMs: 18, tlsMs: 41, sni: 'www.microsoft.com', ... }
```

## Run Tests

```bash
node --test
```

## Secret Format Reference

| Length (bytes) | First byte | Mode | Structure |
| :--- | :--- | :--- | :--- |
| 16 (32 hex) | any | Classic MTProto | `[secret: 16B]` |
| 17 (34 hex) | `0xdd` | Random Padding | `[0xdd: 1B][secret: 16B]` |
| 18+ (36+ hex) | `0xee` | **FakeTLS** | `[0xee: 1B][secret: 16B][sni_ascii: NB]` |

## License

MIT
