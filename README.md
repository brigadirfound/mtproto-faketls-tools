# mtproto-faketls-tools

[![Tests](https://github.com/brigadirfound/mtproto-faketls-tools/actions/workflows/test.yml/badge.svg)](https://github.com/brigadirfound/mtproto-faketls-tools/actions/workflows/test.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Zero-dependency JavaScript toolkit & browser utility for inspecting, validating, and generating Telegram **MTProto FakeTLS (`0xee` + SNI)** proxy secrets and `tg://proxy` / `t.me/proxy` links.

- **Live Checker, FakeTLS SNI Decoder & Local QR:** https://ladno-proxy.cloud/proverit-proxy-telegram/
- **Live FakeTLS Key & Config Generator + QR:** https://ladno-proxy.cloud/generator-mtproto-proxy/
- **Telegram Bot (forward any `tg://proxy` link to inspect):** https://t.me/ladno_proxybot?start=c_site_gh
- **Live Node Status:** https://ladno-proxy.cloud/status/
- **Author:** [Max Brigadir (brigadirfound.ru)](https://brigadirfound.ru/)

## Features

- Parses both `tg://proxy?...` and `https://t.me/proxy?...` URLs.
- Supports secrets encoded in **hex** and **base64url**.
- Detects all three MTProto secret formats:
  - `0xee` (**FakeTLS**): extracts and decodes the embedded ASCII SNI domain (e.g. `www.microsoft.com`).
  - `0xdd` (**Random Padding**): 17-byte secret.
  - Classic 16-byte (32 hex) secret.
- Generates cryptographically secure `0xee` FakeTLS keys using Web Crypto (`crypto.getRandomValues`) / Node `crypto`, outputting hex, base64url, raw 16-byte secret, ready `tg://proxy` link, and `telemt.toml` snippet.
- Works 100% locally in browser or Node.js 18+ with zero external dependencies.

## Quick Start (Node.js)

```js
import { generateFakeTlsSecret, inspectProxyUrl, inspectSecret } from './src/mtproto.mjs';

// 1. Generate a fresh FakeTLS key for www.microsoft.com
const generated = generateFakeTlsSecret('www.microsoft.com');
console.log(generated.hex);       // ee<32-hex-secret><domain-hex>
console.log(generated.base64url); // base64url representation

// 2. Inspect any tg://proxy or t.me/proxy link
const parsed = inspectProxyUrl(
  `https://t.me/proxy?server=proxy.example.com&port=443&secret=${generated.hex}`
);
console.log(parsed);
// { ok: true, server: 'proxy.example.com', port: 443, mode: 'faketls', sni: 'www.microsoft.com', ... }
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
