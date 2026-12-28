# x402-base-basename-resolver

Native onchain **x402 v2 Cloudflare Worker + MCP server** for live **Base Mainnet Basenames (`*.base.eth`)** forward and reverse resolution. Zero runtime dependencies, zero Node builtins in `src/`, pure Web Standards TypeScript.

## Features

- **Pure-TypeScript Keccak-256 + EIP-137 `namehash`** (`src/keccak.ts`): zero external crypto libraries, verified against canonical Ethereum & EIP-137 vectors, plus EIP-55 checksum encoding.
- **Live Public Base Mainnet JSON-RPC**: primary `https://base-rpc.publicnode.com` with automatic fallback to `https://mainnet.base.org` on HTTP error, timeout, or RPC error. No API keys required.
- **Forward Resolution (`GET|POST /v1/resolve-basename`, `$0.002` USDC)**:
  - Normalizes `*.base.eth` names and rejects invalid labels, non-ASCII/homoglyphs, control characters, whitespace, and oversized input fail-closed (HTTP 400).
  - Queries the official Base Mainnet Basenames Registry (`0xb94704422c2a1e396835a571837aa5ae53285a95`) -> `resolver(bytes32)` -> `addr(bytes32)` and `eth_getCode` to report `addressType: "eoa" | "contract"`.
- **Reverse Resolution + Anti-Spoofing (`GET|POST /v1/reverse-basename`, `$0.002` USDC)**:
  - Queries the official Base Mainnet L2 Reverse Registrar (`0x79EA96012eea67A83431F1701B3dFf7e37F9E282`) -> `node(address)` -> resolver -> `name(bytes32)`.
  - Runs automatic **forward-resolution verification** (`forwardVerified: true | false`) on the returned name to detect spoofed reverse records.
- **MCP JSON-RPC 2.0 (`POST /mcp`)**:
  - Free methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`.
  - Paid `tools/call` (`$0.002` USDC): `resolve_base_name`, `reverse_resolve_base_address`.
- **Fail-Closed x402 v2 Gate**:
  - `X402_PAY_TO` is secret-only (`wrangler secret put X402_PAY_TO`). While unset or invalid, all paid routes and `POST /mcp` `tools/call` return HTTP `503 PAY_TO_UNSET`, and discovery reports `configured: false, payTo: null`.

## Endpoints

| Method | Path | Price | Description |
|---|---|---|---|
| `GET` | `/health` | Free | Service health and Base Mainnet contract metadata |
| `GET` | `/.well-known/x402.json` | Free | x402 v2 discovery document |
| `GET` | `/openapi.json` | Free | OpenAPI 3.1 specification |
| `GET` | `/.well-known/mcp.json` | Free | MCP server manifest |
| `GET` | `/llms.txt` | Free | Plain-text agent guide |
| `GET`, `POST` | `/v1/resolve-basename` | `$0.002` USDC | Forward resolve `*.base.eth` -> address + `addressType` |
| `GET`, `POST` | `/v1/reverse-basename` | `$0.002` USDC | Reverse resolve Base address -> primary `*.base.eth` + `forwardVerified` |
| `POST` | `/mcp` | Free / `$0.002` | MCP JSON-RPC 2.0 (`tools/call` is paid) |

## Local Development & Verification

```bash
npm test              # Node built-in test runner (unit + mock + live Base Mainnet RPC)
bun test              # Bun test runner
npm run typecheck     # tsc --strict --noEmit
npm run test:live-rpc # Live read-only Base Mainnet smoke check
npm run scan:secrets  # Secret/PII/hygiene scan
```

## Deploy Secrets (Cloudflare Workers)

```bash
wrangler secret put X402_PAY_TO
wrangler secret put CDP_API_KEY_ID
wrangler secret put CDP_API_KEY_SECRET
wrangler deploy
```

## License

MIT — Copyright (c) 2026 LOUDTZU.
