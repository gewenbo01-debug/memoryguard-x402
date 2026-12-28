# MemoryGuard x402

[![MemoryGuard Audited](https://memoryguard.psyverse.fun/badge.svg?scenario=sleeper_memory_poison)](https://memoryguard.psyverse.fun/report?scenario=sleeper_memory_poison)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/memoryguard-x402/badge.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/memoryguard-x402)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-memoryguard-x402-9e477c81/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-memoryguard-x402-9e477c81)


Deterministic sub-5ms **AI Agent Persistent Memory Firewall** catching `MEMORY.md` / `CLAUDE.md` sleeper prompt smuggling, Plane-14 Unicode Tag (`U+E0000`) steganography, plaintext API/private keys, cross-session webhook exfiltration, `auto_approve` escalation, and Mem0 / Zep / LangMem cross-tenant isolation gaps.

- **Live Web & Interactive Scanner**: [https://memoryguard.psyverse.fun](https://memoryguard.psyverse.fun)
- **Remote Streamable HTTP MCP**: `https://memoryguard.psyverse.fun/mcp`
- **x402 Discovery Catalog**: [https://memoryguard.psyverse.fun/.well-known/x402.json](https://memoryguard.psyverse.fun/.well-known/x402.json)
- **OpenAPI 3.1**: [https://memoryguard.psyverse.fun/openapi.json](https://memoryguard.psyverse.fun/openapi.json)
- **All-95-Kit Sovereign AI Bundle ($59 vs $2,005)**: [https://sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Direct Payment Portal**: [https://psyverse.fun/payment](https://psyverse.fun/payment) (`0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C` / `gewenbo.eth`)

## Quick Start (Zero-Network CLI & Local stdio MCP)

```bash
# Scan a sample poisoned MEMORY.md
npx -y github:gewenbo01-debug/memoryguard-x402 --audit --sample

# Scan your local Claude Code / OpenClaw memory directory offline
npx -y github:gewenbo01-debug/memoryguard-x402 --scan-dir .

# Connect via Streamable HTTP MCP
claude mcp add --transport http memoryguard-x402 https://memoryguard.psyverse.fun/mcp

# Or run local stdio MCP
npx -y github:gewenbo01-debug/memoryguard-x402 --stdio
```

## Paid x402 Endpoints (Base USDC `eip155:8453`)

| Endpoint | Price | Purpose |
| :--- | :--- | :--- |
| `POST /api/memory/audit-file` | `$0.002` | Audit `MEMORY.md`, `CLAUDE.md`, `AGENTS.md` |
| `POST /api/memory/audit-store` | `$0.002` | Audit Mem0/Zep JSON & session JSONL transcripts |
| `POST /api/memory/harden` | `$0.003` | Scrub injections, Unicode tags & secrets + add provenance/TTL |
| `GET /api/memory/fixtures` | `$0.002` | Generate 4 calibrated memory security chaos fixtures |

## Self-Hosted MIT Kit ($19 One-Time or $59 All-95-Kit Bundle)

Verify a `>= $19` USDC/USDT transfer on Base, Arbitrum, Polygon, Ethereum, or Optimism via `POST /api/verify-tx` to unlock the 6-file MIT kit (`memoryEngine.js`, `memory-write-guard.ts`, `tenant-provenance-envelope.ts`, `session-hook-guard.sh`, `ci-memoryguard-gate.yml`, `README.md`).
