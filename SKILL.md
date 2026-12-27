---
name: mcp-preflight
description: Audit local MCP configs (Cursor, Claude Desktop, Windsurf, .mcp.json) for hardcoded secrets, GUI $PATH traps, stdout JSON-RPC pollution, and tools/list SHA-256 schema drift (MCP001-MCP008, SARIF 2.1.0).
---

# mcp-preflight

Zero-dependency CLI, GitHub Action, and x402 API for auditing Model Context Protocol (MCP) configs and `tools/list` schema drift.

## Install & Run

```bash
git clone https://github.com/TheMoonlightLabs/mcp-preflight.git
cd mcp-preflight
node bin/mcp-preflight.mjs --config .mcp.json --probe --sarif
```

## Schema-Drift Lockfile (`MCP008`)

```bash
# Pin baseline tools/list SHA-256 hashes
node bin/mcp-preflight.mjs --tools-json tools.json --pin mcp-lock.json

# Verify against lockfile in CI
node bin/mcp-preflight.mjs --tools-json tools.json --verify-lock mcp-lock.json --sarif
```

## Live x402 Endpoint

`POST https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/mcp-preflight/audit` (`$0.002 USDC/scan`).
