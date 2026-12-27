# mcp-preflight

Zero-dependency CLI & GitHub Action to audit MCP (`Model Context Protocol`) configs for secret leaks, GUI `$PATH` traps, `stdout` JSON-RPC pollution, and remote auth-bypass risks — with **SARIF 2.1.0** output.

## Quickstart

```bash
# Auto-detect Cursor, Claude Desktop, Windsurf, or .mcp.json
npx mcp-preflight

# Audit a specific config + live JSON-RPC initialize & stdout-pollution probe
node bin/mcp-preflight.mjs --config .mcp.json --probe

# Export SARIF 2.1.0 for GitHub Code Scanning
node bin/mcp-preflight.mjs --config .mcp.json --sarif > mcp-preflight.sarif
```

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| `MCP001` | `error` | Hardcoded secret/token in `env`, `headers`, or `args` (masked in output) |
| `MCP002` | `warning` | Relative path in `command` or `args` (breaks GUI apps) |
| `MCP003` | `warning` | Bare `npx`/`uvx`/`node`/`python` without absolute path |
| `MCP004` | `error` | Insecure `http://` or unauthenticated remote MCP endpoint |
| `MCP005` | `warning` | Shell wrapper (`sh -c` / `bash -c` / `cmd /c`) |
| `MCP006` | `error` | Non-JSON-RPC `stdout` pollution during `--probe` handshake |
| `MCP007` | `error` | Failed or timed-out JSON-RPC `initialize` handshake |

## GitHub Action

```yaml
- uses: TheMoonlightLabs/mcp-preflight@v0.1.0
  with:
    config: .mcp.json
    sarif-file: mcp-preflight.sarif
```
