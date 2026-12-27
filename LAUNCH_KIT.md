# mcp-preflight — Outer-World Launch & Distribution Kit

Ready-to-use distribution copy for Hacker News, Reddit (`r/mcp`, `r/ClaudeAI`), and `awesome-mcp-servers`.

## 1. Show HN Submission
- **Title:** `Show HN: mcp-preflight – Zero-dep MCP config & tools/list SHA-256 schema-drift CI auditor`
- **URL:** `https://themoonlightlabs.github.io/mcp-preflight/`
- **Founder First Comment:**
  > Hey HN — MCP servers can silently mutate their `tools/list` descriptions or input schemas after you approve them (tool poisoning / rug-pull attacks), and local `mcp.json` configs frequently leak API keys or fail silently on GUI PATH differences.
  >
  > `mcp-preflight` is a zero-dependency Node.js CLI + GitHub Action + browser launchpad that:
  > - Audits MCP configs for secret leaks, stdout pollution, GUI PATH traps, and unauthenticated remote endpoints
  > - Pins canonical SHA-256 hashes of `tools/list` (`--pin mcp-lock.json`) and fails CI (`MCP008`) on upstream schema drift
  > - Outputs SARIF 2.1.0 for GitHub Code Scanning
  >
  > Try all 4 interactive presets in the browser (zero install): https://themoonlightlabs.github.io/mcp-preflight/

## 2. External Directory PR Snippets
- **awesome-mcp-servers / awesome-mcp-security:**
  ```markdown
  - [mcp-preflight](https://github.com/TheMoonlightLabs/mcp-preflight) - Zero-dependency CLI, GitHub Action & [live playground](https://themoonlightlabs.github.io/mcp-preflight/) auditing MCP configs for secret leaks, auth-bypass & `tools/list` SHA-256 schema drift (`MCP008`).
  ```
