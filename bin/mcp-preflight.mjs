#!/usr/bin/env node
import fs from 'node:fs';
import { auditConfigObject, discoverDefaultConfigs, probeStdioServer } from '../src/auditor.mjs';
import { createLockfile, readLockfile, verifyLockfile, writeLockfile } from '../src/lockfile.mjs';
import { toSarif } from '../src/sarif.mjs';

const args = process.argv.slice(2);
let configPath = null;
let format = 'text';
let probe = false;
let failOn = 'error';
let pinPath = null;
let verifyLockPath = null;
let toolsJsonPath = null;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--config' || a === '-c') configPath = args[++i];
  else if (a === '--sarif') format = 'sarif';
  else if (a === '--json') format = 'json';
  else if (a === '--probe') probe = true;
  else if (a === '--pin') pinPath = args[++i];
  else if (a === '--verify-lock') verifyLockPath = args[++i];
  else if (a === '--tools-json') toolsJsonPath = args[++i];
  else if (a === '--fail-on') failOn = args[++i] || 'error';
  else if (a === '--help' || a === '-h') {
    console.log(`mcp-preflight v0.2.0 — Zero-dep MCP Config, Schema-Drift & Auth-Bypass CI Auditor

Usage:
  mcp-preflight [--config <path>] [--probe] [--sarif | --json] [--fail-on error|warning|none]
  mcp-preflight --tools-json <tools.json> --pin <mcp-lock.json>
  mcp-preflight --tools-json <tools.json> --verify-lock <mcp-lock.json> [--sarif | --json]

Options:
  -c, --config <path>       Path to mcp.json / claude_desktop_config.json (auto-detects if omitted)
  --probe                   Run live JSON-RPC initialize handshake & stdout-pollution check
  --tools-json <path>       JSON map of { serverName: [tools/list items] } for schema pinning
  --pin <lockfile>          Write SHA-256 tools/list schema lockfile
  --verify-lock <lockfile>  Verify tools/list against lockfile (emits MCP008 on drift)
  --sarif                   Output SARIF 2.1.0 JSON for GitHub Code Scanning
  --json                    Output structured JSON
  --fail-on <level>         Exit 1 on error (default), warning, or none
`);
    process.exit(0);
  }
}

if (pinPath && toolsJsonPath) {
  const toolsMap = JSON.parse(fs.readFileSync(toolsJsonPath, 'utf8'));
  const lockObj = createLockfile(toolsMap);
  writeLockfile(pinPath, lockObj);
  console.log(`Pinned tools/list schema lockfile to ${pinPath}`);
  process.exit(0);
}

const files = configPath ? [configPath] : discoverDefaultConfigs();
const allFindings = [];

if (verifyLockPath && toolsJsonPath) {
  const lockObj = readLockfile(verifyLockPath);
  const toolsMap = JSON.parse(fs.readFileSync(toolsJsonPath, 'utf8'));
  allFindings.push(...verifyLockfile(lockObj, toolsMap, verifyLockPath));
}

if (files.length === 0 && allFindings.length === 0) {
  if (format === 'sarif') {
    console.log(JSON.stringify(toSarif(allFindings, '0.2.0'), null, 2));
  } else if (format === 'json') {
    console.log(JSON.stringify({ files: [], findings: allFindings }, null, 2));
  } else {
    console.log('No MCP config files found. Pass --config <path> to audit a specific file.');
  }
  process.exit(0);
}

for (const f of files) {
  if (!fs.existsSync(f)) {
    console.error(`Config file not found: ${f}`);
    process.exit(2);
  }
  const raw = fs.readFileSync(f, 'utf8');
  const parsed = JSON.parse(raw);
  allFindings.push(...auditConfigObject(parsed, f));

  if (probe) {
    const servers = parsed?.mcpServers || parsed?.servers || {};
    for (const [name, srv] of Object.entries(servers)) {
      if (srv?.command) {
        const probeFindings = await probeStdioServer(name, srv, f);
        allFindings.push(...probeFindings);
      }
    }
  }
}

if (format === 'sarif') {
  console.log(JSON.stringify(toSarif(allFindings), null, 2));
} else if (format === 'json') {
  console.log(JSON.stringify({ files, findings: allFindings }, null, 2));
} else {
  console.log(`mcp-preflight audited ${files.length} file(s): ${allFindings.length} finding(s)`);
  for (const item of allFindings) {
    console.log(`  [${item.severity.toUpperCase()}] ${item.ruleId} (${item.file}): ${item.message}`);
  }
}

const hasError = allFindings.some((f) => f.severity === 'error');
const hasWarning = allFindings.some((f) => f.severity === 'warning');
if (failOn === 'error' && hasError) process.exit(1);
if (failOn === 'warning' && (hasError || hasWarning)) process.exit(1);
process.exit(0);
