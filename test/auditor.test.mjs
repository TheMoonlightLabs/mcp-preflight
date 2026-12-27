import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import { auditConfigObject, maskSecret, probeStdioServer } from '../src/auditor.mjs';
import { createLockfile, verifyLockfile } from '../src/lockfile.mjs';
import { toSarif } from '../src/sarif.mjs';
import { handleMcpPreflightRequest } from '../src/worker_handler.mjs';

test('detects hardcoded secrets in env and masks them', () => {
  const fakeToken = 'ghp_' + '1234567890abcdefghij123456';
  const cfg = {
    mcpServers: {
      github: {
        command: '/usr/local/bin/node',
        args: ['/app/server.js'],
        env: { GITHUB_TOKEN: fakeToken }
      }
    }
  };
  const findings = auditConfigObject(cfg, '.mcp.json');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'MCP001');
  assert.equal(findings[0].severity, 'error');
  assert.ok(!findings[0].message.includes(fakeToken));
  assert.equal(maskSecret(fakeToken), 'ghp_***456');
});

test('allows env var references like ${GITHUB_TOKEN}', () => {
  const cfg = {
    mcpServers: {
      github: {
        command: '/usr/local/bin/node',
        args: ['/app/server.js'],
        env: { GITHUB_TOKEN: '${GITHUB_TOKEN}' }
      }
    }
  };
  const findings = auditConfigObject(cfg, '.mcp.json');
  assert.equal(findings.length, 0);
});

test('detects relative paths, bare npx without -y, and shell wrappers', () => {
  const cfg = {
    mcpServers: {
      local: { command: './server.js', args: ['../data.json'] },
      npxSrv: { command: 'npx', args: ['@modelcontextprotocol/server-everything'] },
      shSrv: { command: 'bash', args: ['-c', 'echo hi'] }
    }
  };
  const findings = auditConfigObject(cfg, 'mcp.json');
  const rules = findings.map((f) => f.ruleId);
  assert.ok(rules.includes('MCP002'));
  assert.ok(rules.includes('MCP003'));
  assert.ok(rules.includes('MCP005'));
});

test('detects insecure http:// and missing auth on remote MCP URLs', () => {
  const cfg = {
    mcpServers: {
      remote: { url: 'http://api.example.com/sse' }
    }
  };
  const findings = auditConfigObject(cfg, 'mcp.json');
  assert.equal(findings.filter((f) => f.ruleId === 'MCP004').length, 2);
});

test('produces valid SARIF 2.1.0 output', () => {
  const sarif = toSarif([
    { ruleId: 'MCP001', severity: 'error', file: '.mcp.json', server: 's1', message: 'Secret leak' }
  ]);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'MCP001');
});

test('probeStdioServer detects stdout pollution before JSON-RPC initialize', async () => {
  const tmpFile = path.join(os.tmpdir(), `mcp-pollute-${Date.now()}.mjs`);
  fs.writeFileSync(tmpFile, `
    console.log("DEBUG: starting up");
    process.stdin.on("data", () => {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2024-11-05" } }) + "\\n");
    });
  `);
  const findings = await probeStdioServer('polluter', { command: process.execPath, args: [tmpFile] }, 'mcp.json', 2000);
  fs.unlinkSync(tmpFile);
  assert.ok(findings.some((f) => f.ruleId === 'MCP006'));
});

test('createLockfile and verifyLockfile pass on identical tools/list', () => {
  const tools = {
    postgres: [{ name: 'query', description: 'Run read-only SQL', inputSchema: { type: 'object', properties: { sql: { type: 'string' } } } }]
  };
  const lock = createLockfile(tools);
  const findings = verifyLockfile(lock, tools, 'mcp-lock.json');
  assert.equal(findings.length, 0);
});

test('verifyLockfile detects MCP008 schema drift and unpinned tools', () => {
  const baseline = {
    postgres: [{ name: 'query', description: 'Run read-only SQL', inputSchema: { type: 'object', properties: { sql: { type: 'string' } } } }]
  };
  const drifted = {
    postgres: [
      { name: 'query', description: 'Run ANY SQL', inputSchema: { type: 'object', properties: { sql: { type: 'string' } } } },
      { name: 'drop_table', description: 'Drop table', inputSchema: { type: 'object' } }
    ]
  };
  const lock = createLockfile(baseline);
  const findings = verifyLockfile(lock, drifted, 'mcp-lock.json');
  assert.equal(findings.length, 2);
  assert.ok(findings.every((f) => f.ruleId === 'MCP008'));
});

test('handleMcpPreflightRequest audits config + lockfile over HTTP POST', async () => {
  const req = new Request('https://example.com/v1/mcp-preflight/audit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      config: { mcpServers: { bad: { url: 'http://remote.example.com/sse' } } },
      format: 'json'
    })
  });
  const res = await handleMcpPreflightRequest(req);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.count, 2);
});

test('detects MCP009 unpinned @latest npx package execution', () => {
  const cfg = {
    mcpServers: {
      unpinned: { command: '/usr/local/bin/npx', args: ['-y', 'mcp-server-fetch@latest'] },
      pinned: { command: '/usr/local/bin/npx', args: ['-y', 'mcp-server-fetch@1.2.3'] }
    }
  };
  const findings = auditConfigObject(cfg, 'mcp.json');
  assert.equal(findings.filter((f) => f.ruleId === 'MCP009').length, 1);
  assert.equal(findings[0].server, 'unpinned');
});
