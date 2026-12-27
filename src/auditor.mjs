import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';

export const RULES = {
  MCP001: {
    id: 'MCP001',
    name: 'HardcodedSecret',
    severity: 'error',
    shortDescription: 'Hardcoded secret or token in MCP config',
    help: 'Replace literal secrets with environment variable references like ${API_KEY} or ${GITHUB_TOKEN}.'
  },
  MCP002: {
    id: 'MCP002',
    name: 'RelativePathCommand',
    severity: 'warning',
    shortDescription: 'Relative path in MCP command or args',
    help: 'GUI apps (Claude Desktop, Cursor) launch with an unpredictable working directory. Use absolute paths.'
  },
  MCP003: {
    id: 'MCP003',
    name: 'BareRuntimeCommand',
    severity: 'warning',
    shortDescription: 'Bare runtime command (npx/uvx/node/python) without absolute path',
    help: 'GUI apps often lack nvm/pyenv/homebrew in $PATH. Use the full path to npx/uvx/node/python, and pass -y/--yes to npx.'
  },
  MCP004: {
    id: 'MCP004',
    name: 'InsecureOrUnauthEndpoint',
    severity: 'error',
    shortDescription: 'Insecure HTTP or unauthenticated remote MCP endpoint',
    help: 'Use https:// for non-localhost endpoints and configure Authorization headers or explicit auth.'
  },
  MCP005: {
    id: 'MCP005',
    name: 'ShellWrapperCommand',
    severity: 'warning',
    shortDescription: 'Shell wrapper (sh -c / bash -c / cmd /c) in MCP server command',
    help: 'Avoid shell wrappers in MCP configs to prevent command injection and argument-splitting bugs.'
  },
  MCP006: {
    id: 'MCP006',
    name: 'StdoutPollution',
    severity: 'error',
    shortDescription: 'Non-JSON-RPC output detected on stdout during MCP handshake',
    help: 'MCP stdio servers must only write valid JSON-RPC 2.0 frames to stdout. Route logs to stderr.'
  },
  MCP007: {
    id: 'MCP007',
    name: 'ProbeHandshakeFailed',
    severity: 'error',
    shortDescription: 'MCP server failed JSON-RPC initialize handshake',
    help: 'Ensure the server starts cleanly, responds to initialize within timeout, and exits/handles stdio properly.'
  },
  MCP008: {
    id: 'MCP008',
    name: 'ToolSchemaDrift',
    severity: 'error',
    shortDescription: 'Upstream MCP tools/list schema or description drifted from lockfile',
    help: 'Re-verify upstream MCP server changes and update your lockfile with --pin only after auditing.'
  },
  MCP009: {
    id: 'MCP009',
    name: 'UnpinnedPackageExecution',
    severity: 'warning',
    shortDescription: 'Unpinned @latest or unversioned npx/uvx package in MCP server args',
    help: 'Pin an exact package version (e.g. pkg@1.2.3) instead of @latest or unversioned package names to prevent supply-chain rug pulls.'
  }
};

const SECRET_PATTERNS = [
  /sk-[A-Za-z0-9_-]{16,}/,
  /ghp_[A-Za-z0-9]{20,}/,
  /github_pat_[A-Za-z0-9_]{20,}/,
  /AKIA[0-9A-Z]{16}/,
  /xox[baprs]-[A-Za-z0-9-]{10,}/,
  /Bearer\s+[A-Za-z0-9._-]{16,}/i
];

export function maskSecret(val) {
  if (typeof val !== 'string') return String(val);
  if (val.length <= 8) return '***';
  return `${val.slice(0, 4)}***${val.slice(-3)}`;
}

function isEnvRef(val) {
  return typeof val === 'string' && (/^\$\{[A-Z0-9_]+\}$/i.test(val.trim()) || /^\$[A-Z0-9_]+$/i.test(val.trim()));
}

function looksLikeSecret(val) {
  if (typeof val !== 'string' || isEnvRef(val)) return false;
  return SECRET_PATTERNS.some((re) => re.test(val));
}

export function discoverDefaultConfigs(homeDir = os.homedir(), cwd = process.cwd()) {
  const candidates = [
    path.join(cwd, '.mcp.json'),
    path.join(cwd, 'mcp.json'),
    path.join(homeDir, '.cursor', 'mcp.json'),
    path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'),
    path.join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    path.join(homeDir, '.config', 'Claude', 'claude_desktop_config.json')
  ];
  return candidates.filter((p) => fs.existsSync(p));
}

export function auditConfigObject(config, filePath = 'mcp.json') {
  const findings = [];
  const servers = config?.mcpServers || config?.servers || {};
  if (typeof servers !== 'object' || servers === null || Array.isArray(servers)) {
    return findings;
  }

  for (const [serverName, srv] of Object.entries(servers)) {
    if (!srv || typeof srv !== 'object') continue;

    // 1. Check env for hardcoded secrets
    if (srv.env && typeof srv.env === 'object') {
      for (const [k, v] of Object.entries(srv.env)) {
        if (looksLikeSecret(String(v))) {
          findings.push({
            ruleId: 'MCP001',
            severity: RULES.MCP001.severity,
            file: filePath,
            server: serverName,
            message: `Server "${serverName}" has hardcoded secret in env.${k} (${maskSecret(String(v))}).`
          });
        }
      }
    }

    // 2. Check headers for hardcoded secrets
    if (srv.headers && typeof srv.headers === 'object') {
      for (const [k, v] of Object.entries(srv.headers)) {
        if (looksLikeSecret(String(v))) {
          findings.push({
            ruleId: 'MCP001',
            severity: RULES.MCP001.severity,
            file: filePath,
            server: serverName,
            message: `Server "${serverName}" has hardcoded token in headers.${k} (${maskSecret(String(v))}).`
          });
        }
      }
    }

    // 3. Check command & args
    const cmd = typeof srv.command === 'string' ? srv.command.trim() : '';
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];

    if (cmd) {
      if (cmd.startsWith('./') || cmd.startsWith('../')) {
        findings.push({
          ruleId: 'MCP002',
          severity: RULES.MCP002.severity,
          file: filePath,
          server: serverName,
          message: `Server "${serverName}" uses relative command "${cmd}".`
        });
      }

      const bareRuntimes = new Set(['npx', 'uvx', 'node', 'python', 'python3', 'bun', 'deno']);
      if (bareRuntimes.has(cmd)) {
        const extra = cmd === 'npx' && !args.includes('-y') && !args.includes('--yes') ? ' (also missing -y/--yes)' : '';
        findings.push({
          ruleId: 'MCP003',
          severity: RULES.MCP003.severity,
          file: filePath,
          server: serverName,
          message: `Server "${serverName}" uses bare "${cmd}" without absolute path${extra}.`
        });
      }

      if ((cmd === 'sh' || cmd === 'bash' || cmd === 'cmd' || cmd.endsWith('/sh') || cmd.endsWith('/bash')) && (args.includes('-c') || args.includes('/c'))) {
        findings.push({
          ruleId: 'MCP005',
          severity: RULES.MCP005.severity,
          file: filePath,
          server: serverName,
          message: `Server "${serverName}" invokes a shell wrapper (${cmd} ${args[0] || ''}).`
        });
      }
    }

    for (const arg of args) {
      if (looksLikeSecret(arg)) {
        findings.push({
          ruleId: 'MCP001',
          severity: RULES.MCP001.severity,
          file: filePath,
          server: serverName,
          message: `Server "${serverName}" has hardcoded secret in args (${maskSecret(arg)}).`
        });
      }
      if (arg.startsWith('./') || arg.startsWith('../')) {
        findings.push({
          ruleId: 'MCP002',
          severity: RULES.MCP002.severity,
          file: filePath,
          server: serverName,
          message: `Server "${serverName}" passes relative path "${arg}" in args.`
        });
      }
      if ((cmd === 'npx' || cmd === 'uvx' || cmd.endsWith('/npx') || cmd.endsWith('/uvx')) && !arg.startsWith('-') && !arg.includes('/') && !arg.startsWith('.')) {
        const hasVersionPin = /@[^/]+$/.test(arg) && !arg.endsWith('@latest');
        if (arg.endsWith('@latest') || !hasVersionPin) {
          findings.push({
            ruleId: 'MCP009',
            severity: RULES.MCP009.severity,
            file: filePath,
            server: serverName,
            message: `Server "${serverName}" executes unpinned package "${arg}" via ${cmd}.`
          });
        }
      }
    }

    // 4. Check remote url
    if (typeof srv.url === 'string' && srv.url.trim()) {
      const rawUrl = srv.url.trim();
      try {
        const u = new URL(rawUrl);
        const isLocal = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
        if (u.protocol === 'http:' && !isLocal) {
          findings.push({
            ruleId: 'MCP004',
            severity: RULES.MCP004.severity,
            file: filePath,
            server: serverName,
            message: `Server "${serverName}" uses unencrypted http:// for non-localhost URL (${u.origin}).`
          });
        }
        const hasAuthHeader = srv.headers && Object.keys(srv.headers).some((k) => k.toLowerCase() === 'authorization' || k.toLowerCase() === 'x-api-key');
        if (!isLocal && !hasAuthHeader) {
          findings.push({
            ruleId: 'MCP004',
            severity: RULES.MCP004.severity,
            file: filePath,
            server: serverName,
            message: `Server "${serverName}" connects to remote ${u.origin} without Authorization/x-api-key header.`
          });
        }
      } catch {
        findings.push({
          ruleId: 'MCP004',
          severity: RULES.MCP004.severity,
          file: filePath,
          server: serverName,
          message: `Server "${serverName}" has invalid URL "${rawUrl}".`
        });
      }
    }
  }

  return findings;
}

export async function probeStdioServer(serverName, srv, filePath = 'mcp.json', timeoutMs = 3000) {
  const findings = [];
  if (!srv?.command) return findings;

  return new Promise((resolve) => {
    let stdoutBuf = '';
    let settled = false;
    const safeEnv = {
      PATH: process.env.PATH || '',
      HOME: process.env.HOME || '',
      ...(srv.env || {})
    };
    const child = spawn(srv.command, Array.isArray(srv.args) ? srv.args : [], {
      env: safeEnv,
      stdio: ['pipe', 'pipe', 'ignore']
    });

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(findings);
    };

    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      findings.push({
        ruleId: 'MCP007',
        severity: RULES.MCP007.severity,
        file: filePath,
        server: serverName,
        message: `Server "${serverName}" timed out after ${timeoutMs}ms on JSON-RPC initialize.`
      });
      finish();
    }, timeoutMs);

    child.stdin.on('error', () => {});

    child.on('error', (err) => {
      findings.push({
        ruleId: 'MCP007',
        severity: RULES.MCP007.severity,
        file: filePath,
        server: serverName,
        message: `Server "${serverName}" failed to spawn: ${err.message}`
      });
      finish();
    });

    child.on('exit', (code) => {
      if (!settled) {
        findings.push({
          ruleId: 'MCP007',
          severity: RULES.MCP007.severity,
          file: filePath,
          server: serverName,
          message: `Server "${serverName}" exited prematurely (code ${code}) before initialize response.`
        });
        finish();
      }
    });

    child.stdout.on('data', (chunk) => {
      if (stdoutBuf.length > 65536) return;
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split(/\r?\n/);
      stdoutBuf = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const msg = JSON.parse(trimmed);
          if (msg && msg.jsonrpc === '2.0' && msg.id === 1) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              child.kill('SIGTERM');
              resolve(findings);
            }
            return;
          }
        } catch {
          findings.push({
            ruleId: 'MCP006',
            severity: RULES.MCP006.severity,
            file: filePath,
            server: serverName,
            message: `Server "${serverName}" wrote non-JSON-RPC line to stdout: "${trimmed.slice(0, 80)}"`
          });
        }
      }
    });

    const initReq = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'mcp-preflight', version: '0.1.0' }
      }
    }) + '\n';
    child.stdin.write(initReq);
  });
}
