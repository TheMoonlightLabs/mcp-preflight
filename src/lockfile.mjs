import crypto from 'node:crypto';
import fs from 'node:fs';

function canonicalJson(val) {
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return '[' + val.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(val).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(val[k])).join(',') + '}';
}

export function hashToolSchema(tool) {
  const payload = {
    name: tool?.name || '',
    description: tool?.description || '',
    inputSchema: tool?.inputSchema || {}
  };
  return crypto.createHash('sha256').update(canonicalJson(payload)).digest('hex');
}

export function createLockfile(serverToolsMap) {
  const servers = {};
  for (const [serverName, tools] of Object.entries(serverToolsMap || {})) {
    const toolHashes = {};
    for (const t of Array.isArray(tools) ? tools : []) {
      if (t?.name) toolHashes[t.name] = hashToolSchema(t);
    }
    servers[serverName] = { tools: toolHashes };
  }
  return { version: 1, servers };
}

export function verifyLockfile(lockfile, currentServerToolsMap, filePath = 'mcp-lock.json') {
  const findings = [];
  const lockedServers = lockfile?.servers || {};

  for (const [serverName, entry] of Object.entries(lockedServers)) {
    const expectedTools = entry?.tools || {};
    const actualList = Array.isArray(currentServerToolsMap?.[serverName]) ? currentServerToolsMap[serverName] : [];
    const actualMap = new Map(actualList.filter((t) => t?.name).map((t) => [t.name, hashToolSchema(t)]));

    for (const [toolName, expectedHash] of Object.entries(expectedTools)) {
      if (!actualMap.has(toolName)) {
        findings.push({
          ruleId: 'MCP008',
          severity: 'error',
          file: filePath,
          server: serverName,
          message: `Tool "${toolName}" on server "${serverName}" was removed since lockfile was pinned.`
        });
      } else if (actualMap.get(toolName) !== expectedHash) {
        findings.push({
          ruleId: 'MCP008',
          severity: 'error',
          file: filePath,
          server: serverName,
          message: `Tool "${toolName}" on server "${serverName}" drifted (description or inputSchema changed).`
        });
      }
    }

    for (const toolName of actualMap.keys()) {
      if (!(toolName in expectedTools)) {
        findings.push({
          ruleId: 'MCP008',
          severity: 'error',
          file: filePath,
          server: serverName,
          message: `New unpinned tool "${toolName}" appeared on server "${serverName}".`
        });
      }
    }
  }

  return findings;
}

export function readLockfile(lockPath) {
  return JSON.parse(fs.readFileSync(lockPath, 'utf8'));
}

export function writeLockfile(lockPath, lockObj) {
  fs.writeFileSync(lockPath, JSON.stringify(lockObj, null, 2) + '\n', 'utf8');
}
