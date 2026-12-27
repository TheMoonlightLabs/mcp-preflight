import { auditConfigObject } from './auditor.mjs';
import { verifyLockfile } from './lockfile.mjs';
import { toSarif } from './sarif.mjs';

export async function handleMcpPreflightRequest(request) {
  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ ok: false, error: 'Method not allowed; use POST' }), {
      status: 405,
      headers: { 'content-type': 'application/json' }
    });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ ok: false, error: 'Invalid JSON body' }), {
      status: 400,
      headers: { 'content-type': 'application/json' }
    });
  }

  const findings = [];
  if (body?.config && typeof body.config === 'object') {
    findings.push(...auditConfigObject(body.config, body.file || 'mcp.json'));
  }
  if (body?.lockfile && body?.tools && typeof body.lockfile === 'object' && typeof body.tools === 'object') {
    findings.push(...verifyLockfile(body.lockfile, body.tools, body.lockFileName || 'mcp-lock.json'));
  }

  const format = body?.format === 'sarif' ? 'sarif' : 'json';
  const payload = format === 'sarif'
    ? toSarif(findings, '0.2.0')
    : { ok: true, count: findings.length, findings };

  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: { 'content-type': 'application/json' }
  });
}
