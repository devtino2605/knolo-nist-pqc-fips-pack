import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const knoloRepo = process.env.KNOLO_CORE_ROOT
  ? path.resolve(process.env.KNOLO_CORE_ROOT)
  : path.resolve(here, '../knolo-core');

const cliBin = existsSync(path.join(here, 'node_modules/@knolo/cli/bin/knolo.mjs'))
  ? path.join(here, 'node_modules/@knolo/cli/bin/knolo.mjs')
  : path.join(knoloRepo, 'packages/cli/bin/knolo.mjs');
const mcpBin = existsSync(path.join(here, 'node_modules/@knolo/mcp/bin/knolo-mcp.mjs'))
  ? path.join(here, 'node_modules/@knolo/mcp/bin/knolo-mcp.mjs')
  : path.join(knoloRepo, 'packages/mcp/bin/knolo-mcp.mjs');

const verifyDir = path.join(here, 'verification');
const imagePath = path.join(verifyDir, 'skills.v5');
const policyPath = path.join(verifyDir, 'policy.json');
const pinsPath = path.join(verifyDir, 'pins.json');

function runCli(args) {
  return spawnSync(process.execPath, [cliBin, ...args], {
    cwd: here,
    encoding: 'utf8',
  });
}

function parseToolResult(result) {
  const text = result.content?.find((part) => part.type === 'text')?.text ?? '';
  const payload = result.structuredContent ?? JSON.parse(text);
  assert.equal(typeof payload, 'object');
  return payload;
}

const bytes = readFileSync(imagePath);
const byteSha256 = createHash('sha256').update(bytes).digest('hex');
const pins = JSON.parse(readFileSync(pinsPath, 'utf8'));
const stateRoot = pins.scopes.skills.stateRoot;

assert.equal(byteSha256, pins.scopes.skills.sha256, 'skills.v5 sha256 pin');
assert.match(stateRoot, /^sha256-[a-f0-9]{64}$/);
if (existsSync(path.join(here, 'README.md'))) {
  const readme = readFileSync(path.join(here, 'README.md'), 'utf8');
  assert.ok(readme.includes(byteSha256), 'README documents the current image sha256');
  assert.ok(readme.includes(stateRoot), 'README documents the current stateRoot');
}
assert.ok(existsSync(mcpBin), 'Locate @knolo/mcp bin before running verification');

const tmp = mkdtempSync(path.join(os.tmpdir(), 'knolo-nist-pqc-verify-'));
const auditDir = path.join(tmp, 'audit');
const configPath = path.join(tmp, 'knolo-mcp.json');
const config = {
  agentId: 'pqc-readiness-audit',
  auditDir,
  mounts: [
    {
      id: 'skills',
      path: imagePath,
      sha256: byteSha256,
      stateRoot,
      policyPath,
      agents: ['pqc-readiness-audit'],
      principal: 'box:reader',
    },
  ],
};
mkdirSync(auditDir, { recursive: true });
writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`);

const child = spawn(process.execPath, [mcpBin, '--config', configPath], {
  cwd: here,
  stdio: ['pipe', 'pipe', 'pipe'],
});
const pending = new Map();
let nextId = 1;
let stderr = '';
child.stderr.setEncoding('utf8');
child.stderr.on('data', (chunk) => {
  stderr += chunk;
});
const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
rl.on('line', (line) => {
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return;
  }
  const entry = pending.get(message.id);
  if (!entry) return;
  pending.delete(message.id);
  clearTimeout(entry.timer);
  if (message.error) entry.reject(new Error(JSON.stringify(message.error)));
  else entry.resolve(message.result);
});

function request(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`Timed out waiting for MCP ${method}\n${stderr}`));
    }, 15000);
    pending.set(id, { resolve, reject, timer });
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
  });
}

function notify(method, params = {}) {
  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
}

const query = 'ML-DSA-65 signature byte length Dilithium3 c_tilde domain separation';

try {
  await request('initialize', {
    protocolVersion: '2025-03-26',
    capabilities: {},
    clientInfo: { name: 'knolo-nist-pqc-fips-pack', version: '1.0.0' },
  });
  notify('notifications/initialized');
  const listed = await request('tools/list');
  const names = (listed.tools ?? []).map((tool) => tool.name).sort();
  for (const name of ['knolo_get', 'knolo_search', 'knolo_status', 'knolo_verify']) {
    assert.ok(names.includes(name), `MCP server exposes ${name}`);
  }

  const searchResult = await request('tools/call', {
    name: 'knolo_search',
    arguments: { query, limit: 5 },
  });
  assert.ok(!searchResult.isError, JSON.stringify(searchResult));
  const search = parseToolResult(searchResult);
  assert.ok(Array.isArray(search.hits) && search.hits.length > 0, 'MCP search returns hits');
  const receiptId = search.receipts?.[0]?.receiptId ?? search.hits[0]?.receiptId;
  assert.match(receiptId ?? '', /^qr_/, 'MCP search returns a query receipt id');

  const rawReceipt = JSON.parse(readFileSync(path.join(auditDir, `${receiptId}.json`), 'utf8'));
  assert.equal(rawReceipt.version, 'openclaw-knolo-query-v1');
  assert.equal(rawReceipt.byteSha256, byteSha256);
  assert.equal(rawReceipt.stateRoot, stateRoot);

  const bundleOut = path.join(tmp, 'search.receipt.json');
  const exported = runCli([
    'receipt', 'export', receiptId,
    '--config', configPath,
    '--redact',
    '--out', bundleOut,
  ]);
  assert.equal(exported.status, 0, exported.stderr || exported.stdout);

  const verified = runCli(['receipt', 'verify', bundleOut, '--pack', imagePath]);
  assert.equal(verified.status, 0, verified.stderr);
  const verifyReport = JSON.parse(verified.stdout);
  assert.equal(verifyReport.ok, true);
  assert.equal(verifyReport.integrity, 'record-and-replay');
  assert.equal(verifyReport.redactedCaller, true);
  assert.equal(verifyReport.byteSha256, byteSha256);
  assert.equal(verifyReport.stateRoot, stateRoot);

  const cited = runCli(['receipt', 'cite', bundleOut, '--pack', imagePath]);
  assert.equal(cited.status, 0, cited.stderr);
  const citeReport = JSON.parse(cited.stdout);
  assert.equal(citeReport.version, 'knolo-verified-answer-v1');
  assert.equal(citeReport.pack.byteSha256, byteSha256);
  assert.equal(citeReport.pack.stateRoot, stateRoot);

  const tamperedPath = path.join(tmp, 'tampered.receipt.json');
  const tamperedBundle = JSON.parse(readFileSync(bundleOut, 'utf8'));
  tamperedBundle.pack.byteSha256 = '0'.repeat(64);
  writeFileSync(tamperedPath, `${JSON.stringify(tamperedBundle, null, 2)}\n`);
  const tampered = runCli(['receipt', 'verify', tamperedPath, '--pack', imagePath]);
  assert.notEqual(tampered.status, 0, 'tampered bundle must fail verify');
  assert.match(tampered.stderr, /receipt bundle pack byte digest mismatch/i);

  if (process.argv.includes('--save-sample')) {
    writeFileSync(
      path.join(verifyDir, 'sample-receipt.bundle.json'),
      readFileSync(bundleOut, 'utf8')
    );
    writeFileSync(
      path.join(verifyDir, 'sample-verify-cite.json'),
      `${JSON.stringify({ verifyReport, citeReport }, null, 2)}\n`
    );
  }

  console.log(JSON.stringify({
    ok: true,
    query,
    mcpTools: names,
    hitCount: search.hits.length,
    receiptId,
    byteSha256,
    stateRoot,
    bundleSha256: citeReport.bundleSha256,
    verifyOk: verifyReport.ok,
    tamperedRejected: tampered.status !== 0,
    tamperFailure: tampered.stderr.trim(),
  }, null, 2));
} finally {
  for (const entry of pending.values()) clearTimeout(entry.timer);
  rl.close();
  child.kill();
  rmSync(tmp, { recursive: true, force: true });
}
