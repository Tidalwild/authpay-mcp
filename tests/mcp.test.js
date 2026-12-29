import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateEd25519Keypair, signOfflineLicense, verifyOfflineLicense, verifyWebhookSignature } from '../src/crypto.mjs';

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../bin/authpay-mcp.mjs');

function runMcpSession(requests) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, 'serve'], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d.toString('utf8')));
    child.stderr.on('data', (d) => (err += d.toString('utf8')));
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) return reject(new Error(`exit ${code}: ${err}`));
      const lines = out.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
      resolve(lines);
    });
    for (const req of requests) child.stdin.write(`${JSON.stringify(req)}\n`);
    child.stdin.end();
  });
}

test('MCP stdio server responds to initialize, tools/list (7 tools), and all 7 tools/call', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'authpay-mcp-'));
  try {
    fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '4.19.0' } }));
    const ts = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed' });
    const secret = 'test_webhook_secret';
    const sig = `t=${ts},v1=${crypto.createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex')}`;

    const replies = await runMcpSession([
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'authpay_audit_project', arguments: { dir: tmp } } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'authpay_scaffold_auth', arguments: { provider: 'magic-link', dir: tmp, write: true } } },
      { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'authpay_scaffold_billing', arguments: { provider: 'stripe', dir: tmp, write: true } } },
      { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'authpay_scaffold_offline_license', arguments: { lang: 'both', dir: tmp, write: true } } },
      { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'authpay_verify_webhook_sig', arguments: { provider: 'stripe', rawBody: body, signatureHeader: sig, secret } } },
      { jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'authpay_env_checklist', arguments: { auth: 'clerk', billing: 'stripe' } } },
      { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'authpay_doctor', arguments: { dir: tmp } } },
    ]);

    assert.equal(replies[0].result.serverInfo.name, 'authpay-mcp');
    const tools = replies[1].result.tools;
    assert.equal(tools.length, 7);

    const parse = (idx) => JSON.parse(replies[idx].result.content[0].text);
    assert.equal(parse(2).ok, true);
    assert.ok(fs.existsSync(path.join(tmp, 'src/auth/magic-link.mjs')));
    assert.ok(fs.existsSync(path.join(tmp, 'src/billing/stripe-webhook.mjs')));
    assert.ok(fs.existsSync(path.join(tmp, 'src/license/offline-license.mjs')));
    assert.ok(fs.existsSync(path.join(tmp, 'src/license_check.rs')));
    assert.equal(parse(6).ok, true);
    assert.ok(parse(7).env_example.includes('STRIPE_WEBHOOK_SECRET='));
    const doc = parse(8);
    assert.equal(doc.ok, true);
    assert.equal(doc.max_score, 10);
    assert.ok(doc.score >= 8);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('authpay_doctor scores 10/10 for complete zero-dep magic-link + stripe setup', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'authpay-10-'));
  try {
    fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name: 'zero-dep-app', type: 'module' }));
    fs.writeFileSync(path.join(tmp, '.gitignore'), '.env\n');
    fs.writeFileSync(path.join(tmp, '.env.example'), 'STRIPE_WEBHOOK_SECRET=\n');
    fs.writeFileSync(path.join(tmp, 'README.md'), '# Zero Dep App\n');
    await runMcpSession([
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'authpay_scaffold_auth', arguments: { provider: 'magic-link', dir: tmp, write: true } } },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'authpay_scaffold_billing', arguments: { provider: 'stripe', dir: tmp, write: true } } },
    ]);
    const replies = await runMcpSession([
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'authpay_doctor', arguments: { dir: tmp } } },
    ]);
    const doc = JSON.parse(replies[0].result.content[0].text);
    assert.equal(doc.score, 10, JSON.stringify(doc.checks, null, 2));
    assert.equal(doc.ready_for_production, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('webhook verifier diagnoses body re-serialization and timestamp drift', () => {
  const secret = 'my_signing_secret';
  const now = Math.floor(Date.now() / 1000);
  const compact = '{"a":1,"b":2}';
  const spaced = '{ "a": 1, "b": 2 }';
  const sigCompact = `t=${now},v1=${crypto.createHmac('sha256', secret).update(`${now}.${compact}`).digest('hex')}`;

  const mutated = verifyWebhookSignature({ provider: 'stripe', rawBody: spaced, signatureHeader: sigCompact, secret, nowSecs: now });
  assert.equal(mutated.ok, false);
  assert.equal(mutated.reason, 'signature_mismatch');
  assert.ok(mutated.hint.includes('JSON.stringify'));

  const stale = verifyWebhookSignature({ provider: 'stripe', rawBody: compact, signatureHeader: sigCompact, secret, nowSecs: now + 900 });
  assert.equal(stale.ok, false);
  assert.equal(stale.reason, 'timestamp_outside_tolerance');

  const lsSig = crypto.createHmac('sha256', secret).update(compact).digest('hex');
  assert.equal(verifyWebhookSignature({ provider: 'lemon-squeezy', rawBody: compact, signatureHeader: lsSig, secret }).ok, true);

  const ghSig = `sha256=${crypto.createHmac('sha256', secret).update(compact).digest('hex')}`;
  assert.equal(verifyWebhookSignature({ provider: 'github', rawBody: compact, signatureHeader: ghSig, secret }).ok, true);
});

test('Ed25519 offline license round-trip, tamper reject, and expiry', () => {
  const kp = generateEd25519Keypair();
  const tok = signOfflineLicense(kp.seedHex, { tier: 'pro', seats: 1, expires_utc: '2028-01-01T00:00:00Z' });
  assert.equal(verifyOfflineLicense(tok, kp.pubHex, 'LIC1', '2026-12-01T00:00:00Z').ok, true);
  assert.equal(verifyOfflineLicense(tok, kp.pubHex, 'LIC1', '2029-01-01T00:00:00Z').reason, 'expired');
  const parts = tok.split('.');
  const sigBuf = Buffer.from(parts[2], 'base64url');
  sigBuf[0] ^= 0x01;
  const tampered = `${parts[0]}.${parts[1]}.${sigBuf.toString('base64url')}`;
  assert.equal(verifyOfflineLicense(tampered, kp.pubHex, 'LIC1', '2026-12-01T00:00:00Z').ok, false);
});
