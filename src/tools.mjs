import fs from 'node:fs';
import path from 'node:path';
import { verifyWebhookSignature } from './crypto.mjs';
import { authTemplates, billingTemplates, offlineLicenseTemplates } from './templates.mjs';

const IGNORE_DIRS = new Set(['node_modules', '.git', 'target', 'dist', 'build', '.next', '.venv']);

function safeTargetPath(baseDir, relPath) {
  const clean = String(relPath ?? '').replace(/\\/g, '/').trim();
  if (!clean || clean.includes('\0') || path.isAbsolute(clean) || clean.split('/').includes('..')) {
    throw new Error(`Unsafe relative path refused: ${relPath}`);
  }
  const base = path.resolve(baseDir);
  const full = path.resolve(base, clean);
  if (!full.startsWith(base + path.sep)) {
    throw new Error(`Path traversal refused: ${relPath}`);
  }
  return full;
}

function scanFiles(dir, maxFiles = 120) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  function walk(cur) {
    if (out.length >= maxFiles) return;
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      if (out.length >= maxFiles) return;
      if (IGNORE_DIRS.has(ent.name)) continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile()) out.push(full);
    }
  }
  walk(dir);
  return out;
}

export function auditProject(dirInput = '.') {
  const dir = path.resolve(dirInput);
  if (!fs.existsSync(dir)) return { ok: false, error: `Directory not found: ${dir}` };
  const pkgPath = path.join(dir, 'package.json');
  const pkg = fs.existsSync(pkgPath) ? JSON.parse(fs.readFileSync(pkgPath, 'utf8')) : null;
  const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };

  const frameworks = [];
  if (deps.next) frameworks.push('nextjs');
  if (deps.express) frameworks.push('express');
  if (deps.fastify) frameworks.push('fastify');
  if (deps.hono) frameworks.push('hono');
  if (fs.existsSync(path.join(dir, 'Cargo.toml'))) frameworks.push('rust');
  if (fs.existsSync(path.join(dir, 'pyproject.toml'))) frameworks.push('python');
  if (fs.existsSync(path.join(dir, 'go.mod'))) frameworks.push('go');

  const detectedAuth = [];
  for (const [k, label] of [
    ['@clerk/nextjs', 'clerk'],
    ['@supabase/supabase-js', 'supabase'],
    ['@supabase/ssr', 'supabase'],
    ['better-auth', 'better-auth'],
    ['next-auth', 'next-auth'],
  ]) {
    if (deps[k] && !detectedAuth.includes(label)) detectedAuth.push(label);
  }

  const detectedBilling = [];
  for (const [k, label] of [
    ['stripe', 'stripe'],
    ['@lemonsqueezy/lemonsqueezy.js', 'lemon-squeezy'],
    ['@paddle/paddle-node-sdk', 'paddle'],
  ]) {
    if (deps[k] && !detectedBilling.includes(label)) detectedBilling.push(label);
  }

  const files = scanFiles(dir);
  const findings = [];
  let hasWebhookVerification = false;
  let hasIdempotency = false;

  for (const full of files) {
    const rel = path.relative(dir, full).replace(/\\/g, '/');
    const ext = path.extname(rel).toLowerCase();
    if (!['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.rs', '.py'].includes(ext)) continue;
    let body = '';
    try {
      body = fs.readFileSync(full, 'utf8');
    } catch {
      continue;
    }
    if (/constructEvent|Stripe-Signature|verifyStripeSignature|X-Signature|timingSafeEqual/i.test(body)) {
      hasWebhookVerification = true;
    }
    if (/seenEvents|event\.id|idempotenc|processed_events/i.test(body)) {
      hasIdempotency = true;
    }
    if (/issueMagicToken|verifyMagicToken|createSessionCookie|magic-link/i.test(body) && !detectedAuth.includes('magic-link')) {
      detectedAuth.push('magic-link');
    }
    if (/verifyStripeSignature|verifyStripeWebhook|handleStripeWebhook|stripe-signature/i.test(body) && !detectedBilling.includes('stripe')) {
      detectedBilling.push('stripe');
    }
    if (/handleLemonWebhook/i.test(body) && !detectedBilling.includes('lemon-squeezy')) {
      detectedBilling.push('lemon-squeezy');
    }
    if (/handlePaddleWebhook/i.test(body) && !detectedBilling.includes('paddle')) {
      detectedBilling.push('paddle');
    }
    const nonComment = body
      .split(/\r?\n/)
      .filter((line) => !/^\s*(\/\/|#|\/\*|\*)/.test(line))
      .join('\n');
    if (/searchParams\.get\(['"]success['"]\)|\?success=true/i.test(nonComment) && !/cancel_url|success_url/i.test(nonComment)) {
      findings.push({ severity: 'high', file: rel, issue: 'Possible client-side trust of ?success=true query parameter instead of server-verified webhook entitlement.' });
    }
    const liveSecretRe = new RegExp(`(?:${['sk', 'live'].join('_')}_[A-Za-z0-9]{10,}|${['whsec', ''].join('_')}[A-Za-z0-9]{16,})`);
    if (liveSecretRe.test(body)) {
      findings.push({ severity: 'critical', file: rel, issue: 'Hardcoded live payment key or webhook secret pattern detected.' });
    }
  }

  const gitignorePath = path.join(dir, '.gitignore');
  const gitignore = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
  const envIgnored = /^\.env\b/m.test(gitignore);
  if (!envIgnored && fs.existsSync(path.join(dir, '.env'))) {
    findings.push({ severity: 'critical', file: '.env', issue: '.env exists but is not listed in .gitignore.' });
  }

  return {
    ok: true,
    directory: dir,
    frameworks,
    detected_auth: detectedAuth,
    detected_billing: detectedBilling,
    has_webhook_verification: hasWebhookVerification,
    has_idempotency: hasIdempotency,
    env_gitignored: envIgnored,
    findings,
  };
}

function writeScaffoldFiles(dir, files, write, overwrite) {
  const results = [];
  for (const [rel, content] of Object.entries(files)) {
    if (!write) {
      results.push({ path: rel, action: 'preview', bytes: Buffer.byteLength(content, 'utf8'), content });
      continue;
    }
    const full = safeTargetPath(dir, rel);
    if (fs.existsSync(full) && !overwrite) {
      results.push({ path: rel, action: 'skipped_exists' });
      continue;
    }
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
    results.push({ path: rel, action: 'written', bytes: Buffer.byteLength(content, 'utf8') });
  }
  return results;
}

export function scaffoldAuth({ provider = 'magic-link', dir = '.', write = false, overwrite = false }) {
  const tpl = authTemplates(provider);
  return {
    ok: true,
    provider,
    write,
    env_required: tpl.env,
    files: writeScaffoldFiles(dir, tpl.files, write, overwrite),
  };
}

export function scaffoldBilling({ provider = 'stripe', dir = '.', write = false, overwrite = false }) {
  const tpl = billingTemplates(provider);
  return {
    ok: true,
    provider,
    write,
    env_required: tpl.env,
    files: writeScaffoldFiles(dir, tpl.files, write, overwrite),
  };
}

export function scaffoldOfflineLicense({ lang = 'both', dir = '.', write = false, overwrite = false }) {
  const files = offlineLicenseTemplates(lang);
  return {
    ok: true,
    lang,
    write,
    env_required: ['LICENSE_ED25519_SEED_HEX=', 'LICENSE_ED25519_PUBKEY_HEX='],
    files: writeScaffoldFiles(dir, files, write, overwrite),
  };
}

export function envChecklist({ auth = 'clerk', billing = 'stripe' }) {
  const a = authTemplates(auth);
  const b = billingTemplates(billing);
  const vars = [...new Set([...a.env, ...b.env])];
  return {
    ok: true,
    auth,
    billing,
    env_example: vars.join('\n') + '\n',
    go_live_checklist: [
      'Confirm .env and *.seed.hex are in .gitignore before committing.',
      'Use separate Test Mode and Live Mode webhook signing secrets.',
      'Verify webhook endpoints consume raw request bytes BEFORE JSON middleware.',
      'Store processed webhook event IDs in a unique database column for idempotency.',
      'Grant paid access from verified webhook/subscription state — never from ?success=true redirects.',
      'Configure Customer Portal return URLs and test subscription cancellation + renewal webhooks.',
      'Run `authpay-mcp doctor` and confirm score >= 8/10 before accepting live cards.',
    ],
  };
}

export function runDoctor(dirInput = '.') {
  const audit = auditProject(dirInput);
  if (!audit.ok) return audit;
  const checks = [
    { name: 'gitignore_protects_env', pass: audit.env_gitignored || !fs.existsSync(path.join(audit.directory, '.env')), fix: 'Add `.env` to `.gitignore`.' },
    { name: 'no_hardcoded_live_secrets', pass: !audit.findings.some((f) => f.severity === 'critical' && f.file !== '.env'), fix: 'Rotate and move secrets to environment variables.' },
    { name: 'no_unsafe_success_redirect_trust', pass: !audit.findings.some((f) => f.issue.includes('?success=true')), fix: 'Verify entitlements from webhook/server state.' },
    { name: 'webhook_signature_verification_present', pass: audit.has_webhook_verification, fix: 'Scaffold raw-body HMAC webhook handler with `authpay_scaffold_billing`.' },
    { name: 'webhook_idempotency_present', pass: audit.has_idempotency, fix: 'Track processed event IDs (`event.id`) to reject duplicate deliveries.' },
    { name: 'auth_layer_detected', pass: audit.detected_auth.length > 0, fix: 'Run `authpay_scaffold_auth` for Clerk, Supabase, Better Auth, or magic links.' },
    { name: 'billing_layer_detected', pass: audit.detected_billing.length > 0, fix: 'Run `authpay_scaffold_billing` for Stripe, Lemon Squeezy, or Paddle.' },
    { name: 'env_example_present', pass: fs.existsSync(path.join(audit.directory, '.env.example')), fix: 'Generate `.env.example` using `authpay_env_checklist`.' },
    { name: 'security_md_or_docs_present', pass: fs.existsSync(path.join(audit.directory, 'README.md')), fix: 'Document setup & webhook URLs in `README.md`.' },
    { name: 'project_manifest_present', pass: fs.existsSync(path.join(audit.directory, 'package.json')) || fs.existsSync(path.join(audit.directory, 'Cargo.toml')) || fs.existsSync(path.join(audit.directory, 'pyproject.toml')) || fs.existsSync(path.join(audit.directory, 'go.mod')), fix: 'Initialize a project manifest.' },
  ];
  const score = checks.filter((c) => c.pass).length;
  return {
    ok: true,
    directory: audit.directory,
    score,
    max_score: checks.length,
    ready_for_production: score >= 8 && !audit.findings.some((f) => f.severity === 'critical'),
    checks,
    critical_findings: audit.findings.filter((f) => f.severity === 'critical'),
  };
}

export const TOOL_DEFINITIONS = [
  {
    name: 'authpay_audit_project',
    description: 'Scan a project directory for frameworks, auth/billing SDKs, missing raw-body webhook checks, .env leaks, and unsafe ?success=true client trusts.',
    inputSchema: {
      type: 'object',
      properties: { dir: { type: 'string', description: 'Project directory path (default ".").' } },
    },
  },
  {
    name: 'authpay_scaffold_auth',
    description: 'Generate clean, ready-to-wire authentication code for clerk, supabase, better-auth, or magic-link (preview by default; pass write: true to save).',
    inputSchema: {
      type: 'object',
      properties: {
        provider: { type: 'string', enum: ['clerk', 'supabase', 'better-auth', 'magic-link'] },
        dir: { type: 'string' },
        write: { type: 'boolean' },
        overwrite: { type: 'boolean' },
      },
      required: ['provider'],
    },
  },
  {
    name: 'authpay_scaffold_billing',
    description: 'Generate raw-body HMAC verified webhook + idempotency + entitlement helpers for stripe, lemon-squeezy, or paddle.',
    inputSchema: {
      type: 'object',
      properties: {
        provider: { type: 'string', enum: ['stripe', 'lemon-squeezy', 'paddle'] },
        dir: { type: 'string' },
        write: { type: 'boolean' },
        overwrite: { type: 'boolean' },
      },
      required: ['provider'],
    },
  },
  {
    name: 'authpay_scaffold_offline_license',
    description: 'Generate RFC-8032 Ed25519 offline license signer/verifier code for node, rust, or both.',
    inputSchema: {
      type: 'object',
      properties: {
        lang: { type: 'string', enum: ['node', 'rust', 'both'] },
        dir: { type: 'string' },
        write: { type: 'boolean' },
        overwrite: { type: 'boolean' },
      },
    },
  },
  {
    name: 'authpay_verify_webhook_sig',
    description: 'Verify and diagnose Stripe, Lemon Squeezy, or GitHub HMAC-SHA256 webhook signatures (detects body re-serialization, timestamp drift, and wrong secrets).',
    inputSchema: {
      type: 'object',
      properties: {
        provider: { type: 'string', enum: ['stripe', 'lemon-squeezy', 'github'] },
        rawBody: { type: 'string' },
        signatureHeader: { type: 'string' },
        secret: { type: 'string' },
        toleranceSecs: { type: 'number' },
      },
      required: ['provider', 'rawBody', 'signatureHeader', 'secret'],
    },
  },
  {
    name: 'authpay_env_checklist',
    description: 'Produce a complete .env.example template and Test-to-Live go-live checklist for the selected auth and billing providers.',
    inputSchema: {
      type: 'object',
      properties: {
        auth: { type: 'string', enum: ['clerk', 'supabase', 'better-auth', 'magic-link'] },
        billing: { type: 'string', enum: ['stripe', 'lemon-squeezy', 'paddle'] },
      },
    },
  },
  {
    name: 'authpay_doctor',
    description: 'Run a 10-point auth, secret-hygiene, and payment webhook readiness audit returning a score and exact fixes.',
    inputSchema: {
      type: 'object',
      properties: { dir: { type: 'string', description: 'Project directory path (default ".").' } },
    },
  },
];

export function callTool(name, args = {}) {
  switch (name) {
    case 'authpay_audit_project':
      return auditProject(args.dir ?? '.');
    case 'authpay_scaffold_auth':
      return scaffoldAuth(args);
    case 'authpay_scaffold_billing':
      return scaffoldBilling(args);
    case 'authpay_scaffold_offline_license':
      return scaffoldOfflineLicense(args);
    case 'authpay_verify_webhook_sig':
      return verifyWebhookSignature(args);
    case 'authpay_env_checklist':
      return envChecklist(args);
    case 'authpay_doctor':
      return runDoctor(args.dir ?? '.');
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}
