import crypto from 'node:crypto';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function timingSafeHexEq(a, b) {
  const cleanA = String(a ?? '').trim().toLowerCase();
  const cleanB = String(b ?? '').trim().toLowerCase();
  if (!cleanA || cleanA.length !== cleanB.length) return false;
  if (!/^[0-9a-f]+$/.test(cleanA) || !/^[0-9a-f]+$/.test(cleanB)) return false;
  return crypto.timingSafeEqual(Buffer.from(cleanA, 'hex'), Buffer.from(cleanB, 'hex'));
}

/**
 * Verifies Stripe, Lemon Squeezy, or GitHub webhook HMAC-SHA256 signatures
 * with actionable root-cause diagnostics (body mutation vs drift vs wrong secret).
 */
export function verifyWebhookSignature({
  provider,
  rawBody,
  signatureHeader,
  secret,
  toleranceSecs = 300,
  nowSecs = Math.floor(Date.now() / 1000),
}) {
  const prov = String(provider ?? '').toLowerCase();
  if (!secret) {
    return { ok: false, provider: prov, reason: 'missing_secret', hint: 'Set the webhook signing secret from your provider dashboard (not the API secret key).' };
  }
  if (!signatureHeader) {
    return { ok: false, provider: prov, reason: 'missing_signature_header', hint: 'Pass the exact raw signature header from the webhook request.' };
  }
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody ?? ''), 'utf8');

  if (prov === 'stripe') {
    const parts = String(signatureHeader).split(',').map((s) => s.trim());
    let timestamp = null;
    const v1s = [];
    for (const part of parts) {
      const idx = part.indexOf('=');
      if (idx < 0) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k === 't') timestamp = v;
      if (k === 'v1') v1s.push(v);
    }
    if (!timestamp || !/^\d+$/.test(timestamp)) {
      return { ok: false, provider: prov, reason: 'missing_timestamp', hint: 'Stripe-Signature must contain t=<unix_seconds>,v1=<hmac_hex>.' };
    }
    if (v1s.length === 0) {
      return { ok: false, provider: prov, reason: 'missing_v1_signature', hint: 'Stripe-Signature header is missing a v1 HMAC field.' };
    }
    const drift = nowSecs - Number(timestamp);
    if (Math.abs(drift) > toleranceSecs) {
      return {
        ok: false,
        provider: prov,
        reason: 'timestamp_outside_tolerance',
        drift_secs: drift,
        hint: `Webhook timestamp drifted by ${drift}s (tolerance: ±${toleranceSecs}s). Check server clock NTP sync or replay protection window.`,
      };
    }
    const signedPayload = Buffer.concat([Buffer.from(`${timestamp}.`, 'utf8'), bodyBuf]);
    const expected = crypto.createHmac('sha256', secret).update(signedPayload).digest('hex');
    if (v1s.some((sig) => timingSafeHexEq(sig, expected))) {
      return { ok: true, provider: prov, timestamp: Number(timestamp), drift_secs: drift, reason: null };
    }
    // Diagnose common mistake: JSON.stringify(JSON.parse(rawBody)) whitespace mutation.
    let hint = 'Ensure you verify against the exact raw request bytes BEFORE express.json() or req.json() parsing, and verify you used the endpoint whsec_ secret.';
    try {
      const reparsed = JSON.stringify(JSON.parse(bodyBuf.toString('utf8')));
      if (reparsed !== bodyBuf.toString('utf8')) {
        const alt = crypto.createHmac('sha256', secret).update(`${timestamp}.${reparsed}`).digest('hex');
        if (v1s.some((sig) => timingSafeHexEq(sig, alt))) {
          hint = 'ROOT CAUSE FOUND: Signature matched JSON.stringify(parsed), meaning middleware re-serialized your request body. Pass raw bytes!';
        }
      }
    } catch {
      // ignore non-json
    }
    return { ok: false, provider: prov, reason: 'signature_mismatch', expected_prefix: expected.slice(0, 8), hint };
  }

  if (prov === 'lemon-squeezy' || prov === 'lemonsqueezy') {
    const expected = crypto.createHmac('sha256', secret).update(bodyBuf).digest('hex');
    if (timingSafeHexEq(signatureHeader, expected)) {
      return { ok: true, provider: 'lemon-squeezy', reason: null };
    }
    return {
      ok: false,
      provider: 'lemon-squeezy',
      reason: 'signature_mismatch',
      expected_prefix: expected.slice(0, 8),
      hint: 'Verify X-Signature against the exact raw UTF-8 body using your Lemon Squeezy webhook signing secret.',
    };
  }

  if (prov === 'github') {
    const sigHex = String(signatureHeader).replace(/^sha256=/i, '').trim();
    const expected = crypto.createHmac('sha256', secret).update(bodyBuf).digest('hex');
    if (timingSafeHexEq(sigHex, expected)) {
      return { ok: true, provider: 'github', reason: null };
    }
    return {
      ok: false,
      provider: 'github',
      reason: 'signature_mismatch',
      expected_prefix: expected.slice(0, 8),
      hint: 'Verify X-Hub-Signature-256 (sha256=<hex>) against the exact raw request bytes.',
    };
  }

  return {
    ok: false,
    provider: prov,
    reason: 'unsupported_provider',
    hint: 'Supported providers: stripe, lemon-squeezy, github.',
  };
}

export function generateEd25519Keypair() {
  const seed = crypto.randomBytes(32);
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubDer = crypto.createPublicKey(privKey).export({ format: 'der', type: 'spki' });
  return {
    seedHex: seed.toString('hex'),
    pubHex: pubDer.subarray(ED25519_SPKI_PREFIX.length).toString('hex'),
  };
}

export function signOfflineLicense(seedHex, claims, prefix = 'LIC1') {
  const seed = Buffer.from(seedHex, 'hex');
  if (seed.length !== 32) throw new Error('Ed25519 seed must be 32 bytes (64 hex chars)');
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signingInput = `${prefix}.${payloadB64}`;
  const sigB64 = crypto.sign(null, Buffer.from(signingInput, 'ascii'), privKey).toString('base64url');
  return `${signingInput}.${sigB64}`;
}

export function verifyOfflineLicense(token, pubHex, prefix = 'LIC1', nowIso = new Date().toISOString()) {
  const parts = String(token ?? '').trim().split('.');
  if (parts.length !== 3 || parts[0] !== prefix) {
    return { ok: false, reason: 'invalid_format' };
  }
  const pub = Buffer.from(pubHex, 'hex');
  if (pub.length !== 32) return { ok: false, reason: 'invalid_pubkey_length' };
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, pub]),
    format: 'der',
    type: 'spki',
  });
  const sig = Buffer.from(parts[2], 'base64url');
  if (sig.length !== 64) return { ok: false, reason: 'invalid_signature_length' };
  if (!crypto.verify(null, Buffer.from(`${prefix}.${parts[1]}`, 'ascii'), pubKey, sig)) {
    return { ok: false, reason: 'signature_invalid' };
  }
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  if (claims.expires_utc && nowIso > claims.expires_utc) {
    return { ok: false, reason: 'expired', claims };
  }
  return { ok: true, reason: null, claims };
}
