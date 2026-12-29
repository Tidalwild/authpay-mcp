# AuthPay-MCP

**One-click MCP server & CLI that eliminates the pain of setting up login, subscriptions, webhook verification, and offline Ed25519 licensing.**

- **Zero runtime dependencies** (pure Node.js `>=20` ESM + `node:crypto`)
- **7 MCP tools** over stdio JSON-RPC (newline-delimited & `Content-Length` framed)
- **Cross-platform** (macOS, Linux, Windows)
- **Apache-2.0**

## Quickstart (1-Click MCP Config)

Add this block to your MCP client config (Antigravity, Cursor, Claude Code, or Codex):

```json
{
  "mcpServers": {
    "authpay": {
      "command": "npx",
      "args": ["-y", "github:Tidalwild/authpay-mcp", "serve"]
    }
  }
}
```

## Included Tools

| Tool | What it does |
|---|---|
| `authpay_audit_project` | Detects framework, auth/billing SDKs, missing raw-body webhook checks, `.env` leaks, and unsafe `?success=true` client trusts |
| `authpay_scaffold_auth` | Generates clean auth starter code for `clerk`, `supabase`, `better-auth`, or zero-dep `magic-link` (dry-run preview by default) |
| `authpay_scaffold_billing` | Generates raw-body HMAC verified webhooks + idempotent ledger + entitlement helpers for `stripe`, `lemon-squeezy`, or `paddle` |
| `authpay_scaffold_offline_license` | Generates RFC-8032 Ed25519 offline license signer/verifier code for `node`, `rust`, or `both` |
| `authpay_verify_webhook_sig` | Diagnoses why Stripe / Lemon Squeezy / GitHub HMAC-SHA256 verification failed (re-serialized JSON body, timestamp drift, or wrong secret) |
| `authpay_env_checklist` | Generates `.env.example` + Test-to-Live go-live checklist |
| `authpay_doctor` | 10-point security & billing readiness audit returning a score + exact fixes |

## CLI Usage

```bash
npx -y github:Tidalwild/authpay-mcp doctor .
npx -y github:Tidalwild/authpay-mcp checklist --auth clerk --billing stripe
npx -y github:Tidalwild/authpay-mcp verify-webhook --provider stripe --body '{"id":"evt_1"}' --sig 't=...,v1=...' --secret 'whsec_...'
```

## License

Apache License, Version 2.0.
