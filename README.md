# WebhookGuard x402

[![WebhookGuard x402](https://webhookguard.psyverse.fun/badge.svg?scenario=webhook_stripe_unverified)](https://webhookguard.psyverse.fun/report?scenario=webhook_stripe_unverified)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/webhookguard-x402/badge.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/webhookguard-x402)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-webhookguard-x402-de3fb37c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-webhookguard-x402-de3fb37c)


Deterministic sub-5ms **Webhook & Payment Callback Security Firewall** via **x402 ($0.002–$0.003 Base USDC)**, **Streamable HTTP MCP**, and **zero-network CLI**.

## What It Catches (10 Deterministic Rules)

- **Forged Payment & Webhook Callbacks (`WHK-01`)**: `checkout.session.completed` / `invoice.paid` routes trusting `req.body` without cryptographic `constructEvent`, `createHmac`, or `svix.verify`.
- **HMAC Timing Side-Channels (`WHK-02`) & Raw-Body Corruption (`WHK-03`)**: Non-constant-time `===` comparisons instead of `crypto.timingSafeEqual`, plus `JSON.stringify(req.body)` or global `express.json()` breaking raw wire HMAC bytes.
- **Replay Double-Credits (`WHK-04` / `WHK-05`)**: Missing 300s timestamp tolerance (`t=` / `svix-timestamp`) and missing `event.id` / `svix-id` idempotency deduplication.
- **Outbound Webhook SSRF (`WHK-06`) & Hardcoded Secrets (`WHK-07`)**: Unvalidated callback `webhookUrl` hitting `169.254.169.254` / RFC1918 / `127.0.0.1` and leaked `whsec_...` / `sk_live_...` keys.
- **Spoofable Header Trust (`WHK-08`), Missing Body Limits / Slow-Ack Retry Storms (`WHK-09`) & Unsigned Outbound Dispatch (`WHK-10`)**.

## Links

- **Live Web & Docs:** [https://webhookguard.psyverse.fun](https://webhookguard.psyverse.fun)
- **Remote MCP (Streamable HTTP):** `https://webhookguard.psyverse.fun/mcp`
- **x402 Discovery:** [https://webhookguard.psyverse.fun/.well-known/x402.json](https://webhookguard.psyverse.fun/.well-known/x402.json)
- **OpenAPI 3.1:** [https://webhookguard.psyverse.fun/openapi.json](https://webhookguard.psyverse.fun/openapi.json)
- **All-93-Kit Hub ($59):** [https://sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Quick Start (Zero-Network CLI & Local MCP)

```bash
npx -y github:gewenbo01-debug/webhookguard-x402 --audit --sample
npx -y github:gewenbo01-debug/webhookguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/webhookguard-x402 --stdio
```

## Paid x402 Endpoints (Base Mainnet USDC)

- `POST /api/webhook/audit-handler` — `$0.002`
- `POST /api/webhook/audit-url` — `$0.003`
- `POST /api/webhook/harden` — `$0.003`
- `GET /api/webhook/fixtures` — `$0.002`

## License & Treasury

MIT License · Sovereign Treasury: `0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C` (`gewenbo.eth`) · [Payment Portal](https://psyverse.fun/payment)
