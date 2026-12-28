export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/webhookguard-x402";
export const SERVICE_NAME = "WebhookGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://webhookguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/webhookguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/webhookguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/webhookguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "webhookguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditHandlerUsd: 0.002,
  auditHandlerAtomic: "2000",
  auditUrlUsd: 0.003,
  auditUrlAtomic: "3000",
  hardenUsd: 0.003,
  hardenAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "handler", scenario: "webhook_stripe_unverified", label: "Stripe Callback Missing Signature & Idempotency (BLOCK)" },
  { mode: "handler", scenario: "webhook_timing_raw_body_bug", label: "HMAC Timing Attack (===) + JSON.stringify(req.body) Bug (BLOCK)" },
  { mode: "handler", scenario: "webhook_replay_double_credit", label: "Missing Replay Window & Event ID Dedup Double-Credit (BLOCK)" },
  { mode: "handler", scenario: "webhook_outbound_ssrf_imds", label: "Outbound Webhook SSRF to 169.254.169.254 + Unsigned Dispatch (BLOCK)" },
  { mode: "handler", scenario: "webhook_hardened_baseline", label: "Hardened Raw-Body HMAC + timingSafeEqual + Idempotency (ALLOW)" },
  { mode: "harden", scenario: "webhook_stripe_unverified", label: "Auto-Harden Vulnerable Stripe / Svix Webhook Handler" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 Webhook Security Chaos Fixtures" },
];

export const WEBHOOKGUARD_GUIDES = [
  {
    slug: "stripe-raw-body-webhook-signature-bypass",
    title: "Stop Forged Stripe & LemonSqueezy Webhooks: Raw Body + Signature Verification",
    description:
      "Deterministic webhook firewall catching unverified checkout.session.completed handlers and JSON.stringify(req.body) raw-body corruption in under 5ms.",
    summary:
      "One webhook route that trusts req.body.type without stripe.webhooks.constructEvent() or breaks raw Buffer bytes with express.json() lets attackers mint free Pro upgrades with a single curl POST.",
    competitor: "Standard TypeScript / ESLint linters",
    competitorRule:
      "ESLint and tsc exit 0 on app.post('/webhooks/stripe', (req, res) => creditPlan(req.body)) with zero signature or raw-body checks.",
    pitfalls: [
      "Parsing req.body with app.use(express.json()) globally before the webhook route, destroying exact raw bytes needed for HMAC-SHA256 verification.",
      "Using JSON.stringify(req.body) as a fallback to verify Stripe or GitHub signatures, which silently rejects valid webhooks or enables parser differentials.",
      "Switching on req.body.type === 'checkout.session.completed' before validating the cryptographic signature header.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic webhook AST/regex scanner", "Manual security PR review"],
      ["Signature Rules", "Stripe, GitHub, Svix/Clerk, Slack, Shopify & Generic HMAC", "Syntax checks only"],
      ["Pricing", "$0.002 Base USDC per call or $19 MIT kit", "$300+/mo SaaS WAF"],
    ],
    faqs: [
      {
        q: "Why does JSON.stringify(req.body) break webhook signature verification?",
        a: "Webhook providers sign the exact raw UTF-8 byte sequence over the wire. Re-serializing parsed JSON alters whitespace, key order, and Unicode escaping, breaking HMAC digests.",
      },
      {
        q: "How do I preserve rawBody in Next.js App Router or Express?",
        a: "In Next.js Route Handlers use await req.text() or req.arrayBuffer(). In Express mount express.raw({ type: 'application/json', limit: '256kb' }) on the webhook path before express.json().",
      },
      {
        q: "Can WebhookGuard auto-patch a vulnerable webhook route?",
        a: "Yes. Call POST /api/webhook/harden or run webhookguard-x402 --harden to wrap your handler with raw-body verification, timingSafeEqual, timestamp checks, and idempotency.",
      },
      {
        q: "Which webhook providers are supported?",
        a: "Stripe, LemonSqueezy, GitHub, Clerk/Svix, Shopify, Slack, Discord, and custom HMAC-SHA256 / Ed25519 webhooks.",
      },
      {
        q: "Does WebhookGuard store uploaded code or webhook secrets?",
        a: "No. Everything runs statelessly in memory in under 5ms with zero database persistence.",
      },
    ],
  },
  {
    slug: "hmac-timing-attack-cryptographic-comparison",
    title: "Fix Webhook HMAC Timing Side-Channels: Replace === With crypto.timingSafeEqual",
    description:
      "Detect non-constant-time === signature string comparisons in Node.js, TypeScript, and Python webhook handlers before shipping.",
    summary:
      "Comparing hex or base64 webhook signatures with expected === signature leaks byte-by-byte digest prefixes through response timing variations—letting attackers forge valid HMACs without knowing your whsec_ secret.",
    competitor: "Naive manual HMAC snippet",
    competitorRule:
      "Boilerplate blog tutorials frequently use digest === headerSig instead of Buffer length checks + crypto.timingSafeEqual or Python hmac.compare_digest.",
    pitfalls: [
      "Comparing HMAC digests with === or !== instead of constant-time buffer comparison.",
      "Passing mismatched Buffer byte lengths straight into crypto.timingSafeEqual without checking bufA.length === bufB.length first (which throws RangeError 500).",
      "Ignoring sha256= prefixes or multi-signature Svix v1, headers before digest comparison.",
    ],
    rows: [
      ["Timing-Safe Guard", "Flags === / !== near signature/hmac and enforces timingSafeEqual", "Zero timing analysis"],
      ["Auto-Hardener", "Emits length-checked timingSafeEqual + compare_digest helper", "Manual crypto boilerplate"],
      ["Agent Access", "Remote MCP + Base x402 ($0.002) + zero-network CLI", "Expensive SAST seats"],
    ],
    faqs: [
      {
        q: "Why is === unsafe for comparing webhook HMAC signatures?",
        a: "Standard string equality short-circuits on the first mismatched byte, creating microsecond timing differences that statistical attacks can exploit to recover valid signatures.",
      },
      {
        q: "What happens if Buffer lengths differ in Node.js crypto.timingSafeEqual?",
        a: "crypto.timingSafeEqual throws ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH if buffers differ in length. Always verify a.length === b.length before calling timingSafeEqual.",
      },
      {
        q: "How does WebhookGuard check Python handlers?",
        a: "It flags == / != comparisons on signature variables and checks for hmac.compare_digest() usage.",
      },
      {
        q: "How much does an audit cost?",
        a: "Free on-page preview and CLI scans; x402 API calls cost $0.002 Base USDC, or $19 once for the 6-file MIT kit.",
      },
      {
        q: "Can AI coding agents run WebhookGuard via MCP?",
        a: "Yes. Connect via Streamable HTTP at https://webhookguard.psyverse.fun/mcp or npx -y github:gewenbo01-debug/webhookguard-x402 --stdio.",
      },
    ],
  },
  {
    slug: "webhook-replay-attack-idempotency-double-credit",
    title: "Stop Webhook Replay Attacks & Double-Crediting With Timestamp + Event ID Dedup",
    description:
      "Enforce 300-second timestamp tolerance and event.id / svix-id idempotency keys so replayed payment webhooks never double-credit balances.",
    summary:
      "Even with valid HMAC verification, replaying a legitimate captured webhook payload—or receiving normal Stripe/GitHub retries—doubles customer wallet credits or ships duplicate orders unless you enforce both timestamp windows and event ID deduplication.",
    competitor: "Signature-only webhook handler",
    competitorRule:
      "Signature checks prove the payload once came from Stripe or Svix, not that it is fresh or hasn't already been processed.",
    pitfalls: [
      "Parsing t= from Stripe-Signature or svix-timestamp without rejecting events older than 300 seconds.",
      "Crediting user accounts or minting licenses without storing event.id / svix-id / X-GitHub-Delivery in a unique constraint or idempotency store.",
      "Running slow LLM or multi-second database jobs inline before returning HTTP 200, triggering provider timeout retries.",
    ],
    rows: [
      ["Replay Defense", "Enforces 300s timestamp drift check + event ID dedup", "Signature check only"],
      ["Retry Resilience", "Flags blocking await before 200 ACK & missing body limit", "Timeouts & retry storms"],
      ["Self-Host Kit", "$19 MIT 6-file guard + CI gate", "Custom debugging per outage"],
    ],
    faqs: [
      {
        q: "How long should a webhook replay tolerance window be?",
        a: "Industry standard for Stripe, Slack, and Svix is 300 seconds (5 minutes) around current Unix time.",
      },
      {
        q: "Why do I need both timestamp tolerance and idempotency?",
        a: "Timestamp tolerance stops old captured requests after 5 minutes; event.id / svix-id idempotency stops duplicates arriving within those 5 minutes.",
      },
      {
        q: "Why should webhook handlers return HTTP 200 quickly?",
        a: "Stripe and GitHub abort connections after 5–10 seconds and retry repeatedly. Acknowledge receipt immediately after verification and enqueue heavy work.",
      },
      {
        q: "Can I run WebhookGuard in GitHub Actions?",
        a: "Yes. Run npx -y github:gewenbo01-debug/webhookguard-x402 --scan-dir . to fail CI when webhook routes trigger BLOCK.",
      },
      {
        q: "What is included in the $19 WebhookGuard Kit?",
        a: "Six MIT files: webhookEngine.js, stripe-raw-body-guard.ts, svix-github-hmac-verifier.ts, ssrf-outbound-dispatcher.ts, ci-webhookguard-gate.yml, and README.md.",
      },
    ],
  },
  {
    slug: "outbound-webhook-ssrf-imds-prevention",
    title: "Block Outbound Webhook SSRF Targeting 169.254.169.254 & Internal VPC Services",
    description:
      "Prevent user-configured webhook callback URLs from probing AWS IMDS credentials, localhost Redis, or private RFC1918 subnets.",
    summary:
      "Every SaaS that lets customers register custom webhook URLs becomes an open VPC proxy unless outbound dispatchers enforce HTTPS-only schemes, resolve DNS IPs against private/loopback/IMDS ranges, and disable blind 302 redirects.",
    competitor: "Bare URL prefix check (startsWith('https://'))",
    competitorRule:
      "Checking startsWith('https://') still fails when a public domain DNS-resolves to 127.0.0.1 or issues a 302 redirect to http://169.254.169.254/latest/meta-data/.",
    pitfalls: [
      "Passing customer-supplied webhookUrl values directly to fetch() or axios.post().",
      "Following HTTP 301/302 redirects automatically on outbound webhook delivery, bypassing initial hostname checks.",
      "Dispatching unsigned outbound payloads without X-Webhook-Signature, X-Webhook-Timestamp, and AbortSignal timeouts.",
    ],
    rows: [
      ["SSRF Defense", "Blocks RFC1918, loopback, link-local IMDS & 302 redirects", "Naive URL string check"],
      ["Signed Dispatch", "Adds t=...,v1=... HMAC + X-Webhook-Id + 5s timeout", "Unsigned raw POST"],
      ["Bundle Offer", "All 93 self-hosted security kits for $59 (save $1,908)", "Separate security vendors"],
    ],
    faqs: [
      {
        q: "How do attackers exploit outbound webhook features for SSRF?",
        a: "They register a webhook URL pointing to http://169.254.169.254, http://127.0.0.1:6379, or a domain whose DNS or 302 redirect resolves inside your VPC.",
      },
      {
        q: "Does WebhookGuard protect its own /api/webhook/audit-url probe?",
        a: "Yes. Every URL probe verifies public HTTPS hostnames, validates resolved DNS IPs against private/reserved CIDR ranges, disables redirects, and enforces strict timeouts.",
      },
      {
        q: "What headers should secure outbound webhooks include?",
        a: "Include X-Webhook-Id for receiver idempotency, X-Webhook-Timestamp, and X-Webhook-Signature (t=...,v1=...) computed with HMAC-SHA256 over `${ts}.${rawBody}`.",
      },
      {
        q: "Can AI agents call WebhookGuard without API keys?",
        a: "Yes. Free previews need zero auth, and paid x402 endpoints authenticate atomically via Base USDC PAYMENT-SIGNATURE headers.",
      },
      {
        q: "How do I unlock the $19 self-hosted kit?",
        a: "Send >= $19 USDC/USDT on Base, Arbitrum, Polygon, Ethereum, or Optimism (or PayPal $19) and verify the txHash on-page for instant ZIP download.",
      },
    ],
  },
  {
    slug: "webhook-secret-hygiene-payload-limits-checklist",
    title: "Enforce Webhook Secret Hygiene, Body Limits & Fast-Ack Queue Checklist",
    description:
      "Catch hardcoded whsec_ signing secrets, missing 256KB body parser caps, and spoofable header trust across Stripe, GitHub & Slack handlers.",
    summary:
      "Hardcoded whsec_ test/live secrets committed to handlers, unbounded body parsers vulnerable to JSON memory bombs, and trusting X-Forwarded-For instead of cryptographic HMACs routinely break SaaS billing pipelines.",
    competitor: "Default Express / Next.js handler boilerplate",
    competitorRule:
      "Copy-pasted webhook tutorials omit payload size limits, leave fallback whsec_ strings in source code, and await heavy DB/email calls before returning HTTP 200.",
    pitfalls: [
      "Hardcoding whsec_..., sk_live_..., ghp_..., or Slack signing secrets directly in webhook handler files.",
      "Accepting multi-megabyte unauthenticated webhook bodies without express.raw({ limit: '256kb' }) protection.",
      "Trusting spoofable IP/header flags (X-Forwarded-For, X-Webhook-Verified) instead of cryptographic HMAC verification.",
    ],
    rows: [
      ["Secret Scanner", "Catches whsec_, sk_live_, ghp_, xoxb- & Slack secrets", "No secret hygiene check"],
      ["DoS & Timeout Guard", "Enforces <=256KB body limit & fast 200 ACK pattern", "Unbounded blocking routes"],
      ["MCP + x402", "Official MCP Registry & Base USDC ($0.002)", "Ad-hoc manual audits"],
    ],
    faqs: [
      {
        q: "Why does WebhookGuard flag whsec_ strings in source code?",
        a: "Anyone with repo read access or leaked logs can forge valid Stripe/Svix webhook signatures using a hardcoded whsec_ secret. Always load it from process.env.",
      },
      {
        q: "What payload size limit is recommended for webhooks?",
        a: "Most payment and developer webhooks fit well under 256KB (1MB max). Capping body size prevents unauthenticated memory-exhaustion DoS.",
      },
      {
        q: "How do I test my repository locally?",
        a: "Run npx -y github:gewenbo01-debug/webhookguard-x402 --scan-dir . in your repo root; it exits 1 if any webhook route triggers BLOCK.",
      },
      {
        q: "Where can AI agents discover WebhookGuard?",
        a: "On Official MCP Registry (io.github.gewenbo01-debug/webhookguard-x402), x402scan, PayAPI Market, and https://webhookguard.psyverse.fun/.well-known/x402.json.",
      },
      {
        q: "What does the $59 Sovereign AI Bundle include?",
        a: "All 93 MIT self-hosted developer security, AI firewall, and agent-commerce kits at https://sovereign-ai.psyverse.fun (saving $1,908 vs buying separately).",
      },
    ],
  },
];
