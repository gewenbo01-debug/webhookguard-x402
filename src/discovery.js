import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
  WEBHOOKGUARD_GUIDES,
} from "./config.js";
import {
  generateWebhookFixtures,
  getSampleHardenPlan,
  getSampleWebhookAudit,
} from "./webhookEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/webhook/audit-handler`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic webhook handler firewall: catches missing Stripe/Svix/GitHub signatures, === timing attacks, raw-body loss, replay windows & idempotency gaps ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditHandlerAtomic,
        "Webhook handler HMAC, raw-body & replay security audit ($0.002 Base USDC)",
        `${baseUrl}/api/webhook/audit-handler`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/webhook/audit-url`,
      pricing: "$0.003 USDC (Base)",
      description:
        "SSRF-safe live HTTPS webhook callback endpoint probe testing unsigned POST rejection, HSTS & latency ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.auditUrlAtomic,
        "SSRF-safe live HTTPS webhook endpoint probe ($0.003 Base USDC)",
        `${baseUrl}/api/webhook/audit-url`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/webhook/harden`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Auto-patch Stripe/Svix/GitHub/outbound webhook code with raw-body timingSafeEqual, 300s replay guard, idempotency & DNS SSRF protection ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenAtomic,
        "Deterministic webhook handler & dispatcher auto-hardener ($0.003 Base USDC)",
        `${baseUrl}/api/webhook/harden`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/webhook/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated Stripe forgery, HMAC timing attack, replay double-credit & outbound SSRF chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated webhook security chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/webhook/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic Webhook & Payment Callback Security Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/handler`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Webhook & payment callback firewall catching forged Stripe/GitHub/Svix signatures, === timing attacks, raw-body loss, replay double-credits & outbound SSRF via x402 ($0.002), MCP & CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/webhook/audit-handler", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditHandlerAtomic },
        { path: "/api/webhook/audit-url", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.auditUrlAtomic },
        { path: "/api/webhook/harden", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenAtomic },
        { path: "/api/webhook/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleAudit = getSampleWebhookAudit("webhook_stripe_unverified");
  const sampleHarden = getSampleHardenPlan("webhook_stripe_unverified");
  const sampleFixtures = generateWebhookFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic Webhook & Payment Callback Security Firewall catching missing HMAC signatures, === timing attacks, raw-body loss, replay double-credits & outbound SSRF via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/handler, /api/sample/timing, /api/sample/harden, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 WebhookGuard Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/handler": {
        get: {
          operationId: "getSampleHandlerAudit",
          summary: "Free calibrated Stripe webhook signature bypass audit sample",
          security: [],
          responses: { "200": { description: "Deterministic webhook handler audit JSON" } },
        },
      },
      "/api/sample/timing": {
        get: {
          operationId: "getSampleTimingAudit",
          summary: "Free calibrated HMAC timing attack & raw-body loss audit sample",
          security: [],
          responses: { "200": { description: "Deterministic timing/raw-body audit JSON" } },
        },
      },
      "/api/sample/harden": {
        get: {
          operationId: "getSampleWebhookHarden",
          summary: "Free calibrated webhook auto-hardening plan",
          security: [],
          responses: { "200": { description: "Pre/post audit + hardened code" } },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleWebhookFixtures",
          summary: "Free calibrated 5-scenario webhook security chaos fixtures",
          security: [],
          responses: { "200": { description: "5 chaos webhook handlers with expected findings" } },
        },
      },
      "/api/webhook/audit-handler": {
        post: {
          operationId: "auditWebhookHandlerPaid",
          summary: "Audit Stripe/GitHub/Svix/Slack inbound or outbound webhook code ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditHandlerAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditHandlerUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: "app.post('/api/webhooks/stripe', (req, res) => upgrade(req.body));",
                  filename: "stripe-webhook.ts",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Audit report JSON",
              content: { "application/json": { example: sampleAudit } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/webhook/audit-url": {
        post: {
          operationId: "auditWebhookUrlPaid",
          summary: "Probe public HTTPS webhook URL for unsigned POST acceptance & HSTS ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditUrlAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditUrlUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    url: { type: "string", format: "uri" },
                  },
                },
                example: { url: "https://webhookguard.psyverse.fun/api/webhook/audit-handler" },
              },
            },
          },
          responses: {
            "200": { description: "Live endpoint probe JSON" },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/webhook/harden": {
        post: {
          operationId: "hardenWebhookPaid",
          summary: "Auto-harden webhook handler or outbound dispatcher ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.hardenAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.hardenUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: "app.post('/api/webhooks/stripe', (req, res) => upgrade(req.body));",
                  filename: "stripe-webhook.ts",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Auto-hardening plan JSON",
              content: { "application/json": { example: sampleHarden } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/webhook/fixtures": {
        get: {
          operationId: "getWebhookFixturesPaid",
          summary: "Generate 5 calibrated webhook security chaos fixtures ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.fixturesAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.fixturesUsd), currency: "USD" },
          },
          parameters: [
            {
              name: "scenario",
              in: "query",
              required: false,
              schema: { type: "string", default: "all" },
            },
          ],
          responses: {
            "200": {
              description: "Calibrated webhook security fixtures JSON",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic sub-5ms Webhook & Payment Callback Security Firewall via x402 ($0.002 Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Endpoints
- FREE GET ${baseUrl}/api/health
- FREE GET ${baseUrl}/api/sample/handler
- FREE GET ${baseUrl}/api/sample/timing
- FREE GET ${baseUrl}/api/sample/harden
- FREE GET ${baseUrl}/api/sample/fixtures
- PAID ($0.002 Base USDC) POST ${baseUrl}/api/webhook/audit-handler
- PAID ($0.003 Base USDC) POST ${baseUrl}/api/webhook/audit-url
- PAID ($0.003 Base USDC) POST ${baseUrl}/api/webhook/harden
- PAID ($0.002 Base USDC) GET ${baseUrl}/api/webhook/fixtures
- MCP Streamable HTTP: ${baseUrl}/mcp
- Discovery: ${baseUrl}/.well-known/x402.json | ${baseUrl}/openapi.json
- Guides: ${WEBHOOKGUARD_GUIDES.map((g) => `${baseUrl}/guides/${g.slug}`).join(" | ")}
- Self-Host Kit ($19 MIT / $59 All-93 Bundle): ${HUB_URL}
`;
}
