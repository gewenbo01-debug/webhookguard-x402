import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";
import {
  auditLiveWebhookUrl,
  auditWebhookInput,
  getSampleHardenPlan,
  getSampleWebhookAudit,
  hardenWebhookConfig,
  validateWebhookInput,
} from "./webhookEngine.js";

const TOOL_LIST = [
  {
    name: "audit_webhook_handler",
    description:
      "Deterministic pre-deploy webhook firewall: catches missing Stripe/GitHub/Svix HMAC verification, === timing attacks, raw-body JSON.stringify corruption, missing 300s replay windows, event.id double-credits & outbound SSRF.",
    annotations: {
      title: "Webhook Handler Security Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw TypeScript/JavaScript/Python webhook handler code" },
        filename: { type: "string", description: "Filename (e.g. stripe-webhook.ts, github-webhook.js)" },
        sample: { type: "boolean", description: "Return calibrated Stripe signature bypass sample audit" },
      },
    },
  },
  {
    name: "probe_webhook_endpoint",
    description:
      "Probe a public https:// webhook endpoint safely (SSRF-guarded) to check whether unsigned POST payloads are rejected, HSTS headers are present, and response latency is healthy.",
    annotations: {
      title: "Live Webhook Endpoint Probe",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", description: "Public https:// webhook URL to probe safely" },
      },
      required: ["url"],
    },
  },
  {
    name: "harden_webhook_handler",
    description:
      "Audit webhook handler or outbound dispatcher code and emit a hardened implementation with raw-body timingSafeEqual verification, 300s timestamp replay checks, event.id dedup, and DNS SSRF guards.",
    annotations: {
      title: "Webhook Auto-Hardener",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw webhook handler or dispatcher code" },
        filename: { type: "string", description: "Filename (default stripe-webhook.ts)" },
        sample: { type: "boolean", description: "Return calibrated Stripe auto-hardening plan sample" },
      },
    },
  },
  {
    name: "get_webhookguard_health",
    description: "Check WebhookGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "WebhookGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_webhookguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                runtime: "pure-node-zero-dep",
                pricingUsd: PRICING,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_webhook_handler") {
      const err = validateWebhookInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/webhook/audit-handler",
        amountAtomic: PRICING.auditHandlerAtomic,
        description: "Webhook handler HMAC, raw-body & replay security audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleWebhookAudit("webhook_stripe_unverified")
            : auditWebhookInput({ content: args.content, filename: args.filename || "stripe-webhook.ts" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "probe_webhook_endpoint") {
      const err = validateWebhookInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/webhook/audit-url",
        amountAtomic: PRICING.auditUrlAtomic,
        description: "SSRF-safe live HTTPS webhook endpoint probe ($0.003 Base USDC)",
        runner: async () => auditLiveWebhookUrl(args.url),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_webhook_handler") {
      const err = validateWebhookInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/webhook/harden",
        amountAtomic: PRICING.hardenAtomic,
        description: "Deterministic webhook handler & dispatcher auto-hardener ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleHardenPlan("webhook_stripe_unverified")
            : hardenWebhookConfig({ content: args.content, filename: args.filename || "stripe-webhook.ts" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
