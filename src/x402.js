import {
  BASE_USDC_ADDRESS,
  FACILITATOR_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  SERVICE_NAME,
} from "./config.js";
import { getSampleWebhookAudit } from "./webhookEngine.js";

export function buildPaymentRequirements({ amountAtomic, resourceUrl, description }) {
  return {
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
  };
}

export function buildPaymentRequiredBody({
  amountAtomic,
  resourceUrl,
  description,
  bazaarMeta = null,
}) {
  const requirements = buildPaymentRequirements({ amountAtomic, resourceUrl, description });
  const priceUsd = (Number(amountAtomic) / 1e6).toFixed(4).replace(/0+$/, "").replace(/\.$/, "");
  const method = bazaarMeta?.method || "POST";
  const queryParams = bazaarMeta?.queryParams || { scenario: "all" };
  const bodyParams = bazaarMeta?.bodyParams || {
    content: "app.post('/api/webhooks/stripe', (req, res) => upgrade(req.body));",
    filename: "stripe-webhook.ts",
  };
  const requiredParams = bazaarMeta?.requiredParams || [];
  const sample = getSampleWebhookAudit("webhook_stripe_unverified");
  const outputExample = bazaarMeta?.outputExample || {
    ok: true,
    filename: sample.filename,
    verdict: sample.verdict,
    riskScore: sample.riskScore,
    readinessScore: sample.readinessScore,
    findingsCount: sample.findingsCount,
    findings: sample.findings.slice(0, 2),
  };

  const inputInfo =
    method === "GET"
      ? { type: "http", method, queryParams }
      : { type: "http", method, bodyType: "json", body: bodyParams };

  const inputSchemaProps =
    method === "GET"
      ? {
          queryParams: {
            type: "object",
            properties: Object.fromEntries(Object.keys(queryParams).map((k) => [k, { type: "string" }])),
            required: requiredParams,
          },
        }
      : {
          bodyType: { type: "string", const: "json" },
          body: {
            type: "object",
            properties: Object.fromEntries(
              Object.entries(bodyParams).map(([k, v]) => [
                k,
                {
                  type: Array.isArray(v)
                    ? "array"
                    : typeof v === "boolean"
                    ? "boolean"
                    : typeof v === "number"
                    ? "number"
                    : typeof v === "object" && v !== null
                    ? "object"
                    : "string",
                },
              ])
            ),
            required: requiredParams,
          },
        };

  return {
    x402Version: 2,
    error: "Payment Required",
    message: `This endpoint requires $${priceUsd} USDC on Base (eip155:8453) via x402.`,
    resource: {
      url: resourceUrl,
      description,
      mimeType: "application/json",
    },
    accepts: [requirements],
    extensions: {
      bazaar: {
        name: bazaarMeta?.name || SERVICE_NAME,
        discoverable: true,
        category: "security",
        tags: ["webhook", "stripe", "hmac", "timing-safe", "idempotency", "ssrf", "svix", "x402"],
        info: {
          input: {
            ...inputInfo,
            headers: {
              "PAYMENT-SIGNATURE": "x402 EIP-3009 USDC payment signature (Base mainnet)",
            },
          },
          output: {
            type: "json",
            example: outputExample,
          },
        },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          properties: {
            input: {
              type: "object",
              properties: {
                type: { type: "string", const: "http" },
                method: { type: "string", const: method },
                ...inputSchemaProps,
              },
              required: ["method", method === "GET" ? "queryParams" : "body"],
            },
            output: {
              type: "object",
              properties: {
                type: { type: "string", const: "json" },
                example: { type: "object" },
              },
              required: ["type"],
            },
          },
          required: ["input", "output"],
        },
      },
    },
    human_fallback: {
      payment_portal: PAYMENT_PORTAL,
      ens: "gewenbo.eth",
      wallet: PAY_TO_ADDRESS,
    },
  };
}

export function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

export function buildCompactPaymentHeader({ amountAtomic, resourceUrl, description }) {
  return encodeBase64Json({
    x402Version: 2,
    resource: { url: resourceUrl, description, mimeType: "application/json" },
    accepts: [buildPaymentRequirements({ amountAtomic, resourceUrl, description })],
  });
}

export function extractPaymentHeader(headers = {}) {
  const raw = headers["payment-signature"] || headers["x-payment"] || "";
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) return JSON.parse(trimmed);
  return JSON.parse(Buffer.from(trimmed, "base64").toString("utf8"));
}

export async function verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description }) {
  const paymentRequirements = buildPaymentRequirements({ amountAtomic, resourceUrl, description });
  const verifyRes = await fetch(`${FACILITATOR_URL}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      x402Version: paymentPayload?.x402Version || 2,
      paymentPayload,
      paymentRequirements,
    }),
  });
  const verifyJson = await verifyRes.json().catch(() => ({}));
  if (!verifyRes.ok || !verifyJson.isValid) {
    return { ok: false, reason: verifyJson.invalidReason || `Facilitator verify HTTP ${verifyRes.status}` };
  }

  const settleRes = await fetch(`${FACILITATOR_URL}/settle`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      x402Version: paymentPayload?.x402Version || 2,
      paymentPayload,
      paymentRequirements,
    }),
  });
  const settleJson = await settleRes.json().catch(() => ({}));
  if (!settleRes.ok || settleJson.success === false) {
    return { ok: false, reason: settleJson.errorReason || `Facilitator settle HTTP ${settleRes.status}` };
  }

  return {
    ok: true,
    payer: verifyJson.payer || settleJson.payer || "unknown",
    settlement: settleJson,
  };
}
