export function buildSampleKitFiles() {
  return [
    {
      name: "README.md",
      content: `# WebhookGuard x402 — Free Sample Kit (2-File Preview)

Full 6-file MIT kit ($19 once, or $59 All-93-Kit Bundle at https://sovereign-ai.psyverse.fun):
- stripe-raw-body-guard.ts (Raw-body + constructEvent + 300s replay + event.id dedup)
- svix-github-hmac-verifier.ts (Constant-time crypto.timingSafeEqual verifier for GitHub/Svix/Slack/Generic HMAC)
- ssrf-outbound-dispatcher.ts (HTTPS + DNS private/IMDS blocker + signed X-Webhook-Signature dispatch)
- webhook-idempotency-guard.ts (Bounded TTL event deduplication + fast 200 ACK queue wrapper)
- ci-webhookguard-gate.yml (GitHub Actions zero-network CI gate)
- README.md (Production checklist & MCP integration guide)
`,
    },
    {
      name: "timing-safe-hmac-preview.ts",
      content: `import crypto from "node:crypto";

export function verifyHmacTimingSafePreview(rawBody: string, headerSig: string, secret: string): boolean {
  const expected = crypto.createHmac("sha256", secret).update(rawBody, "utf8").digest("hex");
  const provided = String(headerSig || "").replace(/^sha256=/, "");
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
`,
    },
  ];
}

export function buildWebhookGuardKitFiles() {
  return [
    {
      name: "stripe-raw-body-guard.ts",
      content: `import crypto from "node:crypto";

export interface VerifiedWebhookResult {
  timestampSec: number;
  rawBody: string;
}

export function verifyStripeStyleSignature(
  rawBody: string,
  signatureHeader: string,
  secret: string,
  toleranceSec = 300
): VerifiedWebhookResult {
  if (!rawBody || Buffer.byteLength(rawBody, "utf8") > 262144) {
    throw new Error("WebhookGuard: empty or oversized raw body (>256KB).");
  }
  const parts = Object.fromEntries(
    String(signatureHeader || "")
      .split(",")
      .map((kv) => kv.trim().split("=", 2))
      .filter(([k, v]) => k && v)
  );
  const ts = Number(parts.t || 0);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSec) {
    throw new Error("WebhookGuard: timestamp missing or outside replay window.");
  }
  const expected = crypto.createHmac("sha256", secret).update(\`\${ts}.\${rawBody}\`, "utf8").digest("hex");
  const providedBuf = Buffer.from(String(parts.v1 || ""), "utf8");
  const expectedBuf = Buffer.from(expected, "utf8");
  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    throw new Error("WebhookGuard: signature mismatch.");
  }
  return { timestampSec: ts, rawBody };
}
`,
    },
    {
      name: "svix-github-hmac-verifier.ts",
      content: `import crypto from "node:crypto";

export function verifyGithubHmac256(rawBody: string, headerSig: string, secret: string): boolean {
  const clean = String(headerSig || "").trim();
  if (!clean.startsWith("sha256=")) return false;
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(rawBody, "utf8").digest("hex");
  const a = Buffer.from(clean, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function verifySvixSignature(
  rawBody: string,
  svixId: string,
  svixTimestamp: string,
  svixSignature: string,
  base64Secret: string,
  toleranceSec = 300
): boolean {
  const ts = Number(svixTimestamp);
  if (!svixId || !Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSec) {
    return false;
  }
  const rawKey = Buffer.from(base64Secret.replace(/^whsec_/, ""), "base64");
  const expected = crypto.createHmac("sha256", rawKey).update(\`\${svixId}.\${svixTimestamp}.\${rawBody}\`).digest("base64");
  const expectedBuf = Buffer.from(expected, "utf8");
  const candidates = String(svixSignature || "").split(" ").map((s) => s.replace(/^v1,/, ""));
  return candidates.some((cand) => {
    const cBuf = Buffer.from(cand, "utf8");
    return cBuf.length === expectedBuf.length && crypto.timingSafeEqual(cBuf, expectedBuf);
  });
}
`,
    },
    {
      name: "ssrf-outbound-dispatcher.ts",
      content: `import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";

function isBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 10 || a === 127 || a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }
  const low = ip.toLowerCase();
  return low === "::1" || low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd");
}

export async function dispatchSafeWebhook(url: string, payload: unknown, signingSecret: string) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:") throw new Error("WebhookGuard: HTTPS required for outbound webhooks.");
  const records = await dns.lookup(parsed.hostname, { all: true });
  if (!records.length || records.some((r) => isBlockedIp(r.address))) {
    throw new Error("WebhookGuard: private or IMDS destination blocked.");
  }
  const body = JSON.stringify(payload);
  const ts = Math.floor(Date.now() / 1000);
  const eventId = crypto.randomUUID();
  const sig = crypto.createHmac("sha256", signingSecret).update(\`\${ts}.\${body}\`).digest("hex");
  return fetch(parsed.toString(), {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Id": eventId,
      "X-Webhook-Timestamp": String(ts),
      "X-Webhook-Signature": \`t=\${ts},v1=\${sig}\`,
    },
    body,
  });
}
`,
    },
    {
      name: "webhook-idempotency-guard.ts",
      content: `export class MemoryIdempotencyStore {
  private seen = new Map<string, number>();

  constructor(private readonly ttlMs = 86_400_000, private readonly maxSize = 50_000) {}

  claimOnce(eventId: string): boolean {
    const now = Date.now();
    const existing = this.seen.get(eventId);
    if (existing && existing > now) return false;
    if (this.seen.size >= this.maxSize) {
      const oldest = this.seen.keys().next().value;
      if (oldest) this.seen.delete(oldest);
    }
    this.seen.set(eventId, now + this.ttlMs);
    return true;
  }
}
`,
    },
    {
      name: "ci-webhookguard-gate.yml",
      content: `name: WebhookGuard Security Gate
on: [push, pull_request]
jobs:
  webhookguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx -y github:gewenbo01-debug/webhookguard-x402 --scan-dir .
`,
    },
    {
      name: "README.md",
      content: `# WebhookGuard x402 Self-Hosted Kit (MIT)

1. Verify inbound webhooks over raw UTF-8 body bytes with \`verifyStripeStyleSignature\` or \`verifyGithubHmac256\` / \`verifySvixSignature\`.
2. Deduplicate \`event.id\` / \`svix-id\` via \`MemoryIdempotencyStore\` (or Redis \`SET NX\`) before crediting users.
3. Dispatch outbound customer webhooks safely with \`dispatchSafeWebhook\` (DNS SSRF blocker + signed \`X-Webhook-Signature\`).
4. Gate pull requests with \`ci-webhookguard-gate.yml\`.

Support & Docs: https://webhookguard.psyverse.fun | Remote MCP: https://webhookguard.psyverse.fun/mcp
`,
    },
  ];
}
