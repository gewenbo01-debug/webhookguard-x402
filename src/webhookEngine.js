import dns from "node:dns/promises";
import net from "node:net";

const MAX_BYTES = 524288;

export const WEBHOOK_RULES = [
  { id: "WHK-01", severity: "critical", weight: 32, title: "Missing cryptographic webhook signature verification before trusting payload" },
  { id: "WHK-02", severity: "high", weight: 22, title: "Non-constant-time signature comparison (=== / ==) enabling timing attacks" },
  { id: "WHK-03", severity: "high", weight: 22, title: "Raw-body loss via parsed req.body / JSON.stringify() breaking HMAC integrity" },
  { id: "WHK-04", severity: "high", weight: 18, title: "Missing timestamp tolerance window (<=300s) allowing captured replay attacks" },
  { id: "WHK-05", severity: "high", weight: 18, title: "Missing event.id / svix-id idempotency deduplication causing double-credits" },
  { id: "WHK-06", severity: "critical", weight: 30, title: "Outbound webhook SSRF without public-IP, scheme & redirect guard" },
  { id: "WHK-07", severity: "critical", weight: 28, title: "Hardcoded webhook signing secret (whsec_ / sk_live_ / ghp_ / Slack secret)" },
  { id: "WHK-08", severity: "medium", weight: 12, title: "Spoofable header trust (x-forwarded-for / unverified signature presence)" },
  { id: "WHK-09", severity: "medium", weight: 12, title: "Missing body size limit (<=256KB) or blocking work before HTTP 200 ACK" },
  { id: "WHK-10", severity: "medium", weight: 12, title: "Unsigned outbound webhook dispatch or missing AbortSignal timeout" },
];

export const SAMPLE_INPUTS = {
  webhook_stripe_unverified: {
    kind: "handler",
    filename: "stripe-webhook.ts",
    content: `import express from "express";
const app = express();
app.use(express.json());

app.post("/api/webhooks/stripe", async (req, res) => {
  const event = req.body;
  if (event.type === "checkout.session.completed") {
    await db.users.upgradePro(event.data.object.customer_email);
    await sendWelcomeEmail(event.data.object.customer_email);
  }
  return res.json({ received: true });
});`,
  },
  webhook_timing_raw_body_bug: {
    kind: "handler",
    filename: "github-webhook.js",
    content: `import crypto from "node:crypto";
const WEBHOOK_SECRET = "whsec_live_9918273645abcdef9918273645abcdef";

export async function handleGithubWebhook(req, res) {
  const sig = req.headers["x-hub-signature-256"] || "";
  const expected = "sha256=" + crypto.createHmac("sha256", WEBHOOK_SECRET).update(JSON.stringify(req.body)).digest("hex");
  if (sig !== expected) {
    return res.status(401).json({ error: "Invalid signature" });
  }
  await deployProductionRelease(req.body.repository.full_name);
  return res.status(200).send("ok");
}`,
  },
  webhook_replay_double_credit: {
    kind: "handler",
    filename: "svix-billing.ts",
    content: `import crypto from "node:crypto";

export async function POST(req: Request) {
  const rawBody = await req.text();
  const sig = req.headers.get("x-webhook-signature") || "";
  const digest = crypto.createHmac("sha256", process.env.WEBHOOK_SECRET!).update(rawBody).digest("hex");
  if (sig.length !== digest.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(digest))) {
    return new Response("Unauthorized", { status: 401 });
  }
  const event = JSON.parse(rawBody);
  if (event.type === "invoice.paid") {
    await wallet.creditUsd(event.data.userId, event.data.amountUsd);
  }
  return Response.json({ ok: true });
}`,
  },
  webhook_outbound_ssrf_imds: {
    kind: "handler",
    filename: "dispatch-webhook.ts",
    content: `export async function dispatchCustomerWebhook(req, res) {
  const targetUrl = req.body.webhookUrl || "http://169.254.169.254/latest/meta-data/iam/security-credentials/";
  const response = await fetch(targetUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ event: "order.paid", total: req.body.total }),
  });
  return res.json({ status: response.status, preview: await response.text() });
}`,
  },
  webhook_hardened_baseline: {
    kind: "handler",
    filename: "stripe-webhook.hardened.ts",
    content: `import crypto from "node:crypto";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function handleStripeWebhookSafe(req: Request) {
  const rawBody = await req.text();
  if (Buffer.byteLength(rawBody, "utf8") > 262144) return new Response("Payload too large", { status: 413 });
  const sig = req.headers.get("stripe-signature") || "";
  const event = stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET!, 300);
  const ts = Number(sig.split(",").find((p) => p.startsWith("t="))?.slice(2) || 0);
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > 300) return new Response("Timestamp expired", { status: 400 });
  const inserted = await idempotencyStore.claimOnce(event.id);
  if (!inserted) return Response.json({ ok: true, deduplicated: true });
  queue.enqueue({ eventId: event.id, type: event.type });
  return Response.json({ received: true }, { status: 200 });
}`,
  },
};

function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  const low = ip.toLowerCase();
  return (
    low === "::1" ||
    low.startsWith("fe80:") ||
    low.startsWith("fc") ||
    low.startsWith("fd") ||
    low.startsWith("::ffff:127.") ||
    low.startsWith("::ffff:10.") ||
    low.startsWith("::ffff:169.254.") ||
    low.startsWith("::ffff:192.168.")
  );
}

export function validateWebhookInput(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return "Request body must be a JSON object.";
  }
  if (input.content !== undefined) {
    if (typeof input.content !== "string" || !input.content.trim()) {
      return "'content' must be a non-empty string.";
    }
    if (Buffer.byteLength(input.content, "utf8") > MAX_BYTES) {
      return "'content' exceeds 512KB limit.";
    }
  }
  if (input.url !== undefined) {
    if (typeof input.url !== "string" || !input.url.trim()) {
      return "'url' must be a non-empty string.";
    }
    let parsed;
    try {
      parsed = new URL(input.url.trim());
    } catch {
      return "'url' must be a valid https:// URL.";
    }
    if (parsed.protocol !== "https:") {
      return "Only public https:// URLs are permitted.";
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      isPrivateOrReservedIp(host)
    ) {
      return "Private, loopback, or link-local hosts are blocked.";
    }
  }
  if (input.repo !== undefined) {
    if (typeof input.repo !== "string" || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(input.repo.trim())) {
      return "'repo' must be a valid GitHub 'owner/repo' slug.";
    }
  }
  if (input.filename !== undefined && (typeof input.filename !== "string" || input.filename.length > 180)) {
    return "'filename' must be a string <= 180 chars.";
  }
  return null;
}

export async function assertSafePublicUrl(rawUrl) {
  const err = validateWebhookInput({ url: rawUrl });
  if (err) throw new Error(err);
  const parsed = new URL(rawUrl.trim());
  const addrs = await dns.lookup(parsed.hostname, { all: true });
  if (!addrs.length) throw new Error("DNS resolution returned no addresses.");
  for (const rec of addrs) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Resolved IP ${rec.address} is private or reserved.`);
    }
  }
  return parsed.toString();
}

function addFinding(findings, ruleId, line, detail, remediation) {
  const rule = WEBHOOK_RULES.find((r) => r.id === ruleId);
  findings.push({
    ruleId,
    severity: rule.severity,
    weight: rule.weight,
    title: rule.title,
    line: line || 1,
    detail,
    remediation,
  });
}

function findLine(lines, regex) {
  const idx = lines.findIndex((l) => regex.test(l));
  return idx === -1 ? 1 : idx + 1;
}

export function auditWebhookInput({ content = "", filename = "webhook.ts" } = {}) {
  const text = String(content || "");
  const lines = text.split(/\r?\n/);
  const findings = [];

  const isInbound =
    /(stripe|svix|x-hub-signature|x-slack-signature|x-shopify-hmac|\bwebhooks\b|\/webhooks\/|checkout\.session|invoice\.paid|payment_intent|req\.body|req\.text|POST\(|app\.post|router\.post)/i.test(
      text
    );
  const isOutbound =
    /(webhookUrl|callbackUrl|dispatch.*webhook|targetUrl|fetch\(|axios\.post)/i.test(text) &&
    !isInbound;
  const hasAnyOutbound = /(webhookUrl|callbackUrl|dispatch.*webhook|targetUrl)/i.test(text) || /fetch\s*\(/.test(text);

  const hasSigVerify =
    /(constructEvent|createHmac|timingSafeEqual|compare_digest|nacl\.sign|svix\.verify|Webhook\(|verifyWebhookSignature)/i.test(
      text
    );

  // WHK-01: Missing cryptographic verification on inbound webhook
  if (isInbound && !hasSigVerify) {
    addFinding(
      findings,
      "WHK-01",
      findLine(lines, /(checkout\.session|invoice\.paid|event\.type|req\.body|app\.post|POST\()/i),
      "Inbound webhook handler processes events without cryptographic HMAC/Ed25519 signature verification.",
      "Verify the raw request body via stripe.webhooks.constructEvent() or crypto.createHmac('sha256', secret) + crypto.timingSafeEqual() before reading event fields."
    );
  }

  // WHK-02: Non-constant-time comparison (=== / ==) near signature/hmac
  const timingBugIdx = lines.findIndex(
    (l) =>
      /(sig|signature|hmac|digest|expected|mac)/i.test(l) &&
      /(!==|===|!=|==)/.test(l) &&
      !/\.length\s*(!==|===)/.test(l) &&
      !/timingSafeEqual|compare_digest/.test(l)
  );
  if (timingBugIdx !== -1 && !/timingSafeEqual|compare_digest/.test(text)) {
    addFinding(
      findings,
      "WHK-02",
      timingBugIdx + 1,
      "Webhook signature compared with standard string equality (=== / !== / ==) instead of constant-time comparison.",
      "Check Buffer byte lengths first and compare digests with crypto.timingSafeEqual(bufA, bufB) (or hmac.compare_digest in Python)."
    );
  }

  // WHK-03: Raw body loss (express.json() before webhook or JSON.stringify(req.body))
  const rawBodyBugRegex = /(JSON\.stringify\s*\(\s*req\.body|app\.use\s*\(\s*express\.json\s*\(|createHmac[^\n]*\.update\s*\(\s*req\.body\b)/i;
  if (rawBodyBugRegex.test(text) && !/express\.raw|req\.rawBody|await req\.text\(\)|arrayBuffer/.test(text)) {
    addFinding(
      findings,
      "WHK-03",
      findLine(lines, rawBodyBugRegex),
      "Webhook handler parses or re-serializes JSON body instead of verifying the exact raw UTF-8 wire bytes.",
      "Use express.raw({ type: 'application/json', limit: '256kb' }) or await req.text() in Next.js Route Handlers and pass rawBody directly to HMAC/constructEvent."
    );
  }

  // WHK-04: Missing timestamp replay protection on inbound webhook
  if (
    isInbound &&
    !/(constructEvent\([^\n]*,[^\n]*,[^\n]*,\s*\d+|svix|timestamp|300|tolerance|replay|t=|X-Slack-Request-Timestamp)/i.test(
      text
    )
  ) {
    addFinding(
      findings,
      "WHK-04",
      1,
      "Inbound webhook lacks timestamp tolerance validation (e.g. <= 300s window), allowing captured payload replays.",
      "Extract the signed timestamp header (t= / svix-timestamp / X-Webhook-Timestamp) and reject deltas older than 300 seconds."
    );
  }

  // WHK-05: Missing idempotency / event.id deduplication
  if (
    isInbound &&
    !/(idempotency|dedup|claimOnce|event\.id|svix-id|x-github-delivery|processedEvents|ON CONFLICT DO NOTHING)/i.test(
      text
    )
  ) {
    addFinding(
      findings,
      "WHK-05",
      findLine(lines, /(credit|upgrade|upsert|insert|dispatch|res\.json|Response\.json)/i),
      "Handler lacks event ID deduplication (event.id / svix-id / X-GitHub-Delivery), risking double-credits on retries or replays.",
      "Claim event.id / delivery ID atomically in an idempotency store (Redis SET NX or DB UNIQUE key) before mutating balances or entitlements."
    );
  }

  // WHK-06: Outbound webhook SSRF
  const ssrfLiteralRegex = /(169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|file:\/\/)/i;
  const ssrfVarFetch = /fetch\s*\(\s*(targetUrl|webhookUrl|callbackUrl|req\.(body|query)\.\w+|url)\b/i;
  if (
    (ssrfLiteralRegex.test(text) || (hasAnyOutbound && ssrfVarFetch.test(text))) &&
    !/assertSafePublicUrl|isPrivateOrReservedIp|ssrf/i.test(text)
  ) {
    addFinding(
      findings,
      "WHK-06",
      findLine(lines, ssrfLiteralRegex.test(text) ? ssrfLiteralRegex : ssrfVarFetch),
      "Outbound webhook fetcher accepts unvalidated URL or targets private/loopback/IMDS addresses without SSRF protection.",
      "Enforce HTTPS-only URLs, block RFC1918/loopback/169.254.169.254 after DNS lookup, and set redirect: 'error'."
    );
  }

  // WHK-07: Hardcoded signing secrets
  const secretRegex = /(whsec_[A-Za-z0-9_]{12,}|sk_live_[A-Za-z0-9_]{16,}|ghp_[A-Za-z0-9]{20,}|xox[bap]-[A-Za-z0-9-]{12,})/;
  if (secretRegex.test(text)) {
    addFinding(
      findings,
      "WHK-07",
      findLine(lines, secretRegex),
      "Hardcoded webhook signing secret or provider API token detected in source code.",
      "Rotate the exposed secret immediately and load signing keys strictly from environment variables (process.env.STRIPE_WEBHOOK_SECRET)."
    );
  }

  // WHK-08: Spoofable trust headers
  const spoofRegex = /(x-forwarded-for|x-real-ip|x-webhook-verified)/i;
  if (spoofRegex.test(text) && !hasSigVerify) {
    addFinding(
      findings,
      "WHK-08",
      findLine(lines, spoofRegex),
      "Webhook authorization relies on spoofable HTTP headers instead of cryptographic HMAC signature verification.",
      "Never trust IP or custom boolean headers alone; always verify an HMAC-SHA256 or Ed25519 signature."
    );
  }

  // WHK-09: Missing payload size limit or blocking slow async work before 200 ACK
  if (
    isInbound &&
    !/limit\s*:\s*['"]?\d+|byteLength|content-length|413/i.test(text) &&
    /(await\s+send|await\s+deploy|await\s+db\.|express\.json)/i.test(text) &&
    !/queue\.enqueue|inngest|bullmq|waitUntil/i.test(text)
  ) {
    addFinding(
      findings,
      "WHK-09",
      findLine(lines, /(await\s+send|await\s+deploy|await\s+db\.|express\.json)/i),
      "Inbound webhook lacks payload byte cap (<=256KB) and executes blocking work inline before returning HTTP 200.",
      "Cap body size at 256KB (HTTP 413 if exceeded), verify signature + idempotency first, enqueue heavy work, and return 200 immediately."
    );
  }

  // WHK-10: Outbound webhook dispatch missing signature / timeout
  if (
    (isOutbound || hasAnyOutbound) &&
    /fetch\s*\(/.test(text) &&
    !/X-Webhook-Signature|createHmac/i.test(text)
  ) {
    addFinding(
      findings,
      "WHK-10",
      findLine(lines, /fetch\s*\(/),
      "Outbound webhook POST lacks HMAC payload signing (X-Webhook-Signature) and/or AbortSignal timeout.",
      "Sign `${timestamp}.${rawBody}` with HMAC-SHA256, attach X-Webhook-Id + X-Webhook-Signature, and enforce AbortSignal.timeout(5000)."
    );
  }

  const riskScore = Math.min(
    100,
    findings.reduce((sum, f) => sum + f.weight, 0)
  );
  const readinessScore = Math.max(0, 100 - riskScore);
  const verdict = findings.some((f) => f.severity === "critical" || f.severity === "high") || riskScore >= 30 ? "BLOCK" : "ALLOW";

  return {
    ok: true,
    filename,
    verdict,
    riskScore,
    readinessScore,
    findingsCount: findings.length,
    findings,
  };
}

export function getSampleWebhookAudit(scenario = "webhook_stripe_unverified") {
  const sample = SAMPLE_INPUTS[scenario] || SAMPLE_INPUTS.webhook_stripe_unverified;
  return {
    scenario: SAMPLE_INPUTS[scenario] ? scenario : "webhook_stripe_unverified",
    ...auditWebhookInput({ content: sample.content, filename: sample.filename }),
  };
}

export function hardenWebhookConfig({ content = "", filename = "webhook.ts" } = {}) {
  const raw = String(content || "");
  const preAudit = auditWebhookInput({ content: raw, filename });
  const isOutbound = /(webhookUrl|callbackUrl|dispatch.*webhook|targetUrl)/i.test(raw) && !/stripe|svix|x-hub-signature/i.test(raw);

  const hardenedContent = isOutbound
    ? `import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIp(ip: string) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
  }
  const low = ip.toLowerCase();
  return low === "::1" || low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd");
}

export async function assertSafePublicUrl(rawUrl: string) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:") throw new Error("HTTPS required");
  const addrs = await dns.lookup(parsed.hostname, { all: true });
  if (!addrs.length || addrs.some((r) => isPrivateIp(r.address))) throw new Error("Private or IMDS IP blocked");
  return parsed.toString();
}

export async function dispatchSignedWebhookSafe(webhookUrl: string, payload: unknown, secret = process.env.WEBHOOK_SIGNING_SECRET!) {
  const safeUrl = await assertSafePublicUrl(webhookUrl);
  const rawBody = JSON.stringify(payload);
  const ts = Math.floor(Date.now() / 1000);
  const eventId = crypto.randomUUID();
  const sig = crypto.createHmac("sha256", secret).update(\`\${ts}.\${rawBody}\`).digest("hex");
  return fetch(safeUrl, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Id": eventId,
      "X-Webhook-Timestamp": String(ts),
      "X-Webhook-Signature": \`t=\${ts},v1=\${sig}\`,
    },
    body: rawBody,
  });
}`
    : `import crypto from "node:crypto";

const seenEventIds = new Set<string>();

export async function handleWebhookSafe(req: Request, secret = process.env.WEBHOOK_SECRET!) {
  const rawBody = await req.text();
  if (Buffer.byteLength(rawBody, "utf8") > 262144) {
    return new Response("Payload too large", { status: 413 });
  }
  const sigHeader = req.headers.get("x-webhook-signature") || req.headers.get("stripe-signature") || "";
  const tsPart = sigHeader.split(",").find((p) => p.startsWith("t="));
  const v1Part = sigHeader.split(",").find((p) => p.startsWith("v1="));
  const ts = Number(tsPart ? tsPart.slice(2) : req.headers.get("x-webhook-timestamp") || 0);
  if (!ts || Math.abs(Math.floor(Date.now() / 1000) - ts) > 300) {
    return new Response("Timestamp outside 300s replay window", { status: 400 });
  }
  const provided = (v1Part ? v1Part.slice(3) : sigHeader).replace(/^sha256=/, "");
  const expected = crypto.createHmac("sha256", secret).update(\`\${ts}.\${rawBody}\`).digest("hex");
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return new Response("Invalid signature", { status: 401 });
  }
  const event = JSON.parse(rawBody);
  const eventId = String(event.id || req.headers.get("svix-id") || req.headers.get("x-github-delivery") || "");
  if (!eventId) return new Response("Missing event id", { status: 400 });
  if (seenEventIds.has(eventId)) return Response.json({ received: true, deduplicated: true });
  seenEventIds.add(eventId);
  await queue.enqueue({ eventId, type: event.type, data: event.data });
  return Response.json({ received: true }, { status: 200 });
}`;

  const postAudit = auditWebhookInput({
    content: hardenedContent,
    filename: filename.replace(/(\.\w+)$/, ".hardened$1"),
  });

  return {
    ok: true,
    filename,
    preAudit,
    postAudit,
    hardenedContent,
  };
}

export function getSampleHardenPlan(scenario = "webhook_stripe_unverified") {
  const sample = SAMPLE_INPUTS[scenario] || SAMPLE_INPUTS.webhook_stripe_unverified;
  return {
    scenario: SAMPLE_INPUTS[scenario] ? scenario : "webhook_stripe_unverified",
    ...hardenWebhookConfig({ content: sample.content, filename: sample.filename }),
  };
}

export function generateWebhookFixtures({ scenario = "all" } = {}) {
  const entries =
    scenario && scenario !== "all" && SAMPLE_INPUTS[scenario]
      ? [[scenario, SAMPLE_INPUTS[scenario]]]
      : Object.entries(SAMPLE_INPUTS);

  const fixtures = entries.map(([id, sample]) => {
    const audit = auditWebhookInput({ content: sample.content, filename: sample.filename });
    return {
      id,
      filename: sample.filename,
      expectedVerdict: audit.verdict,
      riskScore: audit.riskScore,
      triggeredRules: audit.findings.map((f) => f.ruleId),
      content: sample.content,
    };
  });

  return {
    ok: true,
    fixturesCount: fixtures.length,
    fixtures,
  };
}

export async function auditLiveWebhookUrl(rawUrl) {
  const safeUrl = await assertSafePublicUrl(rawUrl);
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(safeUrl, {
      method: "POST",
      redirect: "error",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "WebhookGuard-x402/1.0",
      },
      body: JSON.stringify({ id: "evt_webhookguard_probe", type: "webhookguard.unsigned_probe" }),
    });
    const latencyMs = Date.now() - started;
    const text = await res.text();
    const findings = [];
    if (res.status >= 200 && res.status < 300) {
      addFinding(
        findings,
        "WHK-01",
        1,
        `Endpoint returned HTTP ${res.status} to an unsigned POST probe without signature headers.`,
        "Reject unsigned webhook requests with HTTP 400/401/403 before returning 2xx."
      );
    }
    const hsts = res.headers.get("strict-transport-security");
    const riskScore = Math.min(100, findings.reduce((s, f) => s + f.weight, 0));
    return {
      ok: true,
      url: safeUrl,
      httpStatus: res.status,
      latencyMs,
      hstsPresent: Boolean(hsts),
      responseBytes: Buffer.byteLength(text, "utf8"),
      verdict: findings.length ? "BLOCK" : "ALLOW",
      riskScore,
      readinessScore: Math.max(0, 100 - riskScore),
      findingsCount: findings.length,
      findings,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function auditPublicGithubRepo(repoSlug) {
  const err = validateWebhookInput({ repo: repoSlug });
  if (err) throw new Error(err);
  const cleanRepo = repoSlug.trim();
  const res = await fetch(`https://api.github.com/repos/${cleanRepo}/contents`, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "WebhookGuard-x402/1.0",
    },
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    throw new Error(`GitHub API returned HTTP ${res.status} for ${cleanRepo}`);
  }
  const items = await res.json();
  const candidate = Array.isArray(items)
    ? items.find((i) => /webhook|stripe|svix|server\.js|index\.js/i.test(i.name)) ||
      items.find((i) => i.name === "README.md")
    : null;
  if (!candidate || !candidate.download_url) {
    return { ok: true, repo: cleanRepo, verdict: "ALLOW", riskScore: 0, readinessScore: 100, findingsCount: 0, findings: [] };
  }
  const fileRes = await fetch(candidate.download_url, {
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  const text = (await fileRes.text()).slice(0, MAX_BYTES);
  return {
    repo: cleanRepo,
    auditedFile: candidate.name,
    ...auditWebhookInput({ content: text, filename: candidate.name }),
  };
}
