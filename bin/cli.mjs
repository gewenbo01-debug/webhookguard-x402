#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditWebhookInput,
  generateWebhookFixtures,
  getSampleHardenPlan,
  getSampleWebhookAudit,
  hardenWebhookConfig,
} from "../src/webhookEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "webhook_stripe_unverified");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleWebhookAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditWebhookInput({ content: text, filename: path.basename(target) });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    if (!/\.(ts|js|mjs|py)$/.test(low)) continue;
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    const txt = fs.readFileSync(full, "utf8");
    if (!/(webhook|stripe-signature|svix-signature|x-hub-signature|whsec_)/i.test(txt)) {
      continue;
    }
    results.push(auditWebhookInput({ content: txt, filename: name }));
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("webhook_stripe_unverified"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(hardenWebhookConfig({ content: text, filename: path.basename(target) }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateWebhookFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`WebhookGuard x402 CLI (https://webhookguard.psyverse.fun)
Usage:
  webhookguard-x402 --stdio
  webhookguard-x402 --audit <stripe-webhook.ts|github-webhook.js>
  webhookguard-x402 --audit --sample [--scenario webhook_stripe_unverified]
  webhookguard-x402 --scan-dir .
  webhookguard-x402 --harden <stripe-webhook.ts>
  webhookguard-x402 --fixtures [all|webhook_stripe_unverified|...]`);
}
