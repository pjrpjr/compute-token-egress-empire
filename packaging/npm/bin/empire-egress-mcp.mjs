#!/usr/bin/env node
import readline from "node:readline";
import {
  LIVE_X402_MCP_ENDPOINTS,
  analyzeEgressMigration,
  callBazaarMcp,
  listBazaarEndpoints,
  verifySlaCredit,
} from "../src/index.mjs";

const TOOLS = [
  {
    name: "analyze_zero_egress_migration",
    description: "Calculate AWS/GCP/Azure -> Cloudflare R2 / B2 / OCI zero-egress savings and emit runnable Terraform HCL.",
    inputSchema: {
      type: "object",
      properties: {
        source_cloud: { type: "string", default: "aws_s3_cloudfront" },
        target_rail: { type: "string", default: "cloudflare_r2" },
        monthly_egress_gb: { type: "integer", default: 50000 },
        monthly_cross_az_gb: { type: "integer", default: 20000 },
        monthly_nat_gb: { type: "integer", default: 15000 },
        storage_gb: { type: "integer", default: 25000 },
        bucket_or_domain: { type: "string", default: "assets.example.com" },
      },
    },
  },
  {
    name: "verify_cloud_sla_credit_tier",
    description: "Verify exact 30-day AWS/GCP/Azure SLA outage credit tiers.",
    inputSchema: {
      type: "object",
      properties: {
        cloud_provider: { type: "string", default: "aws_s3_ec2" },
        monthly_cloud_bill_usd: { type: "number" },
        outage_minutes: { type: "number" },
        customer_domain: { type: "string", default: "assets.example.com" },
      },
      required: ["monthly_cloud_bill_usd", "outage_minutes"],
    },
  },
  {
    name: "list_live_x402_bazaar_endpoints",
    description: "List and probe the 4 live Causal Bazaar Base Mainnet USDC x402 MCP endpoints.",
    inputSchema: {
      type: "object",
      properties: { probe_live: { type: "boolean", default: true } },
    },
  },
  {
    name: "invoke_x402_bazaar_mcp",
    description: "Invoke one of the 4 live Causal Bazaar x402 MCP cards.",
    inputSchema: {
      type: "object",
      properties: {
        card_id: { type: "string", enum: Object.keys(LIVE_X402_MCP_ENDPOINTS) },
        arguments: { type: "object", default: {} },
        payment_signature: { type: "string", default: "" },
      },
      required: ["card_id"],
    },
  },
];

async function runMcpStdio() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.toLowerCase().startsWith("content-length:")) continue;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const { id, method, params = {} } = msg;
    if (method === "notifications/initialized") continue;
    let resp;
    if (method === "initialize") {
      resp = {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "empire-egress-mcp", version: "1.0.0" },
        },
      };
    } else if (method === "tools/list") {
      resp = { jsonrpc: "2.0", id, result: { tools: TOOLS } };
    } else if (method === "tools/call") {
      try {
        const name = params.name;
        const args = params.arguments || {};
        let out;
        if (name === "analyze_zero_egress_migration") out = analyzeEgressMigration(args);
        else if (name === "verify_cloud_sla_credit_tier") out = verifySlaCredit(args);
        else if (name === "list_live_x402_bazaar_endpoints") out = await listBazaarEndpoints(args);
        else if (name === "invoke_x402_bazaar_mcp") out = await callBazaarMcp(args.card_id, args.arguments || {}, args.payment_signature || "");
        else throw new Error(`Unknown tool: ${name}`);
        resp = { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], isError: false } };
      } catch (err) {
        resp = { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify({ ok: false, error: String(err) }) }], isError: true } };
      }
    } else if (id !== undefined) {
      resp = { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
    }
    if (resp) process.stdout.write(`${JSON.stringify(resp)}\n`);
  }
}

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const k = argv[i].slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) out[k] = true;
      else {
        out[k] = next;
        i++;
      }
    }
  }
  return out;
}

const [cmd, ...rest] = process.argv.slice(2);
if (!cmd || cmd === "mcp-stdio") {
  await runMcpStdio();
} else if (cmd === "egress") {
  const f = parseFlags(rest);
  const res = analyzeEgressMigration({
    source_cloud: f.source || "aws_s3_cloudfront",
    target_rail: f.target || "cloudflare_r2",
    monthly_egress_gb: Number(f["egress-gb"] || 50000),
    monthly_cross_az_gb: Number(f["cross-az-gb"] || 20000),
    monthly_nat_gb: Number(f["nat-gb"] || 15000),
    storage_gb: Number(f["storage-gb"] || 25000),
    bucket_or_domain: f.bucket || "assets.example.com",
  });
  console.log(f["hcl-only"] ? res.patches.terraform_hcl : JSON.stringify(res, null, 2));
} else if (cmd === "sla") {
  const f = parseFlags(rest);
  console.log(
    JSON.stringify(
      verifySlaCredit({
        cloud_provider: f.provider || "aws_s3_ec2",
        monthly_cloud_bill_usd: Number(f["monthly-bill"]),
        outage_minutes: Number(f["outage-minutes"]),
        customer_domain: f.domain || "assets.example.com",
      }),
      null,
      2
    )
  );
} else if (cmd === "bazaar-list") {
  const f = parseFlags(rest);
  console.log(JSON.stringify(await listBazaarEndpoints({ probe_live: !f.offline }), null, 2));
} else if (cmd === "bazaar-call") {
  const [cardId, ...tail] = rest;
  const f = parseFlags(tail);
  const args = f.json ? JSON.parse(f.json) : {};
  console.log(JSON.stringify(await callBazaarMcp(cardId, args, f["payment-sig"] || ""), null, 2));
} else {
  console.error("Usage: empire-egress-mcp [egress|sla|bazaar-list|bazaar-call|mcp-stdio]");
  process.exit(1);
}
