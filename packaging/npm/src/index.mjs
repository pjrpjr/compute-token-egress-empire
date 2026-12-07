import crypto from "node:crypto";

// Rates in integer ten-thousandths of USD per GB (1 USD = 10000 units) for zero float drift
export const CLOUD_EGRESS_RATE_CARDS = {
  aws_s3_cloudfront: {
    provider: "AWS S3 + Internet / CloudFront",
    internet_egress_u10k: 900n,
    cross_az_u10k: 200n,
    nat_gateway_u10k: 450n,
    storage_u10k: 230n,
    free_egress_gb: 0n,
    source_url: "https://aws.amazon.com/s3/pricing/",
  },
  gcp_gcs: {
    provider: "Google Cloud Storage (Americas/EU Standard)",
    internet_egress_u10k: 1200n,
    cross_az_u10k: 100n,
    nat_gateway_u10k: 450n,
    storage_u10k: 200n,
    free_egress_gb: 0n,
    source_url: "https://cloud.google.com/storage/pricing",
  },
  azure_blob: {
    provider: "Microsoft Azure Blob Storage",
    internet_egress_u10k: 870n,
    cross_az_u10k: 100n,
    nat_gateway_u10k: 450n,
    storage_u10k: 184n,
    free_egress_gb: 0n,
    source_url: "https://azure.microsoft.com/en-us/pricing/details/storage/blobs/",
  },
  cloudflare_r2: {
    provider: "Cloudflare R2 (Zero Egress)",
    internet_egress_u10k: 0n,
    cross_az_u10k: 0n,
    nat_gateway_u10k: 0n,
    storage_u10k: 150n,
    free_egress_gb: 0n,
    source_url: "https://developers.cloudflare.com/r2/pricing/",
  },
  backblaze_b2_bw_alliance: {
    provider: "Backblaze B2 via Bandwidth Alliance (Zero Egress to CF/Vultr)",
    internet_egress_u10k: 0n,
    cross_az_u10k: 0n,
    nat_gateway_u10k: 0n,
    storage_u10k: 60n,
    free_egress_gb: 0n,
    source_url: "https://www.backblaze.com/cloud-storage/pricing",
  },
  oci_object_free_tier: {
    provider: "Oracle Cloud Object Storage (10TB/mo Free Egress)",
    internet_egress_u10k: 85n,
    cross_az_u10k: 0n,
    nat_gateway_u10k: 0n,
    storage_u10k: 255n,
    free_egress_gb: 10240n,
    source_url: "https://www.oracle.com/cloud/networking/pricing/",
  },
};

export const LIVE_X402_MCP_ENDPOINTS = {
  empire_zero_egress_terraform_surgeon_v1: {
    url: "https://bazaar.fastmesh.dev/x402/cards/empire_zero_egress_terraform_surgeon_v1/mcp",
    price_usdc: "0.2500",
    summary: "Live DNS/HTTPS egress exposure fingerprint + zero-egress Terraform HCL patch",
  },
  empire_cloud_sla_refund_witness_v1: {
    url: "https://bazaar.fastmesh.dev/x402/cards/empire_cloud_sla_refund_witness_v1/mcp",
    price_usdc: "0.3000",
    summary: "Live RFC-3161 TSA sealed cloud SLA outage refund dossier",
  },
  empire_prepaid_compileout_gateway_v1: {
    url: "https://bazaar.fastmesh.dev/x402/cards/empire_prepaid_compileout_gateway_v1/mcp",
    price_usdc: "0.1500",
    summary: "Prepaid V4-01 DFA compile-out & LLM arbitrage clearing planner",
  },
  empire_compute_warrant_waterfall_v1: {
    url: "https://bazaar.fastmesh.dev/x402/cards/empire_compute_warrant_waterfall_v1/mcp",
    price_usdc: "0.2000",
    summary: "Exact-Fraction compute-for-warrant perpetual waterfall & blind-pod settler",
  },
};

function gcd(a, b) {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x || 1n;
}

function fracStr(u10k) {
  const g = gcd(u10k, 10000n);
  return `${(u10k / g).toString()}/${(10000n / g).toString()}`;
}

function toUsd(u10k) {
  return Number(u10k) / 10000;
}

export function analyzeEgressMigration({
  source_cloud = "aws_s3_cloudfront",
  target_rail = "cloudflare_r2",
  monthly_egress_gb = 50000,
  monthly_cross_az_gb = 20000,
  monthly_nat_gb = 15000,
  storage_gb = 25000,
  bucket_or_domain = "assets.example.com",
} = {}) {
  const src = CLOUD_EGRESS_RATE_CARDS[source_cloud];
  const dst = CLOUD_EGRESS_RATE_CARDS[target_rail];
  if (!src || !dst) throw new Error(`Unsupported cloud pair: ${source_cloud} -> ${target_rail}`);
  const eg = BigInt(Math.trunc(monthly_egress_gb));
  const az = BigInt(Math.trunc(monthly_cross_az_gb));
  const nat = BigInt(Math.trunc(monthly_nat_gb));
  const st = BigInt(Math.trunc(storage_gb));
  if (eg <= 0n || az < 0n || nat < 0n || st < 0n) throw new Error("Invalid volume arguments");

  const incumbent =
    eg * src.internet_egress_u10k +
    az * src.cross_az_u10k +
    nat * src.nat_gateway_u10k +
    st * src.storage_u10k;

  const billableEg = eg > dst.free_egress_gb ? eg - dst.free_egress_gb : 0n;
  const collapsed = billableEg * dst.internet_egress_u10k + st * dst.storage_u10k;
  const savings = incumbent - collapsed;
  const collapsePct = incumbent > 0n ? Number((savings * 10000n) / incumbent) / 100 : 0;

  const cleanBucket =
    String(bucket_or_domain || "zero-egress-assets")
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 63) || "zero-egress-assets";

  const terraformHcl =
    `# V5-083 Zero-Egress Migration Patch (${src.provider} -> ${dst.provider})\n` +
    `resource "cloudflare_r2_bucket" "empire_zero_egress" {\n` +
    `  account_id = var.cloudflare_account_id\n` +
    `  name       = "${cleanBucket}"\n` +
    `  location   = "WNAM"\n` +
    `}\n\n` +
    `resource "aws_vpc_endpoint" "s3_gateway_zero_nat" {\n` +
    `  vpc_id            = var.vpc_id\n` +
    `  service_name      = "com.amazonaws.\${var.aws_region}.s3"\n` +
    `  vpc_endpoint_type = "Gateway"\n` +
    `}\n`;

  return {
    ok: true,
    source_cloud: src.provider,
    target_rail: dst.provider,
    incumbent_monthly_usd: Math.round(toUsd(incumbent) * 100) / 100,
    collapsed_monthly_usd: Math.round(toUsd(collapsed) * 100) / 100,
    monthly_savings_usd: Math.round(toUsd(savings) * 100) / 100,
    annual_savings_usd: Math.round(toUsd(savings * 12n) * 100) / 100,
    egress_collapse_pct: Math.round(collapsePct * 100) / 100,
    exact_fractions: {
      incumbent_monthly: fracStr(incumbent),
      collapsed_monthly: fracStr(collapsed),
      monthly_savings: fracStr(savings),
    },
    patches: {
      terraform_hcl: terraformHcl,
      rclone_migration_cmd: `rclone sync s3:${cleanBucket} r2:${cleanBucket} --transfers=32 --checkers=64 --s3-no-check-bucket --fast-list`,
    },
    rate_sources: [src.source_url, dst.source_url],
  };
}

export function verifySlaCredit({
  cloud_provider = "aws_s3_ec2",
  monthly_cloud_bill_usd,
  outage_minutes,
  customer_domain = "assets.example.com",
} = {}) {
  const bill = Number(monthly_cloud_bill_usd);
  const mins = Number(outage_minutes);
  if (!Number.isFinite(bill) || bill <= 0 || !Number.isFinite(mins) || mins <= 0) {
    throw new Error("monthly_cloud_bill_usd and outage_minutes must be positive");
  }
  const upMins = Math.max(0, 43200 - Math.round(mins));
  const availPct = (upMins / 43200) * 100;
  let creditPct = 0;
  if (availPct < 95) creditPct = cloud_provider.includes("gcp") ? 50 : 100;
  else if (availPct < 99) creditPct = 25;
  else if (availPct < 99.9) creditPct = 10;

  const claimAmount = Math.round(((bill * creditPct) / 100) * 100) / 100;
  const dossier = {
    customer_domain,
    cloud_provider,
    monthly_cloud_bill_usd: bill,
    outage_minutes: mins,
    availability_pct: Math.round(availPct * 10000) / 10000,
    sla_credit_pct: creditPct,
    claim_amount_usd: claimAmount,
    created_at_utc: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
  };
  const sha = crypto.createHash("sha256").update(JSON.stringify(dossier)).digest("hex");
  return { ok: true, dossier, evidence_sha256: sha };
}

export async function listBazaarEndpoints({ probe_live = true } = {}) {
  const results = [];
  for (const [card_id, meta] of Object.entries(LIVE_X402_MCP_ENDPOINTS)) {
    const entry = { card_id, ...meta };
    if (probe_live) {
      try {
        const resp = await fetch(meta.url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
        });
        entry.live_http_status = resp.status;
        entry.live_ok = resp.ok;
        entry.body = await resp.json().catch(() => null);
      } catch (err) {
        entry.live_ok = false;
        entry.error = String(err);
      }
    }
    results.push(entry);
  }
  return {
    ok: true,
    portal_url: "https://pjrpjr.github.io/compute-token-egress-empire/",
    wallet_topup_url: "https://bazaar.fastmesh.dev/wallet",
    endpoints: results,
  };
}

export async function callBazaarMcp(card_id, args = {}, payment_signature = "") {
  const meta = LIVE_X402_MCP_ENDPOINTS[card_id];
  if (!meta) throw new Error(`Unknown card_id: ${card_id}`);
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  };
  if (payment_signature) {
    headers["PAYMENT-SIGNATURE"] = payment_signature;
    headers["X-PAYMENT"] = payment_signature;
  }
  const resp = await fetch(meta.url, {
    method: "POST",
    headers,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: card_id, arguments: args },
    }),
  });
  const text = await resp.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {
    // keep raw text
  }
  return {
    card_id,
    endpoint: meta.url,
    ok: resp.ok,
    http_status: resp.status,
    payment_required: resp.status === 402,
    payment_required_header: resp.headers.get("payment-required") || "",
    wallet_topup_url: "https://bazaar.fastmesh.dev/wallet",
    body,
  };
}
