# Cloud Egress & AI FinOps Clearinghouse (`compute-egress-surgeon`)

[![CI](https://github.com/pjrpjr/compute-token-egress-empire/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/compute-token-egress-empire/actions/workflows/ci.yml)
[![Release v2.1.0](https://img.shields.io/github/v/release/pjrpjr/compute-token-egress-empire)](https://github.com/pjrpjr/compute-token-egress-empire/releases/tag/v2.1.0)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.pjrpjr/compute-token-egress-empire/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.pjrpjr/compute-token-egress-empire)
[![Serverdex MCP](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/io-github-pjrpjr-compute-token-egress-empire?utm_source=badge)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-pjrpjr-compute-token-egress-empire-9d6c0d82/badge.svg)](https://www.tensorblock.co/mcp/servers/github-pjrpjr-compute-token-egress-empire-9d6c0d82)


Zero-dependency Python 3.12+ & Node.js FinOps toolkit and hosted clearinghouse for cutting **AWS/GCP/Azure internet egress bills (70%–95%)**, auditing **Cloudflare R2 2027 pricing changes (+23.3% storage hike)**, recovering **contractual cloud & CI SLA bill credits** (with live Sectigo RFC-3161 timestamps), and routing **multi-provider LLM workloads at 50% below frontier retail**.

- **Live R2 2027 & 30%-of-AWS Managed Zero-Egress Calculator**: [https://empire.fastmesh.dev/egress](https://empire.fastmesh.dev/egress)
- **Live Domain Egress & SLA Forensic Dossier**: `https://empire.fastmesh.dev/audit/<domain>` (e.g. [/audit/apify.com](https://empire.fastmesh.dev/audit/apify.com))
- **15%–20% Lifetime Channel Partner Program (AWS MSPs, FinOps Shops, VC Platform)**: [https://empire.fastmesh.dev/partners](https://empire.fastmesh.dev/partners)
- **Hosted Portal**: [https://pjrpjr.github.io/compute-token-egress-empire/](https://pjrpjr.github.io/compute-token-egress-empire/)

---

## Key Capabilities

1. **Cloudflare R2 2027 vs. AWS S3 / GCP / Backblaze B2 Exact-Fraction Calculator (`core_cost_crusher/`)**
   - Uses Python `fractions.Fraction` (zero floating-point drift) across published AWS S3/CloudFront (`$0.09/GB`), GCP GCS (`$0.12/GB`), Azure Blob (`$0.087/GB`), Cloudflare R2 2026 (`$0.015/GB-mo`), **Cloudflare R2 2027 (`$0.0185/GB-mo`, announced Dec 8, 2026)**, Backblaze B2 Bandwidth Alliance (`$0.006/GB-mo`, `$0` egress), and Managed 30%-of-AWS Zero-Egress (`$0.027/GB` PAYG / `$0.0207–$0.0225/GB` annual prepaid with hard spend caps).
   - Emits runnable Terraform HCL (`cloudflare_r2_bucket`, `b2_bucket`, `aws_vpc_endpoint`), `rclone sync` commands, and Envoy upstream configs.
2. **Drop-In Upstream FinOps & AI Gateway Integrations (`packaging/integrations/`)**
   - **Infracost / OpenCost CI Guard (`infracost_egress_guard.py`)** & **GitHub Action (`packaging/integrations/github-action`)**: parses `infracost breakdown --format json` and posts AWS/GCP/R2-2027 egress savings directly into PR summaries.
   - **LiteLLM (`litellm_empire_callback.py`)**, **Portkey**, and **Helicone** (`portkey_helicone_configs.md`): drop-in OpenAI/Anthropic-compatible base URL (`https://empire.fastmesh.dev/v1`) with global semantic caching, deterministic extraction surrogates, and automatic 429/5xx multi-provider failover.
3. **Contractual Cloud & GitHub Actions SLA Credit Recovery (`engine5_egress_sla_whale_hunter/`)**
   - Correlates vendor status-page outages with public DNS/HTTPS edge headers and failed CI run IDs, seals evidence hashes via live Sectigo RFC-3161 TSA, and produces ready-to-file billing support tickets.
4. **Zero-Credential Expiring Cloud Credit Co-Op & Metered Compute Lines (`engine4_credit_coop_warrant_bank/`)**
   - HMAC canary-verified blind pods running inside the contributor's own VPC (`0` root cloud credentials shared) backed by double-entry exact-Fraction accounting.

---

## Quickstart

```bash
# 1. Install zero-dependency CLI & stdio MCP server (v2.1.0)
pip install https://github.com/pjrpjr/compute-token-egress-empire/releases/download/v2.1.0/compute_egress_surgeon-2.1.0-py3-none-any.whl

# 2. Compare AWS S3/CloudFront vs R2 2027 vs Backblaze B2 vs Managed 30%-of-AWS
compute-egress-surgeon compare --source aws_s3_cloudfront --egress-gb 50000 --storage-gb 100000

# 3. Pipe Infracost JSON into GitHub PR FinOps Egress Guard
infracost breakdown --path . --format json | python3 packaging/integrations/infracost_egress_guard.py --markdown

# 4. Mint an instant $0.25 sandbox key for the live LLM & Zero-Egress Proxy
curl -sX POST https://empire.fastmesh.dev/v1/keys/sandbox -H 'Content-Type: application/json' -d '{}'

# 5. Run full local verification suite
python3 -m pytest tests/ -v
```

## Billing & Programmatic Settlement Rails

- **Enterprise / FinOps Clients**: Corporate Invoice / ACH / Wire, Corporate Card / Apple Pay ([Creem Wallet](https://bazaar.fastmesh.dev/wallet)), or `$0`-upfront 25%–30% success-only contingency.
- **Programmatic API / MCP Agents**: Streamable HTTP `/mcp` (`https://empire.fastmesh.dev/mcp`) and optional Base USDC self-serve key minting (`POST /v1/keys/mint-x402`).
