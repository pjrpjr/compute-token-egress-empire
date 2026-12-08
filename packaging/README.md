# Compute Egress Surgeon & FinOps Integrations (`v2.1.0`)

Zero-dependency Python & Node.js CLI tools, CI/CD FinOps guards, AI gateway adapters, and MCP servers for cloud egress reduction and SLA credit recovery.

## 1. Install CLI & MCP (`v2.1.0`)

```bash
# Python 3.12+ (zero external dependencies)
pip install https://github.com/pjrpjr/compute-token-egress-empire/releases/download/v2.1.0/compute_egress_surgeon-2.1.0-py3-none-any.whl

# Node.js 18+ (zero external dependencies)
npm install -g https://github.com/pjrpjr/compute-token-egress-empire/releases/download/v1.0.0/pjrpjr-empire-egress-mcp-1.0.1.tgz
```

## 2. CLI Commands (Updated for Dec 8, 2026 Cloudflare R2 2027 Pricing)

```bash
# Compare AWS S3/CloudFront vs R2 2027 ($0.0185/GB-mo) vs Backblaze B2 ($0.006/GB-mo) vs Managed 30%-of-AWS
compute-egress-surgeon compare --source aws_s3_cloudfront --egress-gb 50000 --storage-gb 100000

# Generate runnable Terraform HCL & rclone migration command
compute-egress-surgeon egress --source aws_s3_cloudfront --target cloudflare_r2_2027 \
  --egress-gb 50000 --cross-az-gb 20000 --nat-gb 15000 --storage-gb 25000 --bucket assets.example.com

# Verify AWS/GCP/Azure SLA outage credit tier with live RFC-3161 TSA timestamp
compute-egress-surgeon sla --provider aws_s3_ec2 --monthly-bill 150000 --outage-minutes 65 --domain assets.example.com --rfc3161
```

## 3. Upstream FinOps & AI Gateway Integrations (`packaging/integrations/`)

- **Infracost / OpenCost CI Guard**: `packaging/integrations/infracost_egress_guard.py`
- **GitHub Action**: `pjrpjr/compute-token-egress-empire/packaging/integrations/github-action@main`
- **LiteLLM Proxy & Callback**: `packaging/integrations/litellm_empire_callback.py`
- **Portkey & Helicone Recipes**: `packaging/integrations/portkey_helicone_configs.md`

## Live Hosted Tools & Channel Partner Program

- **R2 2027 & 30%-of-AWS Managed Zero-Egress Calculator**: https://empire.fastmesh.dev/egress
- **15%–20% Lifetime Channel Partner Portal**: https://empire.fastmesh.dev/partners
- **Live Domain Egress & SLA Dossier**: `https://empire.fastmesh.dev/audit/<domain>`
