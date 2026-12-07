# Compute Egress Surgeon & Empire MCP Packages

Zero-dependency CLI tools and Model Context Protocol (MCP) stdio servers for:

1. **AWS / GCP / Azure -> Cloudflare R2 / Backblaze B2 / OCI Zero-Egress Optimization** — exact rational (`Fraction` / `BigInt`) savings calculation with runnable Terraform HCL, `rclone sync`, and Envoy routing configs.
2. **Cloud SLA Outage Credit Verification & RFC-3161 TSA Timestamping** — exact 30-day availability credit tier verification (AWS S3/EC2, GCP Compute/GCS, Azure Storage/VMs) with optional live RFC-3161 DER witness sealing via DigiCert / Sectigo / FreeTSA.
3. **Live Causal Bazaar `x402` MCP Relay** — direct connector to all 4 live Base Mainnet USDC `x402` Streamable HTTP MCP endpoints:
   - `https://bazaar.fastmesh.dev/x402/cards/empire_zero_egress_terraform_surgeon_v1/mcp` (`$0.25` USDC)
   - `https://bazaar.fastmesh.dev/x402/cards/empire_cloud_sla_refund_witness_v1/mcp` (`$0.30` USDC)
   - `https://bazaar.fastmesh.dev/x402/cards/empire_prepaid_compileout_gateway_v1/mcp` (`$0.15` USDC)
   - `https://bazaar.fastmesh.dev/x402/cards/empire_compute_warrant_waterfall_v1/mcp` (`$0.20` USDC)

## Install

### Python (`compute-egress-surgeon`, Python 3.12+ stdlib only)

```bash
# Direct install from GitHub Release wheel (zero dependencies)
pip install https://github.com/pjrpjr/compute-token-egress-empire/releases/download/v1.0.0/compute_egress_surgeon-1.0.0-py3-none-any.whl

# Or from source
pip install "git+https://github.com/pjrpjr/compute-token-egress-empire.git#subdirectory=packaging/python"
```

### Node.js (`@pjrpjr/empire-egress-mcp`, Node 18+ stdlib only)

```bash
# Direct install from GitHub Release tarball
npm install -g https://github.com/pjrpjr/compute-token-egress-empire/releases/download/v1.0.0/pjrpjr-empire-egress-mcp-1.0.0.tgz

# Or via GitHub Packages
npm install -g @pjrpjr/empire-egress-mcp --registry=https://npm.pkg.github.com
```

## Quick CLI Examples

```bash
# Calculate AWS S3/CloudFront -> Cloudflare R2 savings & emit Terraform HCL
compute-egress-surgeon egress --source aws_s3_cloudfront --target cloudflare_r2 \
  --egress-gb 50000 --cross-az-gb 20000 --nat-gb 15000 --storage-gb 25000 --bucket assets.example.com

# Verify AWS SLA outage tier and seal with live RFC-3161 TSA receipt
compute-egress-surgeon sla --provider aws_s3_ec2 --monthly-bill 150000 --outage-minutes 65 --domain assets.example.com --rfc3161

# Probe all 4 live Causal Bazaar x402 MCP endpoints
compute-egress-surgeon bazaar-list

# Launch stdio MCP server for Claude Desktop / Cursor / Windsurf / Antigravity
empire-egress-mcp
```

## MCP Client Configuration

```json
{
  "mcpServers": {
    "compute-egress-surgeon": {
      "command": "empire-egress-mcp"
    }
  }
}
```

Or connect directly to any of the 4 remote Streamable HTTP `x402` MCP endpoints listed above.
Portal & Creem Fiat Top-Up: https://pjrpjr.github.io/compute-token-egress-empire/
