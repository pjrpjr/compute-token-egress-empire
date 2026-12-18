# compute-egress-surgeon

Pure Python 3.12+ stdlib CLI and Model Context Protocol (MCP) stdio server for cloud egress elimination, SLA outage refund math + RFC-3161 timestamp witnesses, and live Causal Bazaar `x402` Base Mainnet USDC MCP orchestration.

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-pjrpjr-compute-token-egress-empire-9d6c0d82/badge.svg)](https://www.tensorblock.co/mcp/servers/github-pjrpjr-compute-token-egress-empire-9d6c0d82)

## Features

- **Zero-Float Exact Rational Egress Solver**: Computes exact `fractions.Fraction` monthly/annual savings moving AWS S3/CloudFront, GCP Cloud Storage, or Azure Blob to Cloudflare R2 (`$0.00/GB` egress), Backblaze B2 Bandwidth Alliance, or Oracle Cloud 10 TB Free Tier, emitting runnable Terraform HCL, `rclone sync`, and Envoy route configs.
- **Cloud SLA Credit Tier Verifier + Live RFC-3161 TSA Witness**: Verifies published AWS S3/EC2, GCP Compute/GCS, and Azure SLA credit tiers over a 30-day (`43,200`-minute) window and optionally seals canonical SHA-256 claim dossiers with live RFC-3161 DER receipts from DigiCert / Sectigo / FreeTSA.
- **Live Causal Bazaar `x402` MCP Connector**: Lists and invokes all 4 live Streamable HTTP `x402` MCP cards at `bazaar.fastmesh.dev/x402/cards/empire_*/mcp` with structured `HTTP 402 PAYMENT-REQUIRED` payment metadata inspection.
- **Spec-Compliant MCP Stdio Server (`empire-egress-mcp`)**: Drop-in local MCP server for Claude Desktop, Cursor, Windsurf, Cline, and Antigravity.

## Usage

```bash
compute-egress-surgeon egress --egress-gb 50000 --cross-az-gb 20000 --nat-gb 15000 --storage-gb 25000 --bucket assets.example.com
compute-egress-surgeon compare --source aws_s3_cloudfront --egress-gb 100000 --storage-gb 25000
compute-egress-surgeon sla --provider aws_s3_ec2 --monthly-bill 150000 --outage-minutes 65 --domain assets.example.com
compute-egress-surgeon bazaar-list
empire-egress-mcp
```

MIT Licensed. Source & portal: https://github.com/pjrpjr/compute-token-egress-empire
