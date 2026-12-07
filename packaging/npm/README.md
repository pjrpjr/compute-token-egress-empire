# @pjrpjr/empire-egress-mcp

Zero-dependency Node.js CLI & Model Context Protocol (MCP) stdio server for:
- Exact integer micro-USD AWS/GCP/Azure -> Cloudflare R2 / Backblaze B2 / OCI zero-egress savings + runnable Terraform HCL
- Exact 30-day AWS/GCP/Azure SLA outage credit tier verification
- Live connector to the 4 Causal Bazaar Base Mainnet USDC `x402` Streamable HTTP MCP endpoints

## Install

```bash
npm install -g @pjrpjr/empire-egress-mcp --registry=https://npm.pkg.github.com
# or direct tarball from GitHub Release
npm install -g https://github.com/pjrpjr/compute-token-egress-empire/releases/download/v1.0.0/pjrpjr-empire-egress-mcp-1.0.0.tgz
```

## Usage

```bash
empire-egress-mcp egress --egress-gb 50000 --cross-az-gb 20000 --nat-gb 15000 --storage-gb 25000 --bucket assets.example.com
empire-egress-mcp sla --provider aws_s3_ec2 --monthly-bill 150000 --outage-minutes 65
empire-egress-mcp bazaar-list
empire-egress-mcp mcp-stdio
```

Source & portal: https://github.com/pjrpjr/compute-token-egress-empire
