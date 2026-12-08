# Upstream FinOps & AI Gateway Parasitic Integration Recipes

Drop-in zero-friction integrations for **LiteLLM**, **Portkey AI Gateway**, **Helicone**, **Infracost**, and **OpenCost** connecting directly to `https://empire.fastmesh.dev` with optional **15%–20% lifetime Channel Partner attribution** (`https://empire.fastmesh.dev/partners`).

---

## 1. LiteLLM Proxy (`litellm_config.yaml` + `EmpireFinOpsCallback`)

```yaml
model_list:
  - model_name: claude-sonnet-4.6
    litellm_params:
      model: openai/anthropic/claude-sonnet-4.6
      api_base: https://empire.fastmesh.dev/v1
      api_key: os.environ/EMPIRE_API_KEY
      extra_headers:
        X-Empire-Partner-Ref: "emp_part_YOUR_ID"
```

Instant `$0.25` sandbox key (zero signup):
```bash
curl -sX POST https://empire.fastmesh.dev/v1/keys/sandbox -H 'Content-Type: application/json' -d '{}'
```

---

## 2. Portkey AI Gateway (OpenAI-Compatible Custom Host)

```json
{
  "strategy": { "mode": "fallback" },
  "targets": [
    {
      "provider": "openai",
      "custom_host": "https://empire.fastmesh.dev/v1",
      "api_key": "${EMPIRE_API_KEY}",
      "override_params": { "model": "anthropic/claude-sonnet-4.6" },
      "custom_headers": { "X-Empire-Partner-Ref": "emp_part_YOUR_ID" }
    }
  ]
}
```

---

## 3. Helicone Dual-Layer Observability + 50%-Off Wholesale Arbitrage

```python
from openai import OpenAI

client = OpenAI(
    base_url="https://gateway.helicone.ai/v1",
    api_key="emp_live_YOUR_EMPIRE_KEY",
    default_headers={
        "Helicone-Auth": "Bearer YOUR_HELICONE_KEY",
        "Helicone-Target-Url": "https://empire.fastmesh.dev",
        "X-Empire-Partner-Ref": "emp_part_YOUR_ID",
    },
)
```

---

## 4. Infracost & OpenCost CI Egress Tax Guard (AWS/GCP + R2 2027 Hike)

```bash
# Pipe Infracost JSON directly into the zero-dependency FinOps guard:
infracost breakdown --path . --format json \
  | python3 packaging/integrations/infracost_egress_guard.py \
      --partner-ref emp_part_YOUR_ID \
      --markdown

# Or add to GitHub Actions (.github/workflows/finops-egress-guard.yml):
#   - uses: pjrpjr/compute-token-egress-empire/packaging/integrations/github-action@main
#     with:
#       infracost-json: infracost.json
#       partner-ref: emp_part_YOUR_ID
```

---

## 5. AWS MSP / FinOps Consultancy / VC Portfolio Ops 1-to-1,000 Partner Kit

1. Sign your instant 15%–20% lifetime revenue-share agreement (SHA-256 + HMAC verified): `https://empire.fastmesh.dev/partners`
2. Send any client or portfolio company their live forensic cloud egress & SLA witness dossier:
   - `https://empire.fastmesh.dev/audit/<client-domain>?ref=YOUR_PARTNER_ID`
   - `https://empire.fastmesh.dev/egress?ref=YOUR_PARTNER_ID`
3. Earn 15%–20% recurring cash on Managed Zero-Egress annual plans (`$2,700`–`$49,680/yr`), SLA recovery engagements, and LLM gateway top-ups.
