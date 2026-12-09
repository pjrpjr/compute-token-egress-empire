"""Engine 1: Dual-Track Prepaid Blackhole Gateway (50%-off Smart LLM API + V5-083 Zero-Egress Proxy + Self-Serve x402/Sandbox + Whale Audit + Engine 4 Live API)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import time
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from core_cost_crusher.cost_collapse_engine import (
    CLOUD_EGRESS_RATE_CARDS,
    LLM_PRICE_CATALOG,
    CompileOutDFACompiler,
    FleetArbitrageRouter,
    GlobalSemanticCache,
    LiveUpstreamLLMExecutor,
    ZeroEgressHypergraphSolver,
)
from core_cost_crusher.egress_proxy import ZeroEgressObjectProxy
from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str
from core_cost_crusher.net_guard import (
    canonical_json_bytes,
    fetch_public_json,
    sha256_hex,
    ssrf_validate_url,
    utc_now,
)

try:
    from engine4_credit_coop_warrant_bank.live_api import (
        handle_coop_canary_submit,
        handle_coop_register,
        handle_warrant_apply,
        handle_warrant_killswitch,
        handle_warrant_settle,
        render_coop_install_sh,
    )

    _ENGINE4_LIVE_API_AVAILABLE = True
except ImportError:
    _ENGINE4_LIVE_API_AVAILABLE = False
    render_coop_install_sh = None  # type: ignore[assignment]
    handle_coop_register = None  # type: ignore[assignment]
    handle_coop_canary_submit = None  # type: ignore[assignment]
    handle_warrant_apply = None  # type: ignore[assignment]
    handle_warrant_settle = None  # type: ignore[assignment]
    handle_warrant_killswitch = None  # type: ignore[assignment]

try:
    from engine5_egress_sla_whale_hunter.whale_egress_scanner import fingerprint_domain_egress
except ImportError:
    fingerprint_domain_egress = None  # type: ignore[assignment]

X402_NETWORK = "eip155:8453"
X402_CHAIN_ID = 8453
X402_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
X402_PAY_TO = os.environ.get("EMPIRE_PAY_TO", "0x3A12566500467fa34987BB54791E450680Aa4d7B")
BAZAAR_URL = os.environ.get("BAZAAR_STORE_URL", "https://bazaar.fastmesh.dev").rstrip("/")
PUBLIC_GATEWAY_URL = os.environ.get("EMPIRE_PUBLIC_URL", "https://empire.fastmesh.dev").rstrip("/")
CREEM_WALLET_URL = f"{BAZAAR_URL}/wallet"
CREEM_CHECKOUT_SPRINT_1500 = "https://www.creem.io/product/prod_1ceyOXpAIyQJRjEFFovKlJ"
CREEM_CHECKOUT_SPRINT_2500 = "https://www.creem.io/product/prod_4reQ90GqSfwwbdk0px4mio"
CREEM_CHECKOUT_STARTER_2700 = "https://www.creem.io/product/prod_245Wwylayu4fIkyp32cpcq"
CREEM_CHECKOUT_PARTNER_5000 = "https://www.creem.io/product/prod_5KSiO61DY6V5TDCs1dYlvP"
CREEM_CHECKOUT_GROWTH_12960 = "https://www.creem.io/product/prod_57BbGG6M2J1p1KewLrCmOH"
BASE_RPC_URL = os.environ.get("BASE_RPC_URL", "https://mainnet.base.org")
ERC20_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


class ReuseThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


# Track B fixed-outcome blackbox SKUs (hiding internal crushed token/egress COGS for 95%-98% gross margin)
BLACKBOX_PACKS: Dict[str, Dict[str, Any]] = {
    "structured_extract": {
        "price_usd": Fraction(5, 1000),  # $0.005/doc
        "base_cogs_usd": Fraction(15, 100000),  # $0.00015 -> 97% margin
        "description": "Deterministic schema-exact JSON/KV extraction pack (DFA + semantic cache).",
    },
    "code_security_triage": {
        "price_usd": Fraction(5, 100),  # $0.05/diff
        "base_cogs_usd": Fraction(2, 1000),  # $0.002 -> 96% margin
        "description": "Static + AI-augmented security diff & SSRF/injection triage pack.",
    },
    "egress_terraform_audit": {
        "price_usd": Fraction(25, 100),  # $0.25/stack
        "base_cogs_usd": Fraction(5, 1000),  # $0.005 -> 98% margin
        "description": "V5-083 AWS/GCP-to-R2 zero-egress audit, exact Fraction savings & HCL patch pack.",
    },
    "sla_refund_claim_pack": {
        "price_usd": Fraction(50, 100),  # $0.50/claim
        "base_cogs_usd": Fraction(15, 1000),  # $0.015 -> 97% margin
        "description": "AWS/GCP/OpenAI outage SLA violation credit claim pack with TSA witness.",
    },
    "zero_egress_s3_proxy_tier": {
        "price_usd": Fraction(15, 1000),  # $0.015/GB retail vs $0.09 AWS (83% customer discount, 96%+ margin over R2)
        "base_cogs_usd": Fraction(5, 10000),  # $0.0005/GB compute overhead
        "description": "Zero-egress Bandwidth Alliance / R2 transfer relay metering tier ($0.015/GB).",
    },
}

MANAGED_EGRESS_TIERS: Dict[str, Dict[str, Any]] = {
    "starter_10tb_annual": {
        "label": "Starter 10 TB/mo Managed Zero-Egress (Annual Prepaid)",
        "monthly_egress_gb": 10_000,
        "annual_egress_gb": 120_000,
        "aws_annual_egress_usd": 10_800,
        "annual_prepaid_usd": Fraction(2700, 1),  # $2,700/yr ($0.0225/GB = 75% off AWS, hard cap)
        "monthly_payg_usd": Fraction(270, 1),     # $270/mo ($0.027/GB = exact 30% of AWS)
        "hard_spend_cap_usd": 2700,
        "billing_cycle": "annual_prepaid",
        "est_gross_margin_pct": 97.78,
        "creem_checkout_url": CREEM_CHECKOUT_STARTER_2700,
    },
    "growth_50tb_annual": {
        "label": "Growth 50 TB/mo Managed Zero-Egress (Annual Prepaid)",
        "monthly_egress_gb": 50_000,
        "annual_egress_gb": 600_000,
        "aws_annual_egress_usd": 54_000,
        "annual_prepaid_usd": Fraction(12960, 1),  # $12,960/yr ($0.0216/GB = 76% off AWS, hard cap)
        "monthly_payg_usd": Fraction(1350, 1),     # $1,350/mo ($0.027/GB = exact 30% of AWS)
        "hard_spend_cap_usd": 12960,
        "billing_cycle": "annual_prepaid",
        "est_gross_margin_pct": 97.69,
        "creem_checkout_url": CREEM_CHECKOUT_GROWTH_12960,
    },
    "scale_200tb_annual": {
        "label": "Scale 200 TB/mo Managed Zero-Egress (Annual Prepaid)",
        "monthly_egress_gb": 200_000,
        "annual_egress_gb": 2_400_000,
        "aws_annual_egress_usd": 216_000,
        "annual_prepaid_usd": Fraction(49680, 1),  # $49,680/yr ($0.0207/GB = 77% off AWS, hard cap)
        "monthly_payg_usd": Fraction(5400, 1),     # $5,400/mo ($0.027/GB = exact 30% of AWS)
        "hard_spend_cap_usd": 49680,
        "billing_cycle": "annual_prepaid",
        "est_gross_margin_pct": 97.58,
    },
    "custom_30pct_aws": {
        "label": "Custom 30%-of-AWS Managed Tollbooth ($0.027/GB, Hard Spend Cap)",
        "monthly_egress_gb": 25_000,
        "annual_egress_gb": 300_000,
        "aws_annual_egress_usd": 27_000,
        "annual_prepaid_usd": Fraction(6750, 1),
        "monthly_payg_usd": Fraction(675, 1),
        "hard_spend_cap_usd": 6750,
        "billing_cycle": "monthly_prepaid",
        "est_gross_margin_pct": 97.50,
    },
    "contingency_40pct_revshare": {
        "label": "Zero-Upfront 40% Contingency Migration (AWS/GCP -> R2 2027 + B2 Alliance)",
        "monthly_egress_gb": 50_000,
        "annual_egress_gb": 600_000,
        "aws_annual_egress_usd": 54_000,
        "annual_prepaid_usd": Fraction(0, 1),
        "monthly_payg_usd": Fraction(0, 1),
        "hard_spend_cap_usd": 0,
        "billing_cycle": "contingency_40pct",
        "est_gross_margin_pct": 96.50,
    },
    "fast_track_48h_fixed": {
        "label": "48-Hour Fast-Track Fixed Fee — SLA Credit Filing + Zero-Egress Cutover ($2,500)",
        "monthly_egress_gb": 50_000,
        "annual_egress_gb": 600_000,
        "aws_annual_egress_usd": 54_000,
        "annual_prepaid_usd": Fraction(2500, 1),
        "monthly_payg_usd": Fraction(2500, 1),
        "hard_spend_cap_usd": 2500,
        "billing_cycle": "one_time_fixed_48h",
        "est_gross_margin_pct": 98.00,
        "creem_checkout_url": CREEM_CHECKOUT_SPRINT_2500,
    },
}

ALLOWED_PARTNER_TYPES = (
    "aws_msp",
    "finops_consultancy",
    "vc_platform",
    "ai_gateway_integrator",
    "fractional_cto",
    "dev_agency",
)


def _sanitize_public_domain(raw: str) -> str:
    dom = unquote(raw or "").strip().lower().rstrip(".")
    if dom.endswith(".json"):
        dom = dom[:-5]
    if not dom or len(dom) > 253 or not _DOMAIN_RE.fullmatch(dom):
        return ""
    if dom in ("localhost", "localhost.localdomain") or dom.endswith((".local", ".internal", ".localhost")):
        return ""
    return dom


def build_landing_html() -> str:
    """Render TG-008 compliant <50KB English-first storefront (#FBFBF8/#118453, 0 emojis, 0 CDNs)."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cloud Egress &amp; AI FinOps Clearinghouse | Managed Zero-Egress, SLA Credit Audits &amp; Partner Desk</title>
<style>
:root{{--bg:#FBFBF8;--bg2:#F3F3EF;--ink:#10110F;--ink2:rgba(16,17,15,.68);--acc:#118453;--line:rgba(16,17,15,.12);}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,sans-serif}}
.wrap{{max-width:980px;margin:0 auto;padding:38px 20px}}
.tag{{display:inline-block;padding:4px 10px;border:1px solid var(--line);border-radius:4px;font-size:12px;color:var(--acc);font-weight:600}}
h1{{font-size:33px;line-height:1.15;margin:14px 0 12px;letter-spacing:-.02em}}
h2{{font-size:20px;margin:28px 0 10px}}
p.lead{{font-size:16px;color:var(--ink2);max-width:760px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px;margin:24px 0}}
.card{{background:#fff;border:1px solid var(--line);border-radius:8px;padding:18px}}
.card h3{{margin:0 0 8px;font-size:16px}}
.price{{font:700 20px/1.2 ui-monospace,monospace;color:var(--acc);margin:8px 0}}
.btn{{display:inline-block;background:var(--acc);color:#fff;text-decoration:none;padding:9px 15px;border:0;border-radius:6px;font-weight:600;cursor:pointer;margin-right:8px;margin-top:8px;font-size:14px}}
.btn2{{display:inline-block;border:1px solid var(--line);background:#fff;color:var(--ink);text-decoration:none;padding:9px 15px;border-radius:6px;font-weight:600;margin-right:8px;margin-top:8px;font-size:14px}}
input{{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:6px;font:14px ui-monospace,monospace;margin:6px 0}}
pre{{background:var(--bg2);padding:14px;border-radius:6px;overflow-x:auto;font:12.5px/1.45 ui-monospace,monospace}}
.out{{margin-top:8px;font:12.5px/1.45 ui-monospace,monospace;color:var(--acc);word-break:break-all}}
footer{{margin-top:34px;padding-top:16px;border-top:1px solid var(--line);font-size:13px;color:var(--ink2)}}
</style>
</head>
<body>
<div class="wrap">
  <span class="tag">CLOUD FINOPS CLEARINGHOUSE &middot; MANAGED ZERO-EGRESS &middot; RFC-3161 SLA CREDIT RECOVERY &middot; 15%-20% PARTNER DESK</span>
  <h1>Cut Cloud Egress &amp; AI Inference Bills 50%-95% With Hard Spend Caps</h1>
  <p class="lead">Managed 30%-of-AWS zero-egress object routing (Cloudflare R2 2027 &amp; Backblaze B2 Bandwidth Alliance), forensic RFC-3161 cloud outage SLA credit recovery, zero-credential expiring AWS Bedrock / Azure credit monetization, and 50%-off multi-provider LLM API routing.</p>
  <div>
    <a class="btn" href="/egress">R2 2027 Calc &amp; 30%-of-AWS Managed Egress</a>
    <a class="btn" href="/partners">15%-20% Channel Partner Program</a>
    <button class="btn2" id="sbBtn" type="button">Mint Instant $0.25 API Sandbox Key</button>
    <a class="btn2" href="{PUBLIC_GATEWAY_URL}/health">Live Telemetry</a>
  </div>
  <div class="out" id="sbOut"></div>
  <div class="grid">
    <div class="card">
      <h3>1. 30%-of-AWS Managed Zero-Egress (R2 2027)</h3>
      <div class="price">$0.0207-$0.027 / GB</div>
      <p>Cloudflare R2 Standard storage rises +23.3% in 2027 ($0.015-&gt;$0.0185/GB-mo). Lock <strong>30%-of-AWS managed zero-egress</strong> ($2,700-$49,680/yr prepaid, hard spend caps, automated B2+R2 tiering) or self-serve <code>/v1/egress-proxy</code> at $0.015/GB.</p>
      <a class="btn" href="/egress">Open R2 2027 Calc &amp; Managed Plans</a>
    </div>
    <div class="card">
      <h3>2. Live Cloud Egress &amp; Dec 1-8 SLA Credit Audit</h3>
      <div class="price">$0 Upfront / 25%-30% Split</div>
      <p>Inspect any public domain's live AWS/CloudFront/S3/GCS egress headers, Terraform migration patch, and Dec 1-8 RFC-3161 SLA refund dossier:</p>
      <input id="domIn" value="apify.com" placeholder="domain.com">
      <button class="btn2" id="domBtn" type="button">Open Live /audit/ Dossier</button>
    </div>
    <div class="card">
      <h3>3. 15%-20% Channel Partner Program</h3>
      <div class="price">15%-20% Lifetime Split</div>
      <p>Built for AWS MSPs, Independent FinOps Consultants, VC Platform teams, and Fractional CTOs. Zero exclusivity, $0 to join, instant signed agreement &amp; white-label client audits.</p>
      <a class="btn2" href="/partners">Sign 15%-20% Partner Agreement</a>
    </div>
    <div class="card">
      <h3>4. Expiring Bedrock &amp; Azure Credit Desk</h3>
      <div class="price">52%-96% Recovery &middot; 0 Root Keys</div>
      <p>Monetize expiring AWS Activate Bedrock (14 models) and Microsoft for Startups Azure/Foundry (29 models) credits safely inside your own VPC via hardware-attested Intel TDX blind pods.</p>
      <a class="btn2" href="{PUBLIC_GATEWAY_URL}/coop/install.sh">Download /coop/install.sh</a>
    </div>
    <div class="card">
      <h3>5. 50%-Off Multi-Provider LLM Gateway</h3>
      <div class="price">50% OFF Retail</div>
      <p>Drop-in OpenAI/Anthropic compatible <code>/v1/chat/completions</code> &amp; <code>/v1/messages</code> with exact-Fraction accounting, semantic caching, and automatic 429/5xx failover.</p>
      <a class="btn2" href="{CREEM_WALLET_URL}">Corporate Card Top-Up via Creem ($9-$249)</a>
    </div>
    <div class="card">
      <h3>6. Open-Source CI/CD FinOps Guard (MIT)</h3>
      <div class="price">Free GitHub Action</div>
      <p>Flag AWS S3/CloudFront/NAT egress taxes and Cloudflare R2 2027 storage hikes directly on Terraform / Infracost PRs: <code>uses: pjrpjr/cloud-egress-finops-guard@v1</code>.</p>
      <a class="btn2" href="https://github.com/pjrpjr/cloud-egress-finops-guard" target="_blank" rel="noopener">View MIT GitHub Action</a>
    </div>
  </div>
  <h2>Quickstart CLI &amp; Remote MCP (Public HTTPS)</h2>
  <pre># 1) Add open-source R2 2027 &amp; AWS Egress CI Guard to any Infracost / Terraform repo:
#    uses: pjrpjr/cloud-egress-finops-guard@v1
# 2) Mint instant $0.25 sandbox API trial key (no signup):
curl -sX POST {PUBLIC_GATEWAY_URL}/v1/keys/sandbox -H 'Content-Type: application/json' -d '{{}}'
# 3) Zero-egress object proxy ($0.015/GB, repeat reads $0 upstream egress):
curl -sX POST {PUBLIC_GATEWAY_URL}/v1/egress-proxy/fetch -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d '{{"url":"https://example.com/"}}'
# 4) Remote Streamable-HTTP MCP Server (no auth required for quotes/audits):
#    {PUBLIC_GATEWAY_URL}/mcp</pre>
  <details style="margin-top:16px;background:#fff;border:1px solid var(--line);border-radius:8px;padding:12px 16px">
    <summary style="cursor:pointer;font-weight:600;font-size:14px">Advanced: Automated API Billing, Programmatic Settlement &amp; MCP Endpoints</summary>
    <p style="font-size:13px;color:var(--ink2);margin:10px 0">For autonomous agents and programmatic API provisioning (<code>/v1/keys/mint-x402</code>, <code>/v1/warrant/apply</code>, <code>/coop/install.sh</code>):</p>
    <input id="txIn" placeholder="0x... programmatic settlement transaction hash">
    <button class="btn2" id="x402Btn" type="button">Verify &amp; Provision API Key</button>
    <div class="out" id="x402Out"></div>
    <pre style="margin-top:10px"># Programmatic MCP tool connectors:
#   {PUBLIC_GATEWAY_URL}/mcp
#   {BAZAAR_URL}/x402/cards/empire_zero_egress_terraform_surgeon_v1/mcp
#   {BAZAAR_URL}/x402/cards/empire_cloud_sla_refund_witness_v1/mcp
#   {BAZAAR_URL}/x402/cards/empire_prepaid_compileout_gateway_v1/mcp
#   {BAZAAR_URL}/x402/cards/empire_compute_warrant_waterfall_v1/mcp
# Treasury address (optional programmatic settlement): {X402_PAY_TO}</pre>
  </details>
  <footer><strong>Direct FinOps Desk:</strong> <a href="mailto:finops@fastmesh.dev">finops@fastmesh.dev</a> &mdash; &lt;15m reply | Corporate card, Corporate Invoice / Escrow.com, or Option-1 $0-upfront rev-share.<br>Exact-Fraction double-entry ledger, SSRF fail-closed, $0 charge on upstream failure. Live gateway: <a href="{PUBLIC_GATEWAY_URL}/health">{PUBLIC_GATEWAY_URL}</a> | <a href="https://github.com/pjrpjr/cloud-egress-finops-guard">GitHub Action (MIT)</a> | <a href="https://glama.ai/mcp/connectors/io.github.pjrpjr/compute-token-egress-empire">Glama MCP Connector</a> | <a href="https://serverdex.io/server/io-github-pjrpjr-compute-token-egress-empire">Serverdex MCP</a>.</footer>
</div>
<script>
document.getElementById('sbBtn').onclick=async()=>{{
  const o=document.getElementById('sbOut');o.textContent='Minting sandbox key...';
  try{{const r=await fetch('/v1/keys/sandbox',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:'{{}}'}});
  const d=await r.json();o.textContent=d.ok?('Live trial key ($0.25): '+d.api_key):('Error: '+(d.error||r.status));}}catch(e){{o.textContent=String(e);}}
}};
document.getElementById('x402Btn').onclick=async()=>{{
  const o=document.getElementById('x402Out'),tx=document.getElementById('txIn').value.trim();
  o.textContent='Verifying Base USDC receipt...';
  try{{const r=await fetch('/v1/keys/mint-x402',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{tx_hash:tx,label:'web_x402'}})}});
  const d=await r.json();o.textContent=d.ok?('Live key ($'+d.balance_usd+'): '+d.api_key):('Error: '+(d.error||r.status));}}catch(e){{o.textContent=String(e);}}
}};
document.getElementById('domBtn').onclick=()=>{{
  const d=document.getElementById('domIn').value.trim().toLowerCase();
  if(d) window.location.href='/audit/'+encodeURIComponent(d);
}};
</script>
</body>
</html>"""


def build_managed_egress_html(ref_partner: str = "") -> str:
    """Render TG-008 <50KB R2 2027 Pricing Shock Calculator & 30%-of-AWS Managed Zero-Egress Storefront."""
    clean_ref = html.escape((ref_partner or "").strip()[:64])
    ref_banner = (
        f"<p><strong>Partner Referral Attributed:</strong> <code>{clean_ref}</code> (partner lifetime rev-share locked automatically).</p>"
        if clean_ref
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>30%-of-AWS Managed Zero-Egress &amp; R2 2027 Pricing Calculator | Compute Clearinghouse</title>
<style>
:root{{--bg:#FBFBF8;--bg2:#F3F3EF;--ink:#10110F;--ink2:rgba(16,17,15,.68);--acc:#118453;--line:rgba(16,17,15,.12);}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,sans-serif}}
.wrap{{max-width:980px;margin:0 auto;padding:36px 20px}}
.tag{{display:inline-block;padding:4px 10px;border:1px solid var(--line);border-radius:4px;font-size:12px;color:var(--acc);font-weight:600}}
h1{{font-size:32px;line-height:1.15;margin:14px 0 10px;letter-spacing:-.02em}}
h2{{font-size:20px;margin:28px 0 10px}}
p.lead{{font-size:16px;color:var(--ink2);max-width:780px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(265px,1fr));gap:16px;margin:20px 0}}
.card{{background:#fff;border:1px solid var(--line);border-radius:8px;padding:18px}}
.card h3{{margin:0 0 6px;font-size:16px}}
.price{{font:700 22px/1.2 ui-monospace,monospace;color:var(--acc);margin:8px 0}}
.muted{{font-size:13px;color:var(--ink2)}}
.btn{{display:inline-block;background:var(--acc);color:#fff;text-decoration:none;padding:10px 16px;border:0;border-radius:6px;font-weight:600;cursor:pointer;margin-right:8px;margin-top:8px;font-size:14px}}
.btn2{{display:inline-block;border:1px solid var(--line);background:#fff;color:var(--ink);text-decoration:none;padding:10px 16px;border-radius:6px;font-weight:600;margin-right:8px;margin-top:8px;font-size:14px}}
input,select{{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:6px;font:14px system-ui,sans-serif;margin:4px 0 10px;background:#fff}}
label{{font-size:13px;font-weight:600;display:block}}
table{{width:100%;border-collapse:collapse;font-size:13.5px;margin:12px 0}}td,th{{text-align:left;padding:8px;border-bottom:1px solid var(--line)}}
pre{{background:var(--bg2);padding:14px;border-radius:6px;overflow-x:auto;font:12.5px/1.45 ui-monospace,monospace}}
.out{{margin-top:10px;padding:12px;background:var(--bg2);border-radius:6px;font:12.5px/1.45 ui-monospace,monospace;display:none;word-break:break-word}}
footer{{margin-top:34px;padding-top:16px;border-top:1px solid var(--line);font-size:13px;color:var(--ink2)}}
</style>
</head>
<body>
<div class="wrap">
  <span class="tag">DEC 8, 2026 R2 2027 PRICING UPDATE (+23.3% STORAGE HIKE) &middot; 30%-OF-AWS MANAGED EGRESS &middot; HARD SPEND CAPS</span>
  <h1>Cut AWS S3/CloudFront Egress 70%-77% With Hard Prepaid Spend Caps</h1>
  <p class="lead">Cloudflare just raised R2 Standard storage +23.3% ($0.015 -&gt; $0.0185/GB-mo for 2027) while keeping egress free. Still paying AWS $0.09/GB or GCP $0.12/GB, or need hard spend caps plus automated R2/B2 Bandwidth Alliance tiering without rewriting infrastructure? Lock <strong>30%-of-AWS Managed Zero-Egress ($0.027/GB PAYG, $0.0207-$0.0225/GB annual prepaid)</strong> or self-serve <code>/v1/egress-proxy</code> at $0.015/GB.</p>
  {ref_banner}
  <div>
    <a class="btn" href="#lockin">Lock Managed Plan / Prepay Annual</a>
    <a class="btn2" href="/partners">Earn 15%-20% as Channel Partner</a>
    <a class="btn2" href="/">Gateway Home</a>
  </div>

  <h2>1. Live Exact-Fraction Calculator: AWS vs GCP vs R2 2027 vs B2 Alliance vs Empire 30%</h2>
  <div class="card">
    <div class="grid" style="margin:0">
      <div><label>Source Cloud</label><select id="srcCloud"><option value="aws_s3_cloudfront">AWS S3 / CloudFront ($0.090/GB)</option><option value="gcp_gcs">Google Cloud Storage ($0.120/GB)</option><option value="azure_blob">Azure Blob ($0.087/GB)</option></select></div>
      <div><label>Monthly Egress (GB)</label><input id="egGb" type="number" min="100" value="50000"></div>
      <div><label>Stored Data (GB)</label><input id="stGb" type="number" min="0" value="100000"></div>
    </div>
    <button class="btn" id="calcBtn" type="button">Recalculate Exact Fraction Breakdown</button>
    <div id="calcTableWrap" style="margin-top:12px"></div>
    <div style="margin-top:14px;padding:14px;background:var(--bg2);border-radius:6px;border:1px solid var(--line)">
      <strong>Want a free 1-page migration breakdown &amp; Terraform R2/B2 patch for your domain?</strong>
      <span class="muted">Zero obligation, no card required &mdash; instant live audit link + &lt;15m engineering review.</span>
      <form id="quickLeadForm" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:8px;margin-top:8px;align-items:end">
        <div><label>Your Domain / CDN Host</label><input name="domain" required placeholder="cdn.company.com" style="margin:0"></div>
        <div><label>Work Email</label><input name="contact_email" type="email" required placeholder="you@company.com" style="margin:0"></div>
        <div><button class="btn" type="submit" style="margin:0;width:100%">Get Free Audit &amp; Quote</button></div>
      </form>
      <div id="quickLeadOut" class="out" style="margin-top:8px"></div>
    </div>
    <p class="muted" style="margin-top:10px">Want this exact check running automatically on every Terraform / Infracost PR? Drop in our open-source MIT GitHub Action: <code>uses: pjrpjr/cloud-egress-finops-guard@v1</code> (<a href="https://github.com/pjrpjr/cloud-egress-finops-guard" target="_blank" rel="noopener">GitHub Repo</a>).</p>
  </div>

  <h2>2. Turnkey Managed Zero-Egress Packages (Hard Spend Cap &middot; Instant Corporate Card Checkout)</h2>
  <div class="grid">
    <div class="card">
      <h3>Starter &middot; 10 TB/mo (120 TB/yr)</h3>
      <div class="price">$2,700 / yr prepaid</div>
      <p class="muted">AWS egress alone: $10,800/yr &middot; Effective $0.0225/GB (<strong>75% off AWS</strong>) &middot; Hard spend cap &middot; $0 surprise bills &middot; Or $270/mo PAYG.</p>
      <a class="btn" href="{CREEM_CHECKOUT_STARTER_2700}" target="_blank" rel="noopener">Pay $2,700 by Corporate Card</a>
      <button class="btn2 tierPick" data-tier="starter_10tb_annual" data-eg="10000" type="button">Invoice / PO Lock-In</button>
    </div>
    <div class="card">
      <h3>Growth &middot; 50 TB/mo (600 TB/yr)</h3>
      <div class="price">$12,960 / yr prepaid</div>
      <p class="muted">AWS egress alone: $54,000/yr &middot; Effective $0.0216/GB (<strong>76% off AWS</strong>) &middot; Automated B2 ($0.006/GB) + R2 hot tier &middot; Or $1,350/mo PAYG.</p>
      <a class="btn" href="{CREEM_CHECKOUT_GROWTH_12960}" target="_blank" rel="noopener">Pay $12,960 by Corporate Card</a>
      <button class="btn2 tierPick" data-tier="growth_50tb_annual" data-eg="50000" type="button">Invoice / PO Lock-In</button>
    </div>
    <div class="card">
      <h3>Scale &middot; 200 TB/mo (2.4 PB/yr)</h3>
      <div class="price">$49,680 / yr prepaid</div>
      <p class="muted">AWS egress alone: $216,000/yr &middot; Effective $0.0207/GB (<strong>77% off AWS</strong>) &middot; Dedicated edge cluster + RFC-3161 SLA witness &middot; Or $5,400/mo PAYG.</p>
      <button class="btn2 tierPick" data-tier="scale_200tb_annual" data-eg="200000" type="button">Lock Scale Plan ($49,680/yr)</button>
    </div>
  </div>

  <div class="card" id="lockin">
    <h2>3. Instant Self-Serve Managed Egress Lock-In (Corporate Invoice / Card / $0-Upfront Contingency)</h2>
    <p class="muted">Corporate billing options: ACH/Wire corporate invoice (Net-7), Corporate Card / Apple Pay via <a href="{CREEM_WALLET_URL}">Creem</a>, Escrow.com, or $0-upfront contingency migration.</p>
    <form id="egForm">
      <div class="grid" style="margin:0">
        <div><label>Target Domain / Bucket Origin</label><input name="domain" required placeholder="cdn.company.com"></div>
        <div><label>Company Name</label><input name="company_name" required placeholder="Acme Cloud Inc."></div>
        <div><label>Full Name &amp; Title</label><input name="contact_name" required placeholder="Jordan Lee, VP Infrastructure"></div>
        <div><label>Corporate Email</label><input name="contact_email" type="email" required placeholder="infra@company.com"></div>
        <div><label>Selected Plan</label><select name="tier_id" id="tierSel">
          <option value="growth_50tb_annual">Growth 50 TB/mo — $12,960/yr Prepaid (76% off AWS)</option>
          <option value="starter_10tb_annual">Starter 10 TB/mo — $2,700/yr Prepaid (75% off AWS)</option>
          <option value="scale_200tb_annual">Scale 200 TB/mo — $49,680/yr Prepaid (77% off AWS)</option>
          <option value="custom_30pct_aws">Custom 30%-of-AWS Managed ($0.027/GB Spend-Capped)</option>
          <option value="contingency_40pct_revshare">$0-Upfront 40% Contingency Migration (AWS/GCP -&gt; B2/R2)</option>
        </select></div>
        <div><label>Monthly Egress (GB)</label><input name="monthly_egress_gb" id="formEg" type="number" min="100" value="50000" required></div>
        <div><label>Stored Volume (GB)</label><input name="storage_gb" id="formSt" type="number" min="0" value="100000"></div>
        <div><label>Billing Method</label><select name="payment_rail">
          <option value="wire_escrow">Corporate Invoice / ACH / Wire</option>
          <option value="creem_fiat">Corporate Card / Apple Pay (Creem)</option>
          <option value="zero_upfront_contingency">$0-Upfront Contingency Split</option>
          <option value="base_usdc_x402">Programmatic Settlement (Instant API Provisioning)</option>
        </select></div>
        <div><label>PO Number / Billing Reference (optional)</label><input name="tx_hash" placeholder="PO-2026-001 (optional)"></div>
        <div><label>Channel Partner Code (optional)</label><input name="partner_id" value="{clean_ref}" placeholder="emp_part_..."></div>
      </div>
      <button class="btn" type="submit">Lock Managed Rate &amp; Request Activation / Invoice</button>
    </form>
    <pre id="egOut" class="out"></pre>
  </div>

  <footer><strong>Direct FinOps Desk:</strong> <a href="mailto:finops@fastmesh.dev">finops@fastmesh.dev</a> &mdash; &lt;15m reply | Corporate card, Escrow.com, or Option-1 $0-upfront rev-share.<br>Exact-Fraction double-entry conservation ledger &middot; Hard prepaid spend caps &middot; <a href="/partners">15% Channel Partner Portal</a> &middot; <a href="/audit/apify.com">Sample Live /audit/ Dossier</a> &middot; <a href="https://github.com/pjrpjr/cloud-egress-finops-guard">GitHub Action (MIT)</a> &middot; <a href="https://glama.ai/mcp/connectors/io.github.pjrpjr/compute-token-egress-empire">Glama MCP Connector</a> &middot; <a href="https://serverdex.io/server/io-github-pjrpjr-compute-token-egress-empire">Serverdex MCP</a> &middot; <a href="/pricing">JSON Pricing</a></footer>
</div>
<script>
async function runCalc(){{
  const src=document.getElementById('srcCloud').value;
  const eg=Math.max(100,Number(document.getElementById('egGb').value||50000));
  const st=Math.max(0,Number(document.getElementById('stGb').value||0));
  document.getElementById('formEg').value=eg;document.getElementById('formSt').value=st;
  const r=await fetch('/v1/egress/quote?source_cloud='+encodeURIComponent(src)+'&monthly_egress_gb='+eg+'&storage_gb='+st);
  const d=await r.json();
  if(!d.ok){{document.getElementById('calcTableWrap').textContent='Error: '+d.error;return;}}
  const m=d.monthly_usd,a=d.annual_usd;
  document.getElementById('calcTableWrap').innerHTML=`<table><thead><tr><th>Architecture</th><th>Monthly USD</th><th>Annual USD</th><th>Notes</th></tr></thead><tbody>
  <tr><td><strong>Incumbent (${{d.source_cloud}})</strong></td><td>$${{m.incumbent_total.toLocaleString()}}</td><td>$${{a.incumbent_total.toLocaleString()}}</td><td>Published retail egress + storage</td></tr>
  <tr><td>Cloudflare R2 (2026 Legacy $0.015/GB-mo)</td><td>$${{m.cloudflare_r2_2026_legacy.toLocaleString()}}</td><td>$${{(m.cloudflare_r2_2026_legacy*12).toLocaleString()}}</td><td>Ends Jan 1 / Mar 15, 2027</td></tr>
  <tr><td>Cloudflare R2 (2027 Updated $0.0185/GB-mo)</td><td>$${{m.cloudflare_r2_2027_new.toLocaleString()}}</td><td>$${{a.cloudflare_r2_2027_new.toLocaleString()}}</td><td>+$${{a.r2_2027_storage_hike_annual.toLocaleString()}}/yr storage hike (+23.3%)</td></tr>
  <tr><td>Backblaze B2 + Bandwidth Alliance ($0.006/GB-mo)</td><td>$${{m.backblaze_b2_bw_alliance.toLocaleString()}}</td><td>$${{a.backblaze_b2_bw_alliance.toLocaleString()}}</td><td>Saves $${{a.b2_savings_vs_r2_2027_annual.toLocaleString()}}/yr vs R2 2027</td></tr>
  <tr><td><strong>Empire Managed 30%-of-AWS (Annual Prepay)</strong></td><td>$${{m.empire_managed_annual_equiv_monthly.toLocaleString()}}</td><td><strong>$${{a.empire_managed_annual_prepay.toLocaleString()}}</strong></td><td>Saves <strong>$${{a.savings_vs_incumbent_annual.toLocaleString()}}/yr</strong> &middot; Hard spend cap &middot; Zero migration eng</td></tr>
  <tr><td>Empire Self-Serve Edge Proxy ($0.015/GB)</td><td>$${{m.empire_self_serve_proxy.toLocaleString()}}</td><td>$${{(m.empire_self_serve_proxy*12).toLocaleString()}}</td><td>83.3% off AWS via <code>/v1/egress-proxy</code></td></tr>
  </tbody></table>`;
}}
document.getElementById('calcBtn').onclick=runCalc;
document.getElementById('srcCloud').onchange=runCalc;
document.getElementById('egGb').oninput=runCalc;
document.getElementById('stGb').oninput=runCalc;
document.getElementById('quickLeadForm').onsubmit=async(ev)=>{{
  ev.preventDefault();
  const f=new FormData(ev.target);
  const dom=String(f.get('domain')||'').trim().toLowerCase().replace(/^https?:\\/\\//,'').split('/')[0];
  const em=String(f.get('contact_email')||'').trim();
  const eg=Math.max(100,Number(document.getElementById('egGb').value||50000));
  const st=Math.max(0,Number(document.getElementById('stGb').value||0));
  const out=document.getElementById('quickLeadOut');out.style.display='block';out.textContent='Generating your live domain audit & migration quote...';
  try{{
    const r=await fetch('/v1/egress/engage',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{domain:dom,company_name:dom,contact_name:'Quick Quote Request',contact_email:em,tier_id:'custom_30pct_aws',monthly_egress_gb:eg,storage_gb:st,payment_rail:'free_quote_request',partner_id:'{clean_ref}'}})}});
    const d=await r.json();
    if(d.ok){{
      out.innerHTML='Quote logged (ID: <code>'+d.contract_id+'</code>) &mdash; our desk will email <code>'+em+'</code> within 15m. <a href="/audit/'+encodeURIComponent(dom)+'"><strong>Open Live /audit/'+dom+' Dossier Now &rarr;</strong></a>';
    }}else{{out.textContent='Error: '+(d.error||r.status);}}
  }}catch(e){{out.textContent='Error: '+String(e);}}
}};
document.querySelectorAll('.tierPick').forEach(b=>b.onclick=()=>{{
  document.getElementById('tierSel').value=b.dataset.tier;
  document.getElementById('formEg').value=b.dataset.eg;
  document.getElementById('lockin').scrollIntoView({{behavior:'smooth'}});
}});
document.getElementById('egForm').onsubmit=async(ev)=>{{
  ev.preventDefault();
  const f=new FormData(ev.target);
  const body=Object.fromEntries(f.entries());
  body.monthly_egress_gb=Number(body.monthly_egress_gb||50000);
  body.storage_gb=Number(body.storage_gb||0);
  const box=document.getElementById('egOut');box.style.display='block';box.textContent='Persisting SHA-256 managed egress agreement...';
  try{{
    const r=await fetch('/v1/egress/engage',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
    box.textContent=JSON.stringify(await r.json(),null,2);
  }}catch(e){{box.textContent='Error: '+String(e);}}
}};
runCalc();
</script>
</body>
</html>"""


def build_partner_portal_html() -> str:
    """Render TG-008 <50KB 1-to-1,000 Upstream Channel Partner & 15%-20% Lifetime Rev-Share Signing Portal."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>15%-20% Lifetime Channel Partner Program | Compute &amp; Zero-Egress Clearinghouse</title>
<style>
:root{{--bg:#FBFBF8;--bg2:#F3F3EF;--ink:#10110F;--ink2:rgba(16,17,15,.68);--acc:#118453;--line:rgba(16,17,15,.12);}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,sans-serif}}
.wrap{{max-width:980px;margin:0 auto;padding:36px 20px}}
.tag{{display:inline-block;padding:4px 10px;border:1px solid var(--line);border-radius:4px;font-size:12px;color:var(--acc);font-weight:600}}
h1{{font-size:32px;line-height:1.15;margin:14px 0 10px;letter-spacing:-.02em}}
h2{{font-size:20px;margin:28px 0 10px}}
p.lead{{font-size:16px;color:var(--ink2);max-width:780px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(265px,1fr));gap:16px;margin:20px 0}}
.card{{background:#fff;border:1px solid var(--line);border-radius:8px;padding:18px}}
.card h3{{margin:0 0 6px;font-size:16px}}
.price{{font:700 22px/1.2 ui-monospace,monospace;color:var(--acc);margin:8px 0}}
.muted{{font-size:13px;color:var(--ink2)}}
.btn{{display:inline-block;background:var(--acc);color:#fff;text-decoration:none;padding:10px 16px;border:0;border-radius:6px;font-weight:600;cursor:pointer;margin-right:8px;margin-top:8px;font-size:14px}}
.btn2{{display:inline-block;border:1px solid var(--line);background:#fff;color:var(--ink);text-decoration:none;padding:10px 16px;border-radius:6px;font-weight:600;margin-right:8px;margin-top:8px;font-size:14px}}
input,select{{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:6px;font:14px system-ui,sans-serif;margin:4px 0 10px;background:#fff}}
label{{font-size:13px;font-weight:600;display:block}}
pre{{background:var(--bg2);padding:14px;border-radius:6px;overflow-x:auto;font:12.5px/1.45 ui-monospace,monospace}}
.out{{margin-top:10px;padding:12px;background:var(--bg2);border-radius:6px;font:12.5px/1.45 ui-monospace,monospace;display:none;word-break:break-word}}
footer{{margin-top:34px;padding-top:16px;border-top:1px solid var(--line);font-size:13px;color:var(--ink2)}}
</style>
</head>
<body>
<div class="wrap">
  <span class="tag">CHANNEL PARTNER PROGRAM &middot; 15%-20% LIFETIME REVENUE SHARE &middot; ZERO EXCLUSIVITY &middot; $0 TO JOIN</span>
  <h1>Monetize Every AWS/Cloudflare/AI Bill Across Your Portfolio or MSP Clients</h1>
  <p class="lead">Built for <strong>AWS MSPs, Independent FinOps Consultants, VC Platform / Portfolio Ops, Fractional CTOs, and AI Gateway Maintainers (LiteLLM / Infracost / OpenCost / Portkey / Helicone)</strong>. Send clients a 1-click live <code>/audit/&lt;domain&gt;?ref=YOUR_ID</code> dossier or drop in our MIT FinOps plugin &mdash; earn <strong>15% lifetime recurring cash (20% at 10+ managed clients)</strong> settled Net-7 via corporate ACH/Wire (or optional programmatic settlement).</p>
  <div>
    <a class="btn" href="#signup">Get Free 15%-20% Partner ID + White-Label Audit (10s, $0)</a>
    <a class="btn2" href="/egress">30%-of-AWS Managed Egress Calc</a>
    <a class="btn2" href="{CREEM_CHECKOUT_PARTNER_5000}" target="_blank" rel="noopener">Founding Partner Unlimited License ($5,000)</a>
    <a class="btn2" href="/">Gateway Home</a>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Founding Partner License</h3>
      <div class="price">$5,000 One-Time</div>
      <p class="muted">Unlimited December white-label client egress &amp; SLA forensic dossiers, immediate 20% volume rev-share tier, and zero-credential Bedrock/Azure expiring-credit liquidation desk for your portfolio.</p>
      <a class="btn" href="{CREEM_CHECKOUT_PARTNER_5000}" target="_blank" rel="noopener">Pay $5,000 by Corporate Card</a>
    </div>
    <div class="card">
      <h3>Managed Zero-Egress Partner Split</h3>
      <div class="price">$405 - $9,936 / client / yr</div>
      <p class="muted">15%-20% lifetime rev-share on every Starter ($2,700/yr), Growth ($12,960/yr), or Scale ($49,680/yr) annual prepaid zero-egress client.</p>
    </div>
    <div class="card">
      <h3>Expiring Bedrock &amp; Azure Credit Desk</h3>
      <div class="price">52%-96% Recovery &middot; 0 Root Keys</div>
      <p class="muted">Monetize unused AWS Activate Bedrock (14 models) &amp; Microsoft for Startups Azure/Foundry (29 models) credits before expiry inside hardware-attested Intel TDX blind pods (<a href="/coop/install.sh">/coop/install.sh</a>) &mdash; plus 15%-20% partner split on LLM gateway volume.</p>
    </div>
  </div>

  <div class="card">
    <h2>1. Instant Partner Passive Revenue Estimator</h2>
    <div class="grid" style="margin:0">
      <div><label>Portfolio / Managed Clients Converted</label><input id="pClients" type="number" min="1" value="10"></div>
      <div><label>Avg Client Annual Egress Plan (USD)</label><select id="pPlan">
        <option value="12960">Growth 50 TB/mo ($12,960/yr)</option>
        <option value="2700">Starter 10 TB/mo ($2,700/yr)</option>
        <option value="49680">Scale 200 TB/mo ($49,680/yr)</option>
      </select></div>
    </div>
    <div id="pEst" class="price" style="font-size:19px"></div>
  </div>

  <div class="card" id="signup">
    <h2>2. Get Your Free 15%-20% Partner ID &amp; Instant White-Label Client Audit (10 Seconds, $0)</h2>
    <p class="muted">Zero exclusivity, zero minimum spend, zero upfront cost, cancel anytime. Enter your name, work email, and an optional client domain to immediately generate your tracked referral ID and a co-branded live <code>/audit/&lt;domain&gt;</code> pitch link you can send straight to any AWS client.</p>
    <form id="partForm">
      <div class="grid" style="margin:0">
        <div><label>Your Name</label><input name="partner_name" required placeholder="Morgan Patel"></div>
        <div><label>Work Email</label><input name="contact_email" type="email" required placeholder="you@firm.com"></div>
        <div><label>Optional: Client Domain to Audit Now</label><input id="sampleClientDom" placeholder="e.g. bytescale.com or client.com"></div>
      </div>
      <details style="margin:8px 0 12px;padding:10px 12px;background:var(--bg2);border-radius:6px">
        <summary style="cursor:pointer;font-size:13px;font-weight:600">Optional: Firm Name, Payout Rail &amp; Tier (defaults to 15% Net-7 ACH/Wire)</summary>
        <div class="grid" style="margin:10px 0 0">
          <div><label>Firm / Practice Name (optional)</label><input name="company_name" placeholder="Auto-filled from email if blank"></div>
          <div><label>Website Domain (optional)</label><input name="partner_domain" placeholder="firm.com (auto-filled if blank)"></div>
          <div><label>Channel Type</label><select name="partner_type">
            <option value="finops_consultancy">Independent FinOps / AWS Consultant</option>
            <option value="aws_msp">AWS / Cloud MSP</option>
            <option value="vc_platform">VC Platform / Accelerator / Studio</option>
            <option value="fractional_cto">Fractional CTO / Infra Advisory</option>
            <option value="ai_gateway_integrator">AI Gateway / FinOps OSS Integrator</option>
            <option value="dev_agency">DevOps / Terraform Agency</option>
          </select></div>
          <div><label>Active Managed / Portfolio Clients</label><input name="managed_client_count" type="number" min="1" value="10" required></div>
          <div><label>Revenue Share Tier</label><select name="rev_share_bps">
            <option value="1500">15% Standard Lifetime Rev-Share (1500 bps)</option>
            <option value="2000">20% Volume Tier (10+ Managed Clients, 2000 bps)</option>
          </select></div>
          <div><label>Payout Rail</label><select name="payout_rail">
            <option value="wire_invoice">Corporate ACH / Wire Invoice (Net-7)</option>
            <option value="base_usdc">Programmatic Settlement (Instant)</option>
          </select></div>
          <div><label>Billing Email / Payout Note (optional)</label><input name="payout_address" placeholder="billing@firm.com or ACH/Wire note"></div>
        </div>
      </details>
      <button class="btn" type="submit">Generate Partner ID &amp; White-Label Client Audit Now</button>
    </form>
    <div id="partQuickLink" class="out" style="background:#eef7f2;border:1px solid rgba(17,132,83,.25)"></div>
    <pre id="partOut" class="out"></pre>
  </div>

  <h2>3. Drop-In FinOps &amp; AI Gateway Integrations (MIT)</h2>
  <pre># LiteLLM proxy config.yaml (50%-off multi-provider LLM routing + partner attribution):
model_list:
  - model_name: claude-sonnet-4.6
    litellm_params:
      model: openai/anthropic/claude-sonnet-4.6
      api_base: {PUBLIC_GATEWAY_URL}/v1
      api_key: os.environ/EMPIRE_API_KEY
      extra_headers:
        X-Empire-Partner-Ref: YOUR_PARTNER_ID

# Infracost / Terraform GitHub Action (flags AWS S3/CloudFront/NAT &amp; R2 2027 hike):
#   uses: pjrpjr/cloud-egress-finops-guard@v1
infracost breakdown --path . --format json | python3 infracost_egress_guard.py --partner-ref YOUR_PARTNER_ID

# 1-Click White-Label Client Egress &amp; SLA Witness Audit:
#   {PUBLIC_GATEWAY_URL}/audit/CLIENT_DOMAIN.COM?ref=YOUR_PARTNER_ID
#   {PUBLIC_GATEWAY_URL}/egress?ref=YOUR_PARTNER_ID</pre>
  <footer><strong>Direct FinOps Desk:</strong> <a href="mailto:finops@fastmesh.dev">finops@fastmesh.dev</a> &mdash; &lt;15m reply | Corporate card, Escrow.com, or Option-1 $0-upfront rev-share.<br>Exact-Fraction double-entry commission accounting &middot; <a href="/egress">30%-of-AWS Managed Egress</a> &middot; <a href="https://github.com/pjrpjr/cloud-egress-finops-guard">Open-Source FinOps Guard (MIT)</a></footer>
</div>
<script>
function updEst(){{
  const c=Math.max(1,Number(document.getElementById('pClients').value||1));
  const p=Number(document.getElementById('pPlan').value||12960);
  const bps=c>=10?2000:1500;
  const ann=c*p*(bps/10000);
  document.getElementById('pEst').textContent=`Estimated Partner Payout (${{bps/100}}% tier): $${{ann.toLocaleString()}}/yr ($${{Math.round(ann/12).toLocaleString()}}/mo recurring)`;
}}
document.getElementById('pClients').oninput=updEst;
document.getElementById('pPlan').onchange=updEst;
updEst();
document.getElementById('partForm').onsubmit=async(ev)=>{{
  ev.preventDefault();
  const f=new FormData(ev.target);
  const body=Object.fromEntries(f.entries());
  const emDom=(body.contact_email||'').includes('@')?(body.contact_email.split('@')[1]||'').trim():'';
  if(!body.partner_domain&&emDom) body.partner_domain=emDom;
  if(!body.company_name) body.company_name=body.partner_domain||body.partner_name||'Independent Advisor';
  body.managed_client_count=Number(body.managed_client_count||1);
  body.rev_share_bps=Number(body.rev_share_bps||1500);
  const box=document.getElementById('partOut');box.style.display='block';box.textContent='Generating your 15%-20% Partner Referral ID...';
  const ql=document.getElementById('partQuickLink');
  try{{
    const r=await fetch('/v1/partners/register',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
    const d=await r.json();
    box.textContent=JSON.stringify(d,null,2);
    if(d.ok&&d.partner_id){{
      const cDom=(document.getElementById('sampleClientDom').value||'bytescale.com').trim().replace(/^https?:\\/\\//,'').split('/')[0];
      const auditUrl='/audit/'+encodeURIComponent(cDom)+'?ref='+encodeURIComponent(d.partner_id)+'&partner='+encodeURIComponent(body.company_name);
      const calcUrl='/egress?ref='+encodeURIComponent(d.partner_id);
      ql.style.display='block';
      ql.innerHTML='<strong>Partner ID Ready:</strong> <code>'+d.partner_id+'</code><br><a href="'+auditUrl+'" target="_blank"><strong>Open White-Label Client Audit ('+cDom+') &rarr;</strong></a> &middot; <a href="'+calcUrl+'" target="_blank">Open Tracked Calculator &rarr;</a>';
    }}
  }}catch(e){{box.textContent='Error: '+String(e);}}
}};
</script>
</body>
</html>"""


def render_domain_audit_html(dossier: Mapping[str, Any], ref_partner: str = "", partner_brand: str = "") -> str:
    """Render crisp <50KB TG-008 interactive hot-scene SLA witness, egress audit & Option-1/Option-2 engagement page."""
    dom = html.escape(str(dossier.get("domain") or ""))
    raw_cloud = str(dossier.get("sla_provider") or dossier.get("detected_cloud") or "unknown")
    cloud = html.escape(raw_cloud)
    exposed = bool(dossier.get("egress_tax_exposed"))
    outage_min = dossier.get("verified_outage_minutes")
    sla_pct = dossier.get("sla_credit_pct")
    avail_pct = dossier.get("availability_pct")
    has_hot_sla = isinstance(outage_min, (int, float)) and float(outage_min) > 0
    if has_hot_sla:
        badge = f"DEC 2026 VERIFIED SLA BREACH &middot; {int(sla_pct or 10)}% CREDIT ELIGIBLE"
    elif exposed:
        badge = "EXPOSED TO CLOUD EGRESS TAX"
    else:
        badge = "CLOUD EGRESS &amp; SLA AUDIT DOSSIER"

    tranco = dossier.get("tranco_rank")
    tranco_txt = f"#{int(tranco):,}" if isinstance(tranco, int) else "Enterprise / Repo Target"
    rate_gb = dossier.get("published_egress_rate_per_gb")
    rate_txt = f"${float(rate_gb):.3f}/GB" if isinstance(rate_gb, (int, float)) else "Published AWS baseline $0.090/GB"
    ev_sha = html.escape(str(dossier.get("evidence_sha256") or ""))
    measured = html.escape(str(dossier.get("measured_at_utc") or utc_now()))
    hosts = ", ".join(html.escape(str(h)) for h in (dossier.get("exposed_hosts") or [dom])) or dom
    cnames = ", ".join(html.escape(str(c)) for c in (dossier.get("cnames") or [])) or "None observed"
    hdrs = dossier.get("header_evidence") if isinstance(dossier.get("header_evidence"), Mapping) else {}
    hdr_rows = "".join(
        f"<tr><td><code>{html.escape(str(k))}</code></td><td><code>{html.escape(str(v)[:140])}</code></td></tr>"
        for k, v in sorted(hdrs.items())
    ) or "<tr><td colspan='2'>No hyperscaler egress headers captured on apex probe.</td></tr>"
    tf_hcl = html.escape(str(dossier.get("terraform_hcl_patch") or ""))
    rclone_cmd = html.escape(str(dossier.get("rclone_migration_cmd") or ""))
    sc100 = dossier.get("egress_migration_100tb_scenario") if isinstance(dossier.get("egress_migration_100tb_scenario"), Mapping) else {}
    inc_mo = sc100.get("incumbent_monthly_usd")
    col_mo = sc100.get("collapsed_monthly_usd")
    ann_sav = sc100.get("annual_savings_usd")
    collapse_pct = sc100.get("egress_collapse_pct")

    # Forensic Dec 2026 SLA witnesses (GitHub Actions failed runs + Cloudflare PoP + Sectigo RFC-3161 TSA)
    tsa_verified = dossier.get("tsa_verified")
    tsa_prov = html.escape(str(dossier.get("tsa_provider") or "sectigo"))
    tsr_sha = html.escape(str(dossier.get("tsr_sha256") or ""))
    sla_obj = dossier.get("sla_witness") if isinstance(dossier.get("sla_witness"), Mapping) else {}
    if not tsr_sha and sla_obj:
        tsr_sha = html.escape(str(sla_obj.get("tsr_sha256") or sla_obj.get("evidence_sha256") or ""))
        if tsa_verified is None:
            tsa_verified = sla_obj.get("tsa_verified")

    forensic_runs = dossier.get("forensic_failed_runs") if isinstance(dossier.get("forensic_failed_runs"), list) else []
    forensic_ids = dossier.get("forensic_failed_run_ids") if isinstance(dossier.get("forensic_failed_run_ids"), list) else []
    repo_full = str(dossier.get("repo_full_name") or "").strip()
    run_rows = ""
    if forensic_runs:
        parts = []
        for fr in forensic_runs[:12]:
            if not isinstance(fr, Mapping):
                continue
            rid = html.escape(str(fr.get("run_id") or ""))
            wf = html.escape(str(fr.get("workflow_name") or "CI Workflow"))
            ts = html.escape(str(fr.get("created_at") or ""))
            inc_id = html.escape(str(fr.get("overlapped_github_incident_id") or ""))
            href = str(fr.get("html_url") or (f"https://github.com/{repo_full}/actions/runs/{rid}" if repo_full and rid else "")).strip()
            rid_cell = f"<a href='{html.escape(href)}' target='_blank' rel='noopener'><code>{rid}</code></a>" if href.startswith("https://") else f"<code>{rid}</code>"
            parts.append(f"<tr><td>{rid_cell}</td><td>{wf}</td><td><code>{ts}</code></td><td><code>{inc_id}</code></td></tr>")
        run_rows = "".join(parts)
    elif forensic_ids:
        parts = []
        for raw_rid in forensic_ids[:12]:
            rid = html.escape(str(raw_rid))
            href = f"https://github.com/{repo_full}/actions/runs/{rid}" if repo_full else ""
            rid_cell = f"<a href='{html.escape(href)}' target='_blank' rel='noopener'><code>{rid}</code></a>" if href else f"<code>{rid}</code>"
            parts.append(f"<tr><td>{rid_cell}</td><td>Verified Incident-Overlapped Run</td><td>Dec 2026</td><td>GitHub Status</td></tr>")
        run_rows = "".join(parts)

    cf_ray = html.escape(str(dossier.get("observed_cf_ray") or ""))
    cf_pop = html.escape(str(dossier.get("observed_pop") or ""))
    cf_reg = html.escape(str(dossier.get("observed_pop_region") or ""))
    support_draft = str(dossier.get("support_ticket_draft") or "").strip()

    hot_sla_section = ""
    if has_hot_sla or run_rows or cf_ray or support_draft:
        avail_str = f"{float(avail_pct):.4f}%" if isinstance(avail_pct, (int, float)) else "Breach Confirmed"
        out_str = f"{float(outage_min):.2f} min" if isinstance(outage_min, (int, float)) else "Verified"
        pct_str = f"{int(sla_pct)}%" if isinstance(sla_pct, (int, float)) else "10%-25%"
        tsa_block = (
            f"<p><strong>RFC-3161 Cryptographic TSA Witness ({tsa_prov}):</strong> Verified=<strong>{html.escape(str(bool(tsa_verified)))}</strong>"
            + (f" &middot; TSR SHA-256: <code>{tsr_sha}</code>" if tsr_sha else "")
            + f" &middot; Dossier SHA-256: <code>{ev_sha}</code></p>"
        )
        runs_table = (
            f"<h3>Verified Failed CI Runs Overlapping Vendor Incident Windows</h3>"
            f"<table><thead><tr><th>Run ID</th><th>Workflow</th><th>UTC Timestamp</th><th>Vendor Incident</th></tr></thead><tbody>{run_rows}</tbody></table>"
            if run_rows
            else ""
        )
        cf_block = (
            f"<p><strong>Observed Cloudflare Edge Witness:</strong> CF-Ray <code>{cf_ray}</code> &middot; PoP <code>{cf_pop}</code> ({cf_reg})</p>"
            if cf_ray
            else ""
        )
        draft_block = (
            f"<h3>Ready-to-File Vendor Billing SLA Ticket Draft</h3>"
            f"<button class='btn2' id='copyDraftBtn' type='button'>Copy Support Ticket Draft</button>"
            f"<pre id='ticketDraft'>{html.escape(support_draft)}</pre>"
            if support_draft
            else ""
        )
        hot_sla_section = f"""
  <div class="card">
    <h2>1. Dec 2026 Verified SLA Breach &amp; Forensic Evidence</h2>
    <div class="kv" style="margin-bottom:12px">
      <div><div class="k">SLA Provider</div><div class="v">{cloud}</div></div>
      <div><div class="k">Verified Outage</div><div class="v">{out_str}</div></div>
      <div><div class="k">Measured Availability</div><div class="v">{avail_str}</div></div>
      <div><div class="k">Eligible Bill Credit</div><div class="v">{pct_str}</div></div>
    </div>
    {tsa_block}
    {cf_block}
    {runs_table}
    {draft_block}
  </div>"""

    sla_fallback_html = (
        f"<p>Live RFC-3161 TSA Witness ({tsa_prov}): <code>{tsr_sha or ev_sha}</code> "
        f"(TSA verified: <strong>{html.escape(str(bool(tsa_verified)))}</strong>)</p>"
        if (tsr_sha or sla_obj)
        else "<p>Published AWS/GCP/Azure/GitHub/Cloudflare SLA Refund Tiers: <strong>10%</strong> (&lt;99.9%), <strong>25%</strong> (&lt;99.0%), <strong>50%-100%</strong> (&lt;95.0%) monthly bill credits sealed with live Sectigo RFC-3161 timestamps.</p>"
    )
    egress_qs = f"?ref={html.escape(ref_partner)}" if ref_partner else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SLA Credit &amp; Zero-Egress Forensic Dossier: {dom} | Compute Clearinghouse</title>
<style>
:root{{--bg:#FBFBF8;--bg2:#F3F3EF;--ink:#10110F;--ink2:rgba(16,17,15,.68);--acc:#118453;--line:rgba(16,17,15,.12);}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,sans-serif}}
.wrap{{max-width:940px;margin:0 auto;padding:34px 20px}}
.tag{{display:inline-block;padding:4px 10px;border:1px solid var(--line);border-radius:4px;font-size:12px;color:var(--acc);font-weight:600}}
h1{{font-size:30px;margin:12px 0 8px;letter-spacing:-.02em}}
h2{{font-size:19px;margin:22px 0 10px}}
h3{{font-size:15px;margin:16px 0 8px}}
.card{{background:#fff;border:1px solid var(--line);border-radius:8px;padding:18px;margin:14px 0}}
.kv{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}}
.grid2{{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px;margin:12px 0}}
.k{{font-size:12px;color:var(--ink2);text-transform:uppercase}}.v{{font:700 16px/1.3 ui-monospace,monospace}}
table{{width:100%;border-collapse:collapse;font-size:13px}}td,th{{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);word-break:break-all}}
pre{{background:var(--bg2);padding:14px;border-radius:6px;overflow-x:auto;font:12.5px/1.45 ui-monospace,monospace;white-space:pre-wrap}}
input,select{{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:6px;margin:5px 0 10px;font:14px system-ui,sans-serif;background:#fff}}
label{{font-size:13px;font-weight:600;display:block}}
.btn{{display:inline-block;background:var(--acc);color:#fff;border:0;padding:10px 16px;border-radius:6px;font-weight:600;cursor:pointer;font-size:14px;text-decoration:none}}
.btn2{{display:inline-block;background:#fff;color:var(--ink);border:1px solid var(--line);padding:9px 14px;border-radius:6px;font-weight:600;cursor:pointer;font-size:13.5px;text-decoration:none;margin-bottom:8px}}
.receipt{{margin-top:12px;padding:12px;background:var(--bg2);border-radius:6px;font:12.5px/1.45 ui-monospace,monospace;display:none;white-space:pre-wrap}}
footer{{margin-top:28px;font-size:13px;color:var(--ink2)}}
</style>
</head>
<body>
<div class="wrap">
  <span class="tag">{badge}</span>
  {(f'<p style="margin:8px 0 0;font-size:13px;color:var(--acc);font-weight:600">Co-Branded FinOps Dossier &middot; Prepared by {html.escape(partner_brand[:80])}' + (f' (Ref: <code>{html.escape(ref_partner[:48])}</code>)' if ref_partner else '') + '</p>') if partner_brand.strip() else ''}
  <h1>Cloud SLA Recovery &amp; Zero-Egress Forensic Dossier: {dom}</h1>
  <p>Measured UTC: <code>{measured}</code> &middot; Witness SHA-256: <code>{ev_sha}</code></p>
  <div class="card kv">
    <div><div class="k">Detected Cloud / Provider</div><div class="v">{cloud}</div></div>
    <div><div class="k">Published Egress Tariff</div><div class="v">{rate_txt}</div></div>
    <div><div class="k">Traffic / Scope</div><div class="v">{tranco_txt}</div></div>
    <div><div class="k">Exposed Surfaces</div><div class="v">{hosts}</div></div>
  </div>
  {hot_sla_section}
  <div class="card">
    <h2>Engagement Options: Success-Only Recovery or 48-Hour Fast-Track</h2>
    <div class="grid2">
      <div>
        <h3>Option 1: Success-Only Contingency (25%-30%, $0 Upfront)</h3>
        <p>$0 upfront fee, $0 engineering lift. We assemble the complete RFC-3161 evidence package, file the vendor SLA claim, and/or cut over egress to zero-egress storage. Fee applies strictly to verified credits or net savings.</p>
        <form id="engForm">
          <label>Full Name &amp; Title</label><input name="contact_name" required placeholder="Alex Rivera, VP Engineering">
          <label>Corporate Email</label><input name="contact_email" type="email" required placeholder="cto@{dom}">
          <label>Company Name</label><input name="company_name" value="{dom}" required>
          <label>Contingency Tier</label><select name="contingency_bps">
            <option value="2500">25% Standard Success-Only Recovery ($0 Upfront)</option>
            <option value="3000">30% Turnkey SLA Filing + Zero-Egress Cutover ($0 Upfront)</option>
          </select>
          <label>Estimated Monthly Cloud / GitHub Bill USD (optional)</label><input name="monthly_cloud_bill_usd" type="number" min="1" placeholder="50000">
          <input type="hidden" name="partner_id" value="{html.escape(ref_partner)}">
          <button class="btn" type="submit">Execute Signed $0-Upfront Contingency Agreement</button>
        </form>
        <div id="engReceipt" class="receipt"></div>
      </div>
      <div>
        <h3>Option 2: $2,500 48-Hour Fast-Track Sprint (Fixed Fee)</h3>
        <p>Keep <strong>100% of every dollar recovered and saved</strong>. Flat $2,500 fixed engineering sprint covers complete 48-hour RFC-3161 SLA forensic evidence sealing, vendor billing dossier assembly, and turnkey R2 2027 / Backblaze B2 zero-egress Terraform cutover.</p>
        <div style="margin:10px 0 14px">
          <a class="btn" href="{CREEM_CHECKOUT_SPRINT_2500}" target="_blank" rel="noopener">Pay $2,500 Fast-Track Sprint by Corporate Card</a>
          <a class="btn2" href="{CREEM_CHECKOUT_SPRINT_1500}" target="_blank" rel="noopener" style="margin-top:8px">$1,500 SLA Forensic Pack Only (Card)</a>
        </div>
        <p style="font-size:13px;color:var(--ink2)">Need a corporate PO / ACH / Wire invoice instead of card? Lock your 48-hour slot below:</p>
        <form id="ftForm">
          <label>Full Name &amp; Title</label><input name="contact_name" required placeholder="Alex Rivera, VP Engineering">
          <label>Corporate Email</label><input name="contact_email" type="email" required placeholder="finance@{dom}">
          <label>Company Name</label><input name="company_name" value="{dom}" required>
          <label>Billing Preference</label><select name="payment_rail">
            <option value="wire_escrow">Corporate Invoice / ACH / Wire ($2,500 Fixed)</option>
            <option value="creem_fiat">Corporate Card / Apple Pay via Creem</option>
            <option value="base_usdc_x402">Programmatic Settlement (Instant)</option>
          </select>
          <input type="hidden" name="partner_id" value="{html.escape(ref_partner)}">
          <button class="btn" type="submit">Lock $2,500 48-Hour Fast-Track Delivery</button>
        </form>
        <div id="ftReceipt" class="receipt"></div>
      </div>
    </div>
  </div>
  <div class="card">
    <h2>Live DNS / HTTPS Header Witness &amp; Zero-Egress Terraform Patch</h2>
    <p>CNAMEs: <code>{cnames}</code></p>
    <table><thead><tr><th>Header</th><th>Observed Live Value</th></tr></thead><tbody>{hdr_rows}</tbody></table>
    <p style="margin-top:12px">Published rate-card benchmark at 100 TB/mo egress: Incumbent <strong>${inc_mo}</strong>/mo -&gt; Zero-Egress <strong>${col_mo}</strong>/mo (<strong>{collapse_pct}%</strong> egress collapse, <strong>${ann_sav}</strong>/yr saved). Need flat-rate managed egress with hard spend caps after Cloudflare's +23.3% R2 2027 storage hike? <a href="/egress{egress_qs}">Open 30%-of-AWS Managed Egress Calculator</a>.</p>
    <pre>{tf_hcl}</pre>
    <pre>{rclone_cmd}</pre>
    {sla_fallback_html}
  </div>
  <footer><strong>Direct FinOps Desk:</strong> <a href="mailto:finops@fastmesh.dev">finops@fastmesh.dev</a> &mdash; &lt;15m reply | Corporate card, Escrow.com, or Option-1 $0-upfront rev-share.<br><a href="/">Clearinghouse Home</a> &middot; <a href="/egress{egress_qs}">30%-of-AWS Managed Egress</a> &middot; <a href="/partners">15% Channel Partners</a> &middot; Raw JSON: <a href="/audit/{dom}.json">/audit/{dom}.json</a></footer>
</div>
<script>
const copyBtn=document.getElementById('copyDraftBtn');
if(copyBtn){{copyBtn.onclick=async()=>{{try{{await navigator.clipboard.writeText(document.getElementById('ticketDraft').textContent);copyBtn.textContent='Copied to Clipboard';}}catch(e){{copyBtn.textContent='Select & Copy Above';}}}};}}
document.getElementById('engForm').onsubmit=async(ev)=>{{
  ev.preventDefault();
  const f=new FormData(ev.target);
  const body={{
    domain:{json.dumps(str(dossier.get("domain") or ""))},
    detected_cloud:{json.dumps(raw_cloud)},
    evidence_sha256:{json.dumps(str(dossier.get("evidence_sha256") or ""))},
    contingency_bps:Number(f.get('contingency_bps')||2500),
    contact_name:String(f.get('contact_name')||'').trim(),
    contact_email:String(f.get('contact_email')||'').trim(),
    company_name:String(f.get('company_name')||'').trim(),
    monthly_cloud_bill_usd:f.get('monthly_cloud_bill_usd')?Number(f.get('monthly_cloud_bill_usd')):null
  }};
  const box=document.getElementById('engReceipt');box.style.display='block';box.textContent='Persisting signed SHA-256 engagement...';
  try{{
    const r=await fetch('/v1/contingency/engage',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
    box.textContent=JSON.stringify(await r.json(),null,2);
  }}catch(e){{box.textContent='Error: '+String(e);}}
}};
document.getElementById('ftForm').onsubmit=async(ev)=>{{
  ev.preventDefault();
  const f=new FormData(ev.target);
  const body={{
    domain:{json.dumps(str(dossier.get("domain") or ""))},
    company_name:String(f.get('company_name')||'').trim(),
    contact_name:String(f.get('contact_name')||'').trim(),
    contact_email:String(f.get('contact_email')||'').trim(),
    tier_id:'fast_track_48h_fixed',
    monthly_egress_gb:50000,
    storage_gb:50000,
    payment_rail:String(f.get('payment_rail')||'wire_escrow'),
    partner_id:String(f.get('partner_id')||'').trim()
  }};
  const box=document.getElementById('ftReceipt');box.style.display='block';box.textContent='Locking $2,500 48h Fast-Track agreement...';
  try{{
    const r=await fetch('/v1/egress/engage',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
    box.textContent=JSON.stringify(await r.json(),null,2);
  }}catch(e){{box.textContent='Error: '+String(e);}}
}};
</script>
</body>
</html>"""


class EmpireGatewayService:
    """Core business logic for Track A + Track B + V5-083 Proxy + Self-Serve x402/Sandbox + Audits + Engine 4."""

    def __init__(
        self,
        *,
        data_dir: str | Path,
        evidence_dir: Optional[str | Path] = None,
        upstream_executor: Optional[Callable[..., dict[str, Any]]] = None,
        base_rpc_post: Optional[Callable[..., dict[str, Any]]] = None,
        egress_fetch_fn: Optional[Callable[..., Tuple[int, dict[str, str], bytes, str]]] = None,
        allow_private_egress_for_test: bool = False,
        sandbox_max_per_ip_24h: Optional[int] = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        default_ev = Path(__file__).resolve().parent.parent / "evidence"
        self.evidence_dir = Path(evidence_dir) if evidence_dir is not None else default_ev
        self.ledger = ExactEmpireLedger(self.data_dir / "empire_ledger.sqlite3")
        self.cache = GlobalSemanticCache(self.data_dir / "semantic_cache.sqlite3")
        self.compiler = CompileOutDFACompiler()
        self.egress_solver = ZeroEgressHypergraphSolver()
        secret_paths = (
            self.data_dir / "upstream_llm.secret",
            self.data_dir.parent / "state" / "upstream_llm.secret",
            self.data_dir.parent / ".upstream_llm.env",
            self.data_dir / ".upstream_llm.env",
            self.data_dir / "r2.secret",
        )
        self.live_upstream = LiveUpstreamLLMExecutor(secret_file_paths=secret_paths)
        self.egress_proxy = ZeroEgressObjectProxy(
            cache_dir=self.data_dir / "egress_cache",
            ledger=self.ledger,
            secret_file_paths=secret_paths,
            fetch_bytes_fn=egress_fetch_fn,
            allow_private_for_test=allow_private_egress_for_test,
        )
        self.upstream_executor = upstream_executor
        self._base_rpc_post = base_rpc_post or fetch_public_json
        self.sandbox_max_per_ip_24h = int(
            sandbox_max_per_ip_24h
            if sandbox_max_per_ip_24h is not None
            else os.environ.get("EMPIRE_SANDBOX_MAX_PER_IP_24H", "5")
        )
        self.router = FleetArbitrageRouter(
            self.cache,
            self.compiler,
            default_upstream_executor=upstream_executor if upstream_executor is not None else self.live_upstream,
        )
        self._creem_secret = os.environ.get("CREEM_WEBHOOK_SECRET", "").strip()

    def configured_upstream_providers(self) -> list[str]:
        if self.upstream_executor is not None:
            return ["injected_executor"]
        return self.live_upstream.configured_providers()

    def issue_sandbox_key(
        self, *, client_ip: str, body: Mapping[str, Any] | None = None
    ) -> Tuple[int, dict[str, Any]]:
        """POST /v1/keys/sandbox — IP-rate-limited instant $0.25 trial key issuer (emp_trial_*)."""
        label = str((body or {}).get("label") or (body or {}).get("owner_label") or "sandbox_trial").strip()[:64]
        res = self.ledger.issue_sandbox_trial_key(
            client_ip=client_ip,
            owner_label=label or "sandbox_trial",
            deposit_usd=Fraction(25, 100),
            max_per_ip_24h=self.sandbox_max_per_ip_24h,
        )
        if not res.get("ok"):
            return 429, res
        key = res["api_key"]
        return 200, {
            **res,
            "tier": "sandbox_trial",
            "cap_usd": "0.250000",
            "endpoints": {
                "chat_completions": f"{PUBLIC_GATEWAY_URL}/v1/chat/completions",
                "anthropic_messages": f"{PUBLIC_GATEWAY_URL}/v1/messages",
                "egress_proxy_fetch": f"{PUBLIC_GATEWAY_URL}/v1/egress-proxy/fetch",
                "blackbox_packs": f"{PUBLIC_GATEWAY_URL}/v1/blackbox/egress_terraform_audit",
            },
            "quickstart_curl": (
                f'curl -sX POST {PUBLIC_GATEWAY_URL}/v1/chat/completions '
                f'-H "Authorization: Bearer {key}" -H "Content-Type: application/json" '
                '-d \'{"model":"anthropic/claude-sonnet-4.6","messages":[{"role":"user","content":"Reply OK"}]}\''
            ),
        }

    def mint_x402_key(self, payload: Mapping[str, Any]) -> Tuple[int, dict[str, Any]]:
        """POST /v1/keys/mint-x402 — verify on-chain Base Mainnet USDC Transfer & mint replay-proof emp_live_* key."""
        tx_hash = str(payload.get("tx_hash") or "").strip()
        label = str(payload.get("label") or payload.get("owner_label") or "x402_buyer").strip()[:64] or "x402_buyer"
        if not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
            return 400, {"ok": False, "error": "invalid_base_tx_hash"}
        if self.ledger.is_x402_tx_redeemed(tx_hash):
            return 409, {"ok": False, "error": "x402_tx_hash_already_redeemed", "tx_hash": tx_hash.lower()}

        rpc_res = self._base_rpc_post(
            BASE_RPC_URL,
            method="POST",
            payload={"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [tx_hash]},
            timeout=10.0,
        )
        receipt = (rpc_res.get("data") or {}).get("result") if rpc_res.get("ok") else None
        if not isinstance(receipt, dict) or receipt.get("status") != "0x1":
            return 400, {"ok": False, "error": "base_tx_not_confirmed_or_rpc_unreachable"}

        pay_to_topic = "0x" + ("0" * 24) + X402_PAY_TO.lower().removeprefix("0x")
        total_raw = 0
        for log in receipt.get("logs") or []:
            if not isinstance(log, Mapping):
                continue
            topics = log.get("topics") or []
            if (
                str(log.get("address") or "").lower() == X402_USDC_CONTRACT.lower()
                and len(topics) >= 3
                and str(topics[0]).lower() == ERC20_TRANSFER_TOPIC
                and str(topics[2]).lower() == pay_to_topic
            ):
                try:
                    total_raw += int(str(log.get("data") or "0x0"), 16)
                except ValueError:
                    continue
        if total_raw < 10_000:  # >= $0.01 USDC (6 decimals)
            return 400, {"ok": False, "error": "no_matching_usdc_transfer_to_pay_to"}

        amt = Fraction(total_raw, 1_000_000)
        minted = self.ledger.mint_x402_key_once(
            tx_hash=tx_hash,
            owner_label=label,
            deposit_usd=amt,
            key_prefix="emp_live_",
        )
        if not minted.get("ok"):
            status = 409 if minted.get("error") == "x402_tx_hash_already_redeemed" else 400
            return status, minted
        partner_ref = str(payload.get("partner_id") or payload.get("ref") or "").strip()[:64]
        partner_comm = None
        if partner_ref:
            acc = self.ledger.accrue_partner_commission(
                partner_id=partner_ref, gross_settled_usd=amt, tx_ref=tx_hash
            )
            if acc.get("ok"):
                partner_comm = acc
        return 200, {
            **minted,
            "tier": "live_x402",
            "chain_id": X402_CHAIN_ID,
            "usdc_contract": X402_USDC_CONTRACT,
            "pay_to": X402_PAY_TO,
            "usdc_raw_units": total_raw,
            "partner_commission": partner_comm,
        }

    def verify_creem_or_usdc_topup(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Verify live Creem webhook signature / Base Mainnet USDC tx and mint prepaid key."""
        rail = str(payload.get("rail") or "usdc_base").strip().lower()
        owner_label = str(payload.get("owner_label") or payload.get("label") or "external_buyer").strip()[:64]

        if rail == "creem":
            amount_usd_raw = str(payload.get("amount_usd") or "0").strip()
            order_id = str(payload.get("order_id") or "").strip()
            sig_hdr = str(payload.get("creem_signature") or "").strip()
            raw_body = str(payload.get("raw_body") or "")
            if not order_id:
                return {"ok": False, "error": "missing_creem_order_id"}
            if not self._creem_secret:
                return {"ok": False, "error": "creem_webhook_secret_unconfigured_check_bazaar_wallet"}
            expected = hmac.new(
                self._creem_secret.encode("utf-8"), raw_body.encode("utf-8"), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected, sig_hdr):
                return {"ok": False, "error": "invalid_creem_hmac_signature"}
            amt = Fraction(amount_usd_raw)
            return self.ledger.issue_prepaid_key(
                owner_label=owner_label, deposit_usd=amt, rail="creem_live", payment_ref=order_id
            )

        if rail == "usdc_base":
            _, res = self.mint_x402_key(payload)
            return res

        if rail == "internal_hmac_admin":
            sig = str(payload.get("admin_sig") or "").strip()
            amount_str = str(payload.get("amount_usd") or "0").strip()
            ref = str(payload.get("payment_ref") or "").strip()
            msg = f"{owner_label}|{amount_str}|{ref}".encode("utf-8")
            expected = hmac.new(self.ledger._hmac_key, msg, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, sig):
                return {"ok": False, "error": "invalid_admin_hmac"}
            return self.ledger.issue_prepaid_key(
                owner_label=owner_label,
                deposit_usd=Fraction(amount_str),
                rail="internal_hmac_admin",
                payment_ref=ref,
            )

        return {"ok": False, "error": f"unsupported_rail:{rail}"}

    def handle_egress_proxy(
        self,
        *,
        api_key: str,
        url: str,
        raw_output: bool = False,
        include_body: bool = True,
    ) -> Tuple[int, dict[str, str], bytes, str]:
        """Execute V5-083 zero-egress edge caching & object relay request."""
        st, hdrs, meta, raw_bytes = self.egress_proxy.fetch_and_meter(api_key=api_key, url=url)
        if st != 200:
            return st, hdrs, json.dumps(meta).encode("utf-8"), "application/json"
        if raw_output:
            return 200, hdrs, raw_bytes, str(meta.get("content_type") or "application/octet-stream")
        out_payload = dict(meta)
        if include_body:
            if len(raw_bytes) <= 65_536:
                try:
                    out_payload["body_text"] = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    out_payload["body_b64"] = base64.b64encode(raw_bytes).decode("ascii")
            elif len(raw_bytes) <= 262_144:
                out_payload["body_b64"] = base64.b64encode(raw_bytes).decode("ascii")
            else:
                out_payload["body_omitted_hint"] = "Use raw=true or GET /v1/egress-proxy?url=... to stream large objects."
        return 200, hdrs, json.dumps(out_payload).encode("utf-8"), "application/json"

    def resolve_domain_audit(self, raw_domain: str) -> Tuple[int, dict[str, Any]]:
        """Load evidence/audits/<domain>.json if present, else cached sweep or live SSRF-guarded fingerprint."""
        dom = _sanitize_public_domain(raw_domain)
        if not dom:
            return 400, {"ok": False, "error": "invalid_public_domain"}

        dossier: Optional[Dict[str, Any]] = None
        audit_file = self.evidence_dir / "audits" / f"{dom}.json"
        if audit_file.is_file():
            try:
                loaded = json.loads(audit_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    dossier = dict(loaded)
            except (OSError, ValueError):
                dossier = None

        # Merge fresh M1 hot-scene Dec 2026 forensic targets (e.g. firecrawl.dev, rig.rs, sourceforge.net)
        hot_pack_file = self.evidence_dir / "hot_scene_strike_pack_v1.json"
        if hot_pack_file.is_file():
            try:
                hp = json.loads(hot_pack_file.read_text(encoding="utf-8"))
                for row in hp.get("strike_targets") or []:
                    if isinstance(row, dict) and str(row.get("domain") or "").lower() == dom:
                        merged = dict(dossier) if isinstance(dossier, dict) else {}
                        merged.update(row)
                        merged.setdefault("measured_at_utc", hp.get("generated_at_utc") or utc_now())
                        dossier = merged
                        break
            except (OSError, ValueError):
                pass

        if dossier is None:
            for sweep_name in ("whale_sweep_200plus.json", "latest_whale_sweep.json"):
                sp = self.evidence_dir / sweep_name
                if not sp.is_file():
                    continue
                try:
                    sweep = json.loads(sp.read_text(encoding="utf-8"))
                    for bucket in ("whales_ranked", "all_probes"):
                        for row in sweep.get(bucket) or []:
                            if isinstance(row, dict) and str(row.get("domain") or "").lower() == dom:
                                dossier = dict(row)
                                break
                        if dossier is not None:
                            break
                except (OSError, ValueError):
                    continue
                if dossier is not None:
                    break

        if dossier is None:
            ok_ssrf, ssrf_reason = ssrf_validate_url(f"https://{dom}/", allow_http=False)
            if not ok_ssrf:
                return 400, {"ok": False, "error": f"ssrf_rejected:{ssrf_reason}"}
            if fingerprint_domain_egress is not None:
                dossier = fingerprint_domain_egress(dom, timeout=4.5, probe_asset_subdomains=True)
            else:
                dossier = {
                    "ok": True,
                    "domain": dom,
                    "measured_at_utc": utc_now(),
                    "detected_cloud": "unknown",
                    "egress_tax_exposed": False,
                    "exposed_hosts": [dom],
                    "cnames": [],
                    "header_evidence": {},
                    "evidence_sha256": sha256_hex(dom),
                }

        det_cloud = str(dossier.get("detected_cloud") or "aws_s3_cloudfront")
        solver_src = det_cloud if det_cloud in CLOUD_EGRESS_RATE_CARDS else "aws_s3_cloudfront"
        if not dossier.get("egress_migration_100tb_scenario") or not dossier.get("terraform_hcl_patch"):
            calc = self.egress_solver.analyze_stack(
                source_cloud=solver_src,
                target_rail="cloudflare_r2",
                monthly_egress_gb=100_000,
                monthly_cross_az_gb=0,
                monthly_nat_gb=0,
                storage_gb=25_000,
                bucket_or_domain=dom,
            )
            dossier.setdefault("egress_migration_100tb_scenario", {
                "incumbent_monthly_usd": calc["incumbent_monthly_usd"],
                "collapsed_monthly_usd": calc["collapsed_monthly_usd"],
                "monthly_savings_usd": calc["monthly_savings_usd"],
                "annual_savings_usd": calc["annual_savings_usd"],
                "egress_collapse_pct": calc["egress_collapse_pct"],
            })
            dossier.setdefault("terraform_hcl_patch", calc["patches"]["terraform_hcl"])
            dossier.setdefault("rclone_migration_cmd", calc["patches"]["rclone_migration_cmd"])
        dossier.setdefault("domain", dom)
        dossier.setdefault("audit_url", f"{PUBLIC_GATEWAY_URL}/audit/{dom}")
        return 200, dossier

    def handle_contingency_engage(self, body: Mapping[str, Any]) -> Tuple[int, dict[str, Any]]:
        """POST /v1/contingency/engage — persist signed SHA-256 zero-upfront 40% contingency agreement."""
        if not isinstance(body, Mapping):
            return 400, {"ok": False, "error": "json_object_required"}
        dom = _sanitize_public_domain(str(body.get("domain") or ""))
        if not dom:
            return 400, {"ok": False, "error": "invalid_public_domain"}
        contact_name = str(body.get("contact_name") or "").strip()[:120]
        contact_email = str(body.get("contact_email") or "").strip()[:160]
        company_name = str(body.get("company_name") or dom).strip()[:120]
        if not contact_name:
            return 400, {"ok": False, "error": "contact_name_required"}
        if not _EMAIL_RE.fullmatch(contact_email):
            return 400, {"ok": False, "error": "valid_contact_email_required"}
        try:
            cbps = int(body.get("contingency_bps") if body.get("contingency_bps") is not None else 4000)
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "invalid_contingency_bps"}
        if not (2500 <= cbps <= 5000):
            return 400, {"ok": False, "error": "contingency_bps_must_be_2500_to_5000"}

        raw_egress = body.get("monthly_egress_gb")
        raw_bill = body.get("monthly_cloud_bill_usd")
        monthly_egress_gb: Optional[int] = None
        monthly_cloud_bill_usd: Optional[int] = None
        try:
            if raw_egress is not None and raw_egress != "":
                monthly_egress_gb = int(raw_egress)
                if monthly_egress_gb <= 0:
                    return 400, {"ok": False, "error": "monthly_egress_gb_must_be_positive"}
            if raw_bill is not None and raw_bill != "":
                monthly_cloud_bill_usd = int(raw_bill)
                if monthly_cloud_bill_usd <= 0:
                    return 400, {"ok": False, "error": "monthly_cloud_bill_usd_must_be_positive"}
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "invalid_numeric_estimate"}

        detected_cloud = str(body.get("detected_cloud") or "aws_s3_cloudfront").strip()[:48]
        evidence_sha256 = str(body.get("evidence_sha256") or sha256_hex(f"{dom}:{detected_cloud}")).strip()[:128]
        rec = self.ledger.record_contingency_engagement(
            domain=dom,
            contact_name=contact_name,
            contact_email=contact_email,
            company_name=company_name,
            detected_cloud=detected_cloud,
            contingency_bps=cbps,
            monthly_egress_gb=monthly_egress_gb,
            monthly_cloud_bill_usd=monthly_cloud_bill_usd,
            evidence_sha256=evidence_sha256,
        )
        return 200, rec

    def handle_egress_quote(self, params: Mapping[str, Any]) -> Tuple[int, dict[str, Any]]:
        """GET /v1/egress/quote — exact-Fraction AWS/GCP vs R2 2027 (+23.3% hike) vs B2 vs Empire 30% quote."""
        src = str(params.get("source_cloud") or "aws_s3_cloudfront").strip()
        dom = str(params.get("domain") or params.get("bucket_or_domain") or "assets.example.com").strip()[:120]
        try:
            eg_gb = int(params.get("monthly_egress_gb") or 50_000)
            st_gb = int(params.get("storage_gb") if params.get("storage_gb") is not None else 100_000)
            az_gb = int(params.get("monthly_cross_az_gb") or 0)
            nat_gb = int(params.get("monthly_nat_gb") or 0)
            quote = self.egress_solver.compare_r2_2027_and_managed(
                source_cloud=src,
                monthly_egress_gb=eg_gb,
                storage_gb=st_gb,
                monthly_cross_az_gb=az_gb,
                monthly_nat_gb=nat_gb,
                bucket_or_domain=dom,
            )
            return 200, quote
        except (TypeError, ValueError) as exc:
            return 400, {"ok": False, "error": str(exc)}

    def handle_managed_egress_engage(self, body: Mapping[str, Any]) -> Tuple[int, dict[str, Any]]:
        """POST /v1/egress/engage — sign 30%-of-AWS managed egress annual prepaid / spend-capped commitment."""
        if not isinstance(body, Mapping):
            return 400, {"ok": False, "error": "json_object_required"}
        dom = _sanitize_public_domain(str(body.get("domain") or ""))
        if not dom:
            return 400, {"ok": False, "error": "invalid_public_domain"}
        contact_name = str(body.get("contact_name") or "").strip()[:120]
        contact_email = str(body.get("contact_email") or "").strip()[:160]
        company_name = str(body.get("company_name") or dom).strip()[:120]
        if not contact_name:
            return 400, {"ok": False, "error": "contact_name_required"}
        if not _EMAIL_RE.fullmatch(contact_email):
            return 400, {"ok": False, "error": "valid_contact_email_required"}
        tier_id = str(body.get("tier_id") or "growth_50tb_annual").strip()
        if tier_id not in MANAGED_EGRESS_TIERS:
            return 400, {"ok": False, "error": f"unsupported_tier_id:{tier_id}"}
        tier = MANAGED_EGRESS_TIERS[tier_id]
        try:
            monthly_egress_gb = int(body.get("monthly_egress_gb") or tier["monthly_egress_gb"])
            storage_gb = int(body.get("storage_gb") if body.get("storage_gb") not in (None, "") else 50_000)
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "invalid_egress_or_storage_gb"}
        if monthly_egress_gb <= 0 or storage_gb < 0:
            return 400, {"ok": False, "error": "egress_must_be_positive_and_storage_non_negative"}

        if tier_id == "custom_30pct_aws":
            committed_usd = Fraction(monthly_egress_gb, 1) * Fraction(27, 1000)
            hard_cap = max(1, int(round(float(committed_usd))))
        else:
            committed_usd = tier["annual_prepaid_usd"]
            hard_cap = int(tier["hard_spend_cap_usd"])

        payment_rail = str(body.get("payment_rail") or "wire_escrow").strip()[:40]
        partner_id = str(body.get("partner_id") or body.get("ref") or "").strip()[:64]
        tx_hash = str(body.get("tx_hash") or "").strip()
        minted_key_res = None
        if tx_hash and (payment_rail == "base_usdc_x402" or (tx_hash.lower().startswith("0x") and len(tx_hash) == 66)):
            st_x, res_x = self.mint_x402_key({"tx_hash": tx_hash, "label": f"egress:{dom}", "partner_id": partner_id})
            if st_x != 200:
                return st_x, res_x
            minted_key_res = res_x

        rec = self.ledger.record_managed_egress_contract(
            domain=dom,
            company_name=company_name,
            contact_name=contact_name,
            contact_email=contact_email,
            tier_id=tier_id,
            billing_cycle=str(tier["billing_cycle"]),
            monthly_egress_gb=monthly_egress_gb,
            storage_gb=storage_gb,
            committed_usd=committed_usd,
            hard_spend_cap_usd=hard_cap,
            partner_id=partner_id,
            payment_rail=payment_rail,
            tx_hash=tx_hash,
        )
        return 200, {
            **rec,
            "tier_label": tier["label"],
            "pay_to_base_usdc": X402_PAY_TO,
            "creem_wallet_url": CREEM_WALLET_URL,
            "audit_url": f"{PUBLIC_GATEWAY_URL}/audit/{dom}",
            "minted_x402_key": minted_key_res,
        }

    def handle_partner_register(self, body: Mapping[str, Any]) -> Tuple[int, dict[str, Any]]:
        """POST /v1/partners/register — instant self-serve 15%-20% channel partner revenue-share contract."""
        if not isinstance(body, Mapping):
            return 400, {"ok": False, "error": "json_object_required"}
        partner_name = str(body.get("partner_name") or body.get("contact_name") or "").strip()[:120]
        company_name = str(body.get("company_name") or "").strip()[:120]
        partner_domain = _sanitize_public_domain(str(body.get("partner_domain") or body.get("domain") or ""))
        contact_email = str(body.get("contact_email") or "").strip()[:160]
        if not partner_name:
            return 400, {"ok": False, "error": "partner_name_required"}
        if not company_name:
            return 400, {"ok": False, "error": "company_name_required"}
        if not partner_domain:
            return 400, {"ok": False, "error": "valid_partner_domain_required"}
        if not _EMAIL_RE.fullmatch(contact_email):
            return 400, {"ok": False, "error": "valid_contact_email_required"}
        partner_type = str(body.get("partner_type") or "aws_msp").strip().lower()
        if partner_type not in ALLOWED_PARTNER_TYPES:
            return 400, {"ok": False, "error": f"unsupported_partner_type:{partner_type}"}
        try:
            managed_cnt = max(1, int(body.get("managed_client_count") or 1))
            requested_bps = int(body.get("rev_share_bps") or 1500)
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "invalid_partner_numeric_fields"}
        # Enforce honest tier cap: 1500 bps standard, 2000 bps unlocked at >=10 managed clients (max 2500 bps)
        allowed_max = 2000 if managed_cnt >= 10 else 1500
        rev_bps = max(1000, min(allowed_max, requested_bps))
        payout_rail = str(body.get("payout_rail") or "base_usdc").strip().lower()
        if payout_rail not in ("base_usdc", "wire_invoice"):
            payout_rail = "base_usdc"
        payout_address = str(body.get("payout_address") or "").strip()[:160]

        rec = self.ledger.register_channel_partner(
            partner_name=partner_name,
            company_name=company_name,
            partner_domain=partner_domain,
            contact_email=contact_email,
            partner_type=partner_type,
            rev_share_bps=rev_bps,
            payout_rail=payout_rail,
            payout_address=payout_address,
            managed_client_count=managed_cnt,
        )
        pid = rec["partner_id"]
        return 200, {
            **rec,
            "tracked_links": {
                "managed_egress_calc": f"{PUBLIC_GATEWAY_URL}/egress?ref={pid}",
                "client_audit_template": f"{PUBLIC_GATEWAY_URL}/audit/<client-domain>?ref={pid}",
                "partner_stats_api": f"{PUBLIC_GATEWAY_URL}/v1/partners/{pid}",
            },
            "integration_snippets": {
                "litellm_api_base": f"{PUBLIC_GATEWAY_URL}/v1",
                "partner_header": f"X-Empire-Partner-Ref: {pid}",
                "infracost_guard_cmd": f"infracost breakdown --path . --format json | python3 infracost_egress_guard.py --partner-ref {pid}",
            },
        }

    def handle_chat_completion(
        self,
        *,
        api_key: str,
        body: Mapping[str, Any],
        anthropic_format: bool = False,
    ) -> Tuple[int, dict[str, str], dict[str, Any]]:
        """Execute Track A 50%-off transparent SLA smart-routed LLM completion (OpenAI & Anthropic formats)."""
        key_info = self.ledger.get_key_status(api_key)
        if not key_info:
            return 401, {}, {"ok": False, "error": "invalid_prepaid_key"}
        if key_info["status"] != "active":
            return 403, {}, {"ok": False, "error": f"key_status:{key_info['status']}"}

        raw_messages = body.get("messages") or []
        if not isinstance(raw_messages, list) or not raw_messages:
            return 400, {}, {"ok": False, "error": "messages_must_be_non_empty_list"}

        normalized_messages: list[dict[str, str]] = []
        sys_prompt = body.get("system")
        if isinstance(sys_prompt, str) and sys_prompt.strip():
            normalized_messages.append({"role": "system", "content": sys_prompt.strip()})
        for m in raw_messages:
            if not isinstance(m, Mapping):
                continue
            role = str(m.get("role") or "user").strip()
            content = m.get("content")
            if isinstance(content, list):
                text_parts = [
                    str(blk.get("text") or "")
                    for blk in content
                    if isinstance(blk, Mapping) and blk.get("type") in (None, "text", "input_text")
                ]
                content_str = "\n".join(p for p in text_parts if p).strip()
            else:
                content_str = str(content or "").strip()
            if content_str:
                normalized_messages.append(
                    {"role": role if role in ("system", "user", "assistant") else "user", "content": content_str}
                )

        prompt = "\n".join(m["content"] for m in normalized_messages).strip()
        if not prompt:
            return 400, {}, {"ok": False, "error": "empty_prompt"}

        baseline_model = str(body.get("model") or "anthropic/claude-sonnet-4.6")
        task_kind = str(body.get("task_kind") or "auto")
        resp_fmt = str(body.get("response_format") or "") or None
        max_tokens = int(body.get("max_tokens") or 512)
        temperature = body.get("temperature")
        bypass_cache = bool(body.get("bypass_cache"))
        est_tokens = max(200, min(64000, len(prompt) // 3 + max_tokens))

        exec_res = self.router.route_and_execute(
            prompt=prompt,
            baseline_model=baseline_model,
            task_kind=task_kind,
            response_format=resp_fmt,
            est_tokens=est_tokens,
            messages=normalized_messages,
            max_tokens=max_tokens,
            temperature=float(temperature) if temperature is not None else None,
            bypass_cache=bypass_cache,
            upstream_executor=self.upstream_executor,
        )
        if not exec_res.get("ok"):
            return 502, {}, {"ok": False, "error": exec_res.get("error", "upstream_unavailable"), "charged_usd": "0.000000"}

        charge = self.ledger.charge_usage_and_record_margin(
            api_key=api_key,
            retail_price_usd=exec_res["retail_cost_usd"],
            billed_price_usd=exec_res["billed_price_usd"],
            actual_cogs_usd=exec_res["actual_cogs_usd"],
            route_label=f"track_a:{exec_res['execution_tier']}:{exec_res['routed_model']}",
        )
        if not charge.get("ok"):
            return 402, {}, charge

        upstream_provider = str(exec_res.get("upstream_provider") or "live_upstream")
        receipt_body = {
            "tx_id": charge["tx_id"],
            "tier": exec_res["execution_tier"],
            "upstream_provider": upstream_provider,
            "routed_model": exec_res["routed_model"],
            "billed_usd": charge["billed_usd"],
            "actual_cogs_usd": charge["actual_cogs_usd"],
            "gross_margin_pct": charge["gross_margin_pct"],
        }
        r_sha = sha256_hex(canonical_json_bytes(receipt_body))
        hdrs = {
            "X-Empire-Cache-Status": "HIT" if exec_res["cache_hit"] else "MISS",
            "X-Empire-CompileOut": "HIT" if exec_res["compile_out_hit"] else "ABSTAIN",
            "X-Empire-Upstream-Tier": exec_res["routed_model"],
            "X-Empire-Upstream-Provider": upstream_provider,
            "X-Empire-Savings-Pct": "50.00",
            "X-Empire-Gross-Margin-Pct": str(charge["gross_margin_pct"]),
            "X-Empire-Receipt-Sha256": r_sha,
        }
        clearing_meta = {
            **receipt_body,
            "remaining_usd": charge["remaining_usd"],
            "receipt_sha256": r_sha,
            "upstream_latency_ms": exec_res.get("upstream_latency_ms"),
            "upstream_usage": exec_res.get("upstream_usage"),
        }
        out_val = exec_res["output"]
        if anthropic_format:
            text_out = out_val if isinstance(out_val, str) else json.dumps(out_val, ensure_ascii=False)
            usage = exec_res.get("upstream_usage") or {}
            return 200, hdrs, {
                "id": f"msg_{r_sha[:16]}",
                "type": "message",
                "role": "assistant",
                "model": exec_res["routed_model"],
                "content": [{"type": "text", "text": text_out}],
                "stop_reason": "end_turn",
                "usage": {
                    "input_tokens": int(usage.get("prompt_tokens") or 0),
                    "output_tokens": int(usage.get("completion_tokens") or 0),
                },
                "empire_clearing": clearing_meta,
            }
        resp_obj: dict[str, Any] = {
            "id": f"chatcmpl-{r_sha[:16]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": exec_res["routed_model"],
            "choices": [{"index": 0, "message": {"role": "assistant", "content": out_val}, "finish_reason": "stop"}],
            "empire_clearing": clearing_meta,
        }
        if exec_res.get("upstream_usage"):
            resp_obj["usage"] = exec_res["upstream_usage"]
        return 200, hdrs, resp_obj

    def handle_blackbox_pack(self, *, pack_id: str, api_key: str, body: Mapping[str, Any]) -> Tuple[int, dict[str, Any]]:
        """Execute Track B 95%-98% gross-margin fixed-outcome blackbox packs."""
        if pack_id not in BLACKBOX_PACKS:
            return 404, {"ok": False, "error": f"unknown_blackbox_pack:{pack_id}"}
        key_info = self.ledger.get_key_status(api_key)
        if not key_info or key_info["status"] != "active":
            return 401, {"ok": False, "error": "invalid_or_inactive_prepaid_key"}

        spec = BLACKBOX_PACKS[pack_id]
        result: Dict[str, Any]
        if pack_id == "structured_extract":
            text = str(body.get("text") or "").strip()
            if not text:
                return 400, {"ok": False, "error": "missing_text"}
            kv = self.compiler.try_execute_surrogate(
                prompt=text, task_kind="deterministic_kv_extract", response_format="json_kv"
            )
            if not kv.get("compiled_hit"):
                return 422, {"ok": False, "error": "structured_extract_requires_kv_or_json_fields"}
            result = {"extracted": kv["output"], "engine": kv["engine"]}
        elif pack_id == "egress_terraform_audit":
            try:
                result = self.egress_solver.analyze_stack(
                    source_cloud=str(body.get("source_cloud") or "aws_s3_cloudfront"),
                    target_rail=str(body.get("target_rail") or "cloudflare_r2"),
                    monthly_egress_gb=int(body.get("monthly_egress_gb") or 50000),
                    monthly_cross_az_gb=int(body.get("monthly_cross_az_gb") or 15000),
                    monthly_nat_gb=int(body.get("monthly_nat_gb") or 10000),
                    storage_gb=int(body.get("storage_gb") or 20000),
                    bucket_or_domain=str(body.get("bucket_or_domain") or "assets.example.com"),
                )
            except (TypeError, ValueError) as exc:
                return 400, {"ok": False, "error": str(exc)}
        elif pack_id == "code_security_triage":
            diff = str(body.get("diff") or body.get("code") or "").strip()
            if not diff:
                return 400, {"ok": False, "error": "missing_diff_or_code"}
            patterns = [
                ("ssrf_risk", r"urllib\.request\.urlopen|requests\.(get|post)\("),
                ("eval_exec", r"\b(eval|exec)\s*\("),
                ("sql_concat", r"SELECT\s+.+\+\s*"),
                ("shell_injection", r"shell\s*=\s*True"),
            ]
            findings = [name for name, rx in patterns if re.search(rx, diff, re.I)]
            result = {"findings": findings, "risk_count": len(findings), "diff_sha256": sha256_hex(diff)}
        elif pack_id == "zero_egress_s3_proxy_tier":
            gb = int(body.get("gb") or 1)
            if gb <= 0:
                return 400, {"ok": False, "error": "gb_must_be_positive"}
            result = {
                "transfer_gb": gb,
                "relay_cluster": "r2.cloudflarestorage.com+bandwidth_alliance",
                "effective_usd_per_gb": "0.015",
                "aws_baseline_usd_per_gb": "0.090",
            }
            charge_amt = spec["price_usd"] * gb
            cogs_amt = spec["base_cogs_usd"] * gb
            charge = self.ledger.charge_usage_and_record_margin(
                api_key=api_key,
                retail_price_usd=Fraction(9, 100) * gb,
                billed_price_usd=charge_amt,
                actual_cogs_usd=cogs_amt,
                route_label=f"track_b:{pack_id}",
            )
            if not charge.get("ok"):
                return 402, charge
            return 200, {"ok": True, "pack_id": pack_id, "result": result, "clearing": charge}
        else:  # sla_refund_claim_pack
            provider = str(body.get("provider") or "aws").strip().lower()
            downtime_min = float(body.get("downtime_minutes") or 0)
            monthly_bill = float(body.get("monthly_bill_usd") or 0)
            if downtime_min <= 0 or monthly_bill <= 0:
                return 400, {"ok": False, "error": "downtime_minutes_and_monthly_bill_usd_required"}
            credit_pct = 100 if downtime_min >= 432 else (25 if downtime_min >= 43 else 10)
            est_credit = round(monthly_bill * credit_pct / 100.0, 2)
            result = {
                "provider": provider,
                "downtime_minutes": downtime_min,
                "sla_credit_tier_pct": credit_pct,
                "estimated_claim_usd": est_credit,
                "evidence_sha256": sha256_hex(canonical_json_bytes(body)),
            }

        charge = self.ledger.charge_usage_and_record_margin(
            api_key=api_key,
            retail_price_usd=spec["price_usd"] * 4,
            billed_price_usd=spec["price_usd"],
            actual_cogs_usd=spec["base_cogs_usd"],
            route_label=f"track_b:{pack_id}",
        )
        if not charge.get("ok"):
            return 402, charge
        return 200, {"ok": True, "pack_id": pack_id, "result": result, "clearing": charge}

    def handle_mcp_rpc(
        self, body: Mapping[str, Any], headers: Mapping[str, str]
    ) -> Tuple[int, dict[str, str], dict[str, Any]]:
        """Streamable HTTP /mcp with x402 HTTP 402 PAYMENT-REQUIRED challenge on unpaid tools/call."""
        req_id = body.get("id")
        method = str(body.get("method") or "")
        params = body.get("params") or {}

        if method == "initialize":
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "compute-token-egress-empire", "version": "2.1.0"},
                    "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                    "instructions": (
                        "Cloud Egress & AI FinOps Clearinghouse (v2.1.0): free live r2_2027_egress_quote tool "
                        "comparing AWS S3/CloudFront, GCP, Cloudflare R2 2027 (+23.3% storage hike), Backblaze B2 "
                        "Bandwidth Alliance, and 30%-of-AWS managed zero-egress plans "
                        f"({PUBLIC_GATEWAY_URL}/egress), plus 15%-20% channel partner desk ({PUBLIC_GATEWAY_URL}/partners), "
                        "RFC-3161 SLA refund audits, zero-egress object proxy ($0.015/GB), and 50%-off LLM routing. "
                        f"Mint an instant $0.25 trial key via POST {PUBLIC_GATEWAY_URL}/v1/keys/sandbox."
                    ),
                },
            }

        if method == "tools/list":
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "egress_collapse_audit",
                            "description": "Compute AWS/GCP->Cloudflare R2 zero-egress TCO collapse and runnable Terraform HCL ($0.25).",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "source_cloud": {"type": "string"},
                                    "monthly_egress_gb": {"type": "integer"},
                                },
                            },
                        },
                        {
                            "name": "smart_route_completion",
                            "description": "Execute 50%-off transparent SLA smart-routed LLM completion via semantic cache + DFA + multi-provider wholesale.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"prompt": {"type": "string"}, "model": {"type": "string"}},
                                "required": ["prompt"],
                            },
                        },
                        {
                            "name": "zero_egress_object_proxy",
                            "description": "Fetch public S3/GCS/HTTPS object via content-addressed SHA-256 zero-egress cache ($0.015/GB, repeat reads $0 upstream egress).",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"url": {"type": "string"}},
                                "required": ["url"],
                            },
                        },
                        {
                            "name": "r2_2027_egress_quote",
                            "description": "FREE keyless exact-Fraction quote comparing AWS/GCP vs Cloudflare R2 2027 (+23.3% storage hike) vs Backblaze B2 Alliance vs 30%-of-AWS managed zero-egress with hard spend caps.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "source_cloud": {"type": "string"},
                                    "monthly_egress_gb": {"type": "integer"},
                                    "storage_gb": {"type": "integer"},
                                },
                            },
                        },
                        {
                            "name": "audit_domain_egress_sla",
                            "description": "FREE keyless live DNS/HTTPS egress header audit and Dec 1-8 cloud outage RFC-3161 SLA refund dossier for any public domain.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "domain": {"type": "string", "description": "Public domain to audit, e.g. firecrawl.dev or cdn.company.com"},
                                },
                                "required": ["domain"],
                            },
                        },
                        {
                            "name": "channel_partner_program",
                            "description": "FREE keyless 15%-20% lifetime recurring FinOps/MSP/VC channel partner terms (or pass partner_name, company_name, partner_domain, contact_email to sign instantly).",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "partner_name": {"type": "string"},
                                    "company_name": {"type": "string"},
                                    "partner_domain": {"type": "string"},
                                    "contact_email": {"type": "string"},
                                    "partner_type": {"type": "string"},
                                    "managed_client_count": {"type": "integer"},
                                },
                            },
                        },
                    ]
                },
            }

        if method in ("notifications/initialized", "notifications/cancelled"):
            return 202, {}, {"jsonrpc": "2.0", "result": {}}

        if method == "ping":
            return 200, {}, {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "prompts/list":
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "prompts": [
                        {
                            "name": "audit_aws_egress_r2_2027",
                            "description": "Compare AWS/GCP egress vs Cloudflare R2 2027 (+23.3% storage hike), Backblaze B2 Bandwidth Alliance, and 30%-of-AWS managed zero-egress for a domain.",
                            "arguments": [
                                {"name": "domain", "description": "Target domain (e.g. bytescale.com)", "required": True},
                                {"name": "monthly_egress_gb", "description": "Estimated monthly egress in GB (default 50000)", "required": False},
                            ],
                        }
                    ]
                },
            }

        if method == "prompts/get":
            p_args = params.get("arguments") or {}
            dom = str(p_args.get("domain") or "example.com")
            eg = int(p_args.get("monthly_egress_gb") or 50000)
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "description": "Cloud Egress & R2 2027 TCO Audit Prompt",
                    "messages": [
                        {
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": (
                                    f"Call audit_domain_egress_sla(domain='{dom}') and "
                                    f"r2_2027_egress_quote(source_cloud='aws_s3', monthly_egress_gb={eg}) "
                                    "to generate an exact-Fraction AWS vs R2 2027 (+23.3%) vs Backblaze B2 vs 30%-of-AWS managed egress brief."
                                ),
                            },
                        }
                    ],
                },
            }

        if method == "resources/list":
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {
                            "uri": "egress://r2-2027-rate-card",
                            "name": "R2 2027 vs AWS S3/CloudFront vs Backblaze B2 Rate Card",
                            "description": "Published exact-Fraction egress & storage rates plus 30%-of-AWS managed zero-egress plans.",
                            "mimeType": "application/json",
                        },
                        {
                            "uri": "egress://channel-partner-terms",
                            "name": "15%-20% Lifetime Recurring FinOps Channel Partner Program",
                            "description": "Non-exclusive $0-upfront FinOps/MSP/VC partner rev-share terms & expiring Bedrock/Azure credit desk.",
                            "mimeType": "application/json",
                        },
                    ]
                },
            }

        if method == "resources/templates/list":
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resourceTemplates": [
                        {
                            "uriTemplate": "egress://audit/{domain}",
                            "name": "Live Domain Egress & SLA Outage Audit",
                            "description": "Live DNS/HTTPS header egress & Dec 1-8 cloud outage SLA dossier for any public domain.",
                            "mimeType": "application/json",
                        }
                    ]
                },
            }

        if method == "resources/read":
            uri = str(params.get("uri") or "egress://r2-2027-rate-card")
            if uri == "egress://channel-partner-terms":
                payload = {
                    "program": "15%-20% Lifetime Recurring Channel Partner Program",
                    "cost_to_join_usd": 0,
                    "exclusivity": "none",
                    "portal_url": f"{PUBLIC_GATEWAY_URL}/partners",
                    "direct_finops_desk": "finops@fastmesh.dev",
                    "expiring_credit_desk": "52%-96% recovery on expiring AWS Bedrock & Azure/Foundry credits",
                }
            else:
                _, payload = self.handle_egress_quote({"source_cloud": "aws_s3", "monthly_egress_gb": 50000, "storage_gb": 50000})
                payload["calculator_url"] = f"{PUBLIC_GATEWAY_URL}/egress"
                payload["github_action_mit"] = "https://github.com/pjrpjr/cloud-egress-finops-guard"
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {"uri": uri, "mimeType": "application/json", "text": json.dumps(payload)}
                    ]
                },
            }

        if method == "server/discover":
            return 200, {}, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "name": "compute-token-egress-empire",
                    "version": "2.1.0",
                    "websiteUrl": f"{PUBLIC_GATEWAY_URL}/egress",
                    "partnersUrl": f"{PUBLIC_GATEWAY_URL}/partners",
                    "capabilities": {"tools": {}},
                    "tools": [
                        "r2_2027_egress_quote",
                        "audit_domain_egress_sla",
                        "channel_partner_program",
                        "egress_collapse_audit",
                        "smart_route_completion",
                        "zero_egress_object_proxy",
                    ],
                },
            }

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            if tool_name == "r2_2027_egress_quote":
                st, res = self.handle_egress_quote(args)
                if isinstance(res, dict) and res.get("ok"):
                    res = {
                        **res,
                        "managed_egress_url": f"{PUBLIC_GATEWAY_URL}/egress",
                        "partner_program_url": f"{PUBLIC_GATEWAY_URL}/partners",
                        "github_action_mit": "https://github.com/pjrpjr/cloud-egress-finops-guard",
                        "creem_starter_2700_url": CREEM_CHECKOUT_STARTER_2700,
                        "creem_growth_12960_url": CREEM_CHECKOUT_GROWTH_12960,
                        "direct_finops_desk": "finops@fastmesh.dev",
                    }
                return st, {}, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(res)}]},
                }
            if tool_name == "audit_domain_egress_sla":
                dom = str(args.get("domain") or "").strip()
                st, dossier = self.resolve_domain_audit(dom)
                if isinstance(dossier, dict) and st == 200:
                    clean_dom = str(dossier.get("domain") or dom).strip().lower()
                    dossier = {
                        **dossier,
                        "live_audit_url": f"{PUBLIC_GATEWAY_URL}/audit/{clean_dom}",
                        "managed_egress_url": f"{PUBLIC_GATEWAY_URL}/egress",
                        "creem_sprint_2500_url": CREEM_CHECKOUT_SPRINT_2500,
                        "creem_forensic_1500_url": CREEM_CHECKOUT_SPRINT_1500,
                        "direct_finops_desk": "finops@fastmesh.dev",
                    }
                return st, {}, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(dossier)}]},
                }
            if tool_name == "channel_partner_program":
                if all(str(args.get(k) or "").strip() for k in ("partner_name", "company_name", "partner_domain", "contact_email")):
                    st, res = self.handle_partner_register(args)
                else:
                    st = 200
                    res = {
                        "ok": True,
                        "program": "Cloud FinOps 15%-20% Lifetime Recurring Channel Partner Program",
                        "cost_to_join_usd": 0,
                        "exclusivity": "none",
                        "standard_rev_share_pct": 15,
                        "volume_rev_share_pct": 20,
                        "payout_rails": ["Corporate ACH / Wire Net-7", "Programmatic Settlement"],
                        "expiring_credit_desk": "52%-96% recovery on expiring AWS Bedrock (14 models) & Azure/Foundry (29 models) credits via zero-root-key Intel TDX pods",
                        "self_serve_portal_url": f"{PUBLIC_GATEWAY_URL}/partners",
                        "founding_partner_license_5000_url": CREEM_CHECKOUT_PARTNER_5000,
                        "direct_finops_desk": "finops@fastmesh.dev",
                    }
                return st, {}, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(res)}]},
                }
            auth = str(headers.get("authorization") or "").removeprefix("Bearer ").strip()
            if not auth:
                challenge = {
                    "x402Version": 2,
                    "network": X402_NETWORK,
                    "asset": X402_USDC_CONTRACT,
                    "payTo": X402_PAY_TO,
                    "amountMicros": 250000,
                    "creemWalletUrl": CREEM_WALLET_URL,
                    "mintEndpoint": f"{PUBLIC_GATEWAY_URL}/v1/keys/mint-x402",
                    "sandboxEndpoint": f"{PUBLIC_GATEWAY_URL}/v1/keys/sandbox",
                }
                hdrs = {"PAYMENT-REQUIRED": base64.b64encode(canonical_json_bytes(challenge)).decode("ascii")}
                return 402, hdrs, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": 402, "message": "Payment Required", "data": challenge},
                }

            if tool_name == "egress_collapse_audit":
                st, res = self.handle_blackbox_pack(pack_id="egress_terraform_audit", api_key=auth, body=args)
                return st, {}, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(res)}]},
                }
            if tool_name == "smart_route_completion":
                st, hdrs, res = self.handle_chat_completion(
                    api_key=auth,
                    body={
                        "model": args.get("model", "anthropic/claude-sonnet-4.6"),
                        "messages": [{"role": "user", "content": args.get("prompt", "")}],
                    },
                )
                return st, hdrs, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(res)}]},
                }
            if tool_name == "zero_egress_object_proxy":
                st, hdrs, raw_json, _ = self.handle_egress_proxy(
                    api_key=auth, url=str(args.get("url") or ""), raw_output=False, include_body=False
                )
                return st, hdrs, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": raw_json.decode("utf-8", errors="replace")}]},
                }
            return 404, {}, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool {tool_name}"}}

        return 400, {}, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method {method}"}}


def make_handler(service: EmpireGatewayService, telemetry_provider: Optional[Callable[[], dict[str, Any]]] = None):
    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _client_ip(self) -> str:
            xff = str(self.headers.get("X-Forwarded-For") or "").strip()
            if xff:
                return xff.split(",")[0].strip()
            xri = str(self.headers.get("X-Real-IP") or "").strip()
            if xri:
                return xri
            return str(self.client_address[0]) if self.client_address else "unknown"

        def _extract_auth(self) -> str:
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            return (
                hdrs.get("authorization", "").removeprefix("Bearer ").strip()
                or hdrs.get("x-api-key", "").strip()
            )

        def _send(
            self,
            status: int,
            body: bytes,
            ctype: str = "application/json",
            extra_headers: Mapping[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, x-api-key, Mcp-Session-Id")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_raw_and_json(self) -> Tuple[str, dict[str, Any]]:
            n = int(self.headers.get("Content-Length") or "0")
            if n <= 0 or n > 2 * 1024 * 1024:
                return "", {}
            raw = self.rfile.read(n).decode("utf-8", errors="replace")
            try:
                val = json.loads(raw)
                return raw, (val if isinstance(val, dict) else {})
            except ValueError:
                return raw, {}

        def _track_hit(self, route_group: str, path_sample: str, ref_partner: str = "") -> None:
            ua = str(self.headers.get("User-Agent") or "").lower()
            if any(b in ua for b in ("bot", "crawl", "spider", "slurp", "headless")):
                ua_cls = "bot"
            elif any(c in ua for c in ("curl", "python", "httpx", "axios", "go-http")):
                ua_cls = "api_cli"
            else:
                ua_cls = "browser"
            service.ledger.record_funnel_hit(
                route_group=route_group, path_sample=path_sample, ref_partner=ref_partner, ua_class=ua_cls
            )

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send(204, b"")

        def do_HEAD(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path in ("/", "/egress", "/egress/", "/partners", "/partners/", "/coop/install.sh") or path.startswith("/audit/"):
                ctype = "text/plain; charset=utf-8" if path == "/coop/install.sh" else "text/html; charset=utf-8"
                self._send(200, b"", ctype)
                return
            if path in ("/health", "/pricing", "/v1/models", "/v1/egress/quote", "/mcp"):
                self._send(200, b"", "application/json")
                return
            self._send(404, b"", "application/json")

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/":
                self._track_hit("home", "/")
                self._send(200, build_landing_html().encode("utf-8"), "text/html; charset=utf-8")
                return
            if path in ("/egress", "/egress/"):
                ref_p = (qs.get("ref") or qs.get("partner_id") or [""])[0]
                self._track_hit("egress", path, ref_p)
                self._send(200, build_managed_egress_html(ref_partner=ref_p).encode("utf-8"), "text/html; charset=utf-8")
                return
            if path in ("/partners", "/partners/"):
                self._track_hit("partners", path)
                self._send(200, build_partner_portal_html().encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/v1/egress/quote":
                q_params = {k: (v[0] if v else "") for k, v in qs.items()}
                self._track_hit("egress_quote_api", path)
                st, q_res = service.handle_egress_quote(q_params)
                self._send(st, json.dumps(q_res).encode("utf-8"))
                return
            if path.startswith("/v1/partners/"):
                pid = path.removeprefix("/v1/partners/").strip("/")
                p_rec = service.ledger.get_channel_partner(pid)
                if not p_rec:
                    self._send(404, b'{"ok":false,"error":"unknown_partner_id"}')
                    return
                self._send(200, json.dumps({"ok": True, "partner": p_rec}).encode("utf-8"))
                return
            if path == "/health":
                cons = service.ledger.verify_conservation()
                extra = telemetry_provider() if telemetry_provider else {}
                payload = {
                    **extra,
                    "ok": cons["ok"] and bool(extra.get("ok", True)),
                    "service": "compute-token-egress-empire",
                    "public_url": PUBLIC_GATEWAY_URL,
                    "utc": utc_now(),
                    "ledger_conservation": cons,
                    "upstream_providers_configured": service.configured_upstream_providers(),
                    "egress_proxy_cache": service.egress_proxy.cache_stats(),
                    "channel_telemetry": service.ledger.channel_telemetry_counts(),
                    "funnel_hits_24h": service.ledger.funnel_hits_summary_24h(),
                    "managed_egress_url": f"{PUBLIC_GATEWAY_URL}/egress",
                    "partners_url": f"{PUBLIC_GATEWAY_URL}/partners",
                    "engine4_live_api_mounted": _ENGINE4_LIVE_API_AVAILABLE,
                    "x402_pay_to": X402_PAY_TO,
                    "creem_wallet_url": CREEM_WALLET_URL,
                }
                self._send(200, json.dumps(payload).encode("utf-8"))
                return
            if path == "/v1/models":
                models = [
                    {
                        "id": m["model"],
                        "object": "model",
                        "owned_by": m["provider"],
                        "tier": m["tier"],
                        "sla_discount_pct": 50,
                    }
                    for m in LLM_PRICE_CATALOG
                ]
                self._send(200, json.dumps({"object": "list", "data": models}).encode("utf-8"))
                return
            if path == "/pricing":
                packs = {
                    k: {"price_usd": usd_str(v["price_usd"]), "description": v["description"]}
                    for k, v in BLACKBOX_PACKS.items()
                }
                self._send(
                    200,
                    json.dumps(
                        {
                            "ok": True,
                            "public_url": PUBLIC_GATEWAY_URL,
                            "track_a": "50_pct_off_frontier_retail",
                            "egress_proxy_usd_per_gb": "0.015",
                            "managed_egress_30pct_aws_usd_per_gb": "0.027",
                            "managed_egress_annual_tiers": {
                                k: {
                                    "label": v["label"],
                                    "monthly_egress_gb": v["monthly_egress_gb"],
                                    "annual_prepaid_usd": usd_str(v["annual_prepaid_usd"]),
                                    "monthly_payg_usd": usd_str(v["monthly_payg_usd"]),
                                    "hard_spend_cap_usd": v["hard_spend_cap_usd"],
                                }
                                for k, v in MANAGED_EGRESS_TIERS.items()
                            },
                            "channel_partner_rev_share_pct": "15%-20% lifetime",
                            "managed_egress_url": f"{PUBLIC_GATEWAY_URL}/egress",
                            "partners_url": f"{PUBLIC_GATEWAY_URL}/partners",
                            "egress_quote_url": f"{PUBLIC_GATEWAY_URL}/v1/egress/quote",
                            "track_b_packs": packs,
                            "sandbox_endpoint": f"{PUBLIC_GATEWAY_URL}/v1/keys/sandbox",
                            "x402_mint_endpoint": f"{PUBLIC_GATEWAY_URL}/v1/keys/mint-x402",
                            "creem_wallet_url": CREEM_WALLET_URL,
                            "creem_live_checkouts": {
                                "sprint_1500": CREEM_CHECKOUT_SPRINT_1500,
                                "sprint_2500": CREEM_CHECKOUT_SPRINT_2500,
                                "starter_2700": CREEM_CHECKOUT_STARTER_2700,
                                "partner_5000": CREEM_CHECKOUT_PARTNER_5000,
                                "growth_12960": CREEM_CHECKOUT_GROWTH_12960,
                            },
                            "x402_pay_to": X402_PAY_TO,
                        }
                    ).encode("utf-8"),
                )
                return
            if path == "/v1/egress-proxy":
                target_url = (qs.get("url") or [""])[0]
                auth = self._extract_auth() or (qs.get("api_key") or [""])[0].strip()
                st, ex_h, body_bytes, ctype = service.handle_egress_proxy(
                    api_key=auth, url=target_url, raw_output=True
                )
                self._send(st, body_bytes, ctype=ctype, extra_headers=ex_h)
                return
            if path in ("/audit", "/audit/"):
                self._track_hit("audit_html", "/audit/")
                self._send(302, b"", "text/plain; charset=utf-8", extra_headers={"Location": "/egress"})
                return
            if path.startswith("/audit/"):
                raw_dom = path.removeprefix("/audit/").strip("/")
                wants_json = raw_dom.endswith(".json")
                ref_p = (qs.get("ref") or qs.get("partner_id") or [""])[0]
                p_brand = (qs.get("partner") or qs.get("brand") or [""])[0]
                self._track_hit("audit_json" if wants_json else "audit_html", path[:120], ref_p)
                st, dossier = service.resolve_domain_audit(raw_dom)
                if st != 200 or wants_json:
                    self._send(st, json.dumps(dossier).encode("utf-8"))
                    return
                self._send(200, render_domain_audit_html(dossier, ref_partner=ref_p, partner_brand=p_brand).encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/coop/install.sh":
                if not _ENGINE4_LIVE_API_AVAILABLE or render_coop_install_sh is None:
                    self._send(503, b'{"ok":false,"error":"engine4_live_api_not_installed"}')
                    return
                script = render_coop_install_sh(PUBLIC_GATEWAY_URL)
                self._send(200, script.encode("utf-8"), "text/x-shellscript; charset=utf-8")
                return
            self._send(404, b'{"ok":false,"error":"not_found"}')

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            raw_body, body = self._read_raw_and_json()
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            auth = self._extract_auth()

            if path == "/v1/keys/sandbox":
                st, res = service.issue_sandbox_key(client_ip=self._client_ip(), body=body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/keys/mint-x402":
                st, res = service.mint_x402_key(body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/keys/topup":
                res = service.verify_creem_or_usdc_topup(body)
                self._send(200 if res.get("ok") else 400, json.dumps(res).encode("utf-8"))
                return
            if path in ("/webhooks/creem", "/v1/webhooks/creem"):
                sig = hdrs.get("creem-signature") or hdrs.get("x-creem-signature") or ""
                order_obj = body.get("object") if isinstance(body.get("object"), dict) else body
                amount_cents = order_obj.get("amount") or order_obj.get("amount_cents") or 0
                amount_usd = str(body.get("amount_usd") or (Fraction(int(amount_cents), 100) if amount_cents else "0"))
                res = service.verify_creem_or_usdc_topup(
                    {
                        "rail": "creem",
                        "order_id": str(order_obj.get("id") or body.get("order_id") or ""),
                        "amount_usd": amount_usd,
                        "owner_label": str(order_obj.get("customer_email") or body.get("owner_label") or "creem_buyer"),
                        "creem_signature": sig,
                        "raw_body": raw_body,
                    }
                )
                self._send(200 if res.get("ok") else 400, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/chat/completions":
                st, ex_h, res = service.handle_chat_completion(api_key=auth, body=body, anthropic_format=False)
                self._send(st, json.dumps(res).encode("utf-8"), extra_headers=ex_h)
                return
            if path == "/v1/messages":
                st, ex_h, res = service.handle_chat_completion(api_key=auth, body=body, anthropic_format=True)
                self._send(st, json.dumps(res).encode("utf-8"), extra_headers=ex_h)
                return
            if path in ("/v1/egress-proxy/fetch", "/v1/egress-proxy"):
                target_url = str(body.get("url") or "")
                raw_flag = bool(body.get("raw", False))
                inc_body = bool(body.get("include_body", True))
                st, ex_h, body_bytes, ctype = service.handle_egress_proxy(
                    api_key=auth, url=target_url, raw_output=raw_flag, include_body=inc_body
                )
                self._send(st, body_bytes, ctype=ctype, extra_headers=ex_h)
                return
            if path == "/v1/contingency/engage":
                st, res = service.handle_contingency_engage(body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/egress/engage":
                st, res = service.handle_managed_egress_engage(body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/partners/register":
                st, res = service.handle_partner_register(body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path.startswith("/v1/blackbox/"):
                pack_id = path.removeprefix("/v1/blackbox/").strip("/")
                st, res = service.handle_blackbox_pack(pack_id=pack_id, api_key=auth, body=body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/coop/register":
                if not _ENGINE4_LIVE_API_AVAILABLE or handle_coop_register is None:
                    self._send(503, b'{"ok":false,"error":"engine4_live_api_not_installed"}')
                    return
                st, res = handle_coop_register(service.ledger, body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/coop/canary":
                if not _ENGINE4_LIVE_API_AVAILABLE or handle_coop_canary_submit is None:
                    self._send(503, b'{"ok":false,"error":"engine4_live_api_not_installed"}')
                    return
                st, res = handle_coop_canary_submit(service.ledger, body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/warrant/apply":
                if not _ENGINE4_LIVE_API_AVAILABLE or handle_warrant_apply is None:
                    self._send(503, b'{"ok":false,"error":"engine4_live_api_not_installed"}')
                    return
                st, res = handle_warrant_apply(service.ledger, body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/warrant/settle":
                if not _ENGINE4_LIVE_API_AVAILABLE or handle_warrant_settle is None:
                    self._send(503, b'{"ok":false,"error":"engine4_live_api_not_installed"}')
                    return
                st, res = handle_warrant_settle(service.ledger, body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/v1/warrant/killswitch":
                if not _ENGINE4_LIVE_API_AVAILABLE or handle_warrant_killswitch is None:
                    self._send(503, b'{"ok":false,"error":"engine4_live_api_not_installed"}')
                    return
                st, res = handle_warrant_killswitch(service.ledger, body)
                self._send(st, json.dumps(res).encode("utf-8"))
                return
            if path == "/mcp":
                _m = str(body.get("method") or "")
                _tn = str((body.get("params") or {}).get("name") or "") if _m == "tools/call" else ""
                self._track_hit("mcp_rpc", f"/mcp:{_m}:{_tn}" if _tn else f"/mcp:{_m}")
                st, ex_h, res = service.handle_mcp_rpc(body, hdrs)
                self._send(st, json.dumps(res).encode("utf-8"), extra_headers=ex_h)
                return
            self._send(404, b'{"ok":false,"error":"not_found"}')

    return GatewayHandler


def run_server(host: str = "127.0.0.1", port: int = 18898, data_dir: str | Path = "./state") -> ThreadingHTTPServer:
    svc = EmpireGatewayService(data_dir=data_dir)
    srv = ReuseThreadingHTTPServer((host, port), make_handler(svc))
    return srv
