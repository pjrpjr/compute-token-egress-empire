# HANDOFF — Compute Token & Egress Arbitrage Empire (`F03 x V5-083 x S2-10`)

- **Card**: `compute-token-egress-arbitrage-empire` (`L2_sovereign_organism` / `curated`, `scale=civilization`) | **Axiom**: `TG-031`
- **Public HTTPS Gateway**: https://empire.fastmesh.dev (`GET /health`, `GET /`, `POST /v1/chat/completions`, `POST /v1/messages`, `POST /v1/blackbox/*`, `POST /mcp` x402 HTTP 402)
- **Public Repo / Release**: https://github.com/pjrpjr/compute-token-egress-empire (`v1.1.0`, MIT) | **TG-008 Portal**: https://pjrpjr.github.io/compute-token-egress-empire/
- **External Discovery (S2 Live)**: Official MCP Registry (`io.github.pjrpjr/compute-token-egress-empire`), Glama (`https://glama.ai/mcp/servers/pjrpjr/compute-token-egress-empire`), **MERGED PR** `TensorBlock/awesome-mcp-servers#8485` (+ 4 open awesome-list PRs), Dev.to `#5209134`, GitHub Discussion `#1`, Python/npm packages under `packaging/`.

## Architecture (0-Core + 5 Bloody Engines)
- **0-Core (`core_cost_crusher/`)**: Exact `fractions.Fraction` double-entry SQLite WAL ledger (`0` float drift) + Global Semantic Cache + `V4-01` DFA compile-out + `V5-083` AWS/GCP-to-R2 zero-egress optimizer + multi-provider `LiveUpstreamLLMExecutor` (OpenRouter/Groq/Together/Fireworks/SiliconFlow/Gemini/DeepSeek, fail-closed `$0` on error).
- **Engine 1 (`engine1_prepaid_blackhole_gateway/`)**: Live public HTTPS dual-track prepaid gateway (`https://empire.fastmesh.dev`): Track-A 50%-off OpenAI `/v1/chat/completions` & Anthropic `/v1/messages` (verified live `gemini-2.5-flash` 90.96%-94.3% margin, 100% cache hit) + Track-B 95%-98% blackbox packs + `/mcp` HTTP 402 Base USDC x402 + Creem Live.
- **Engine 2 (`engine2_depin_emission_harvester/`)**: Live Subtensor Finney RPC + TaoStats (111 subnets) + CoinGecko/Akash/Vast DePIN scanner (`TG-032` `None`-safe) + production miner bundle (`evidence/miner_bundle_sn113/`, Wave-2 burn `$15.33` SN35 / `$153.33` SN113).
- **Engine 3 (`engine3_outage_ttc_short_alpha/`)**: 24x7 US-direct 8-source LLM/cloud outage + `S2-14` TTC alpha stream mirrored privately (`is_public=0`) to Veritas (`231e3ef1`).
- **Engine 4 (`engine4_credit_coop_warrant_bank/`)**: Live SEC Form D + HN + GitHub cohort discovery (33 targets) + HMAC canary-verified blind compute pod (`S2-10`) + 10,000-bps `20%-35%` warrant waterfall & vulture endpoint lien (`S2-15`).
- **Engine 5 (`engine5_egress_sla_whale_hunter/`)**: 240-domain live whale scanner (65 exposed cloud-egress whales with SHA-256 witnesses) + 8/8 live Sectigo RFC-3161 DER SLA refund dossiers + 4/8 live AWS SES corporate executive deliveries (`evidence/wave1_live_outreach_receipts.json`, 4 queued at AgentMail hourly ramp limit).

## Live Causal Bazaar Curated Organs (`pjrpjr/causal-bazaar-cards` PR #29)
1. `empire_zero_egress_terraform_surgeon_v1` (`$0.25`, `r_2eccf39276ca`, `$0` SSRF `r_b3aee68a846e`)
2. `empire_cloud_sla_refund_witness_v1` (`$0.30`, `r_f0f82394645f`, live Sectigo `tsa_verified=true`)
3. `empire_prepaid_compileout_gateway_v1` (`$0.15`, `r_9fe2f575499a`)
4. `empire_compute_warrant_waterfall_v1` (`$0.20`, `r_6a89b1b3105d`)

## Honest External Accounting
- `S2_EXTERNALLY_DETONATED`: Public HTTPS gateway (`https://empire.fastmesh.dev`), 4 live Bazaar organs, Official MCP Registry + Glama, 1 merged + 4 open OSS PRs, Dev.to + GitHub Discussion, 4 live AWS SES executive emails, private Veritas alpha JSONL.
- `S3_STRANGER_CASH`: `$0.00` (explicitly excluding revoked `$1.00` `internal_hmac_admin` verification test key).
