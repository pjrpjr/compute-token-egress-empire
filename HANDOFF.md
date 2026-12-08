# HANDOFF — Compute Token & Egress Arbitrage Empire v2.0.0 (`F03 x V5-083 x S2-10`)

- **Card**: `compute-token-egress-arbitrage-empire` (`L2_sovereign_organism` / `curated`, `scale=civilization`) | **Axiom**: `TG-031`
- **Public HTTPS Gateway**: https://empire.fastmesh.dev (`/health`, `/`, `/v1/chat/completions`, `/v1/messages`, `/v1/egress-proxy/fetch`, `/v1/keys/sandbox`, `/v1/keys/mint-x402`, `/audit/<domain>`, `/v1/contingency/engage`, `/coop/install.sh`, `/v1/coop/*`, `/v1/warrant/*`, `/v1/blackbox/*`, `/mcp`)
- **Public Bittensor Axon**: https://axon.fastmesh.dev (`/axon/health`, `/axon/metrics`, `/TextPrompting` Ed25519 + replay-guarded Synapse)
- **Public Repo / Release**: https://github.com/pjrpjr/compute-token-egress-empire (`v2.0.0`, MIT) | **TG-008 Portal**: https://pjrpjr.github.io/compute-token-egress-empire/
- **External Discovery (S2 Live)**: Official MCP Registry (`io.github.pjrpjr/compute-token-egress-empire`), Glama, **MERGED PR** `TensorBlock/awesome-mcp-servers#8485`, Dev.to `#5209134`, GitHub Discussion `#1`, Python/npm packages under `packaging/`.

## Architecture (0-Core + 5 Zero-Castration Live Engines)
- **0-Core (`core_cost_crusher/`)**: Exact `fractions.Fraction` double-entry SQLite WAL ledger (`0` float drift, replay-safe `x402_minted_txs`, IP-rate-limited `sandbox_issuances`, signed `contingency_engagements`) + Global Semantic Cache + `V4-01` DFA compile-out + `V5-083` real data-plane object caching proxy (`egress_proxy.py`, SSRF fail-closed, `$0.015/GB` vs AWS `$0.09/GB`, `$0` upstream HITs) + cheapest-cost-first multi-provider `LiveUpstreamLLMExecutor` (`["martllm", "gemini_openai"]` live HTTP 200 with 429/5xx cooldown failover).
- **Engine 1 (`engine1_prepaid_blackhole_gateway/`)**: Live dual-track gateway at `https://empire.fastmesh.dev` — instant `$0.25` sandbox keys (`POST /v1/keys/sandbox`), self-serve on-chain Base USDC key minter (`POST /v1/keys/mint-x402`), 50%-off `/v1/chat/completions` & `/v1/messages`, real `/v1/egress-proxy/fetch`, interactive `/audit/<domain>` + `/v1/contingency/engage`, `/mcp` HTTP 402 x402, Creem Live `$9-$249`, and mounted Engine 4 `/coop/*` + `/v1/warrant/*` routes.
- **Engine 2 (`engine2_depin_emission_harvester/`)**: Real RFC 8032 Ed25519 Bittensor Axon server (`real_bittensor_axon.py`, `empire-depin-axon.service` live at `https://axon.fastmesh.dev`, routed through 0-Core) + pure-stdlib SS58 wallet + live Subtensor Finney/Testnet RPC + live `TAO->USDC/USDT` orderbooks (`TG-032` None-safe: MEXC/Gate/Kraken/CoinGecko).
- **Engine 3 (`engine3_outage_ttc_short_alpha/`)**: 24x7 US-direct 8-source LLM/cloud outage + `S2-14` TTC alpha radar cross-correlated with live Polymarket CLOB, Hyperliquid perps (13 compute/AI tickers), and Kalshi contracts -> `30` `empire-tradable-alpha/1.0` signals/cycle (`is_public=0`) streamed privately into Veritas (`veritas_predator/evidence/empire_tradable_alpha_signals.jsonl`).
- **Engine 4 (`engine4_credit_coop_warrant_bank/`)**: Live `live_api.py` (6 handlers mounted on `https://empire.fastmesh.dev`) + standalone zero-credential `blind_pod_agent.py` (verified live HMAC canary handshake + metered receipts) + 5/5 verified SEC Form D corporate startup founder outreach deliveries (`evidence/coop_warrant_outreach_receipts.json`).
- **Engine 5 (`engine5_egress_sla_whale_hunter/`)**: 100-domain parallel daemon sweep (`10.6s`, `engine_errors: {}`) + 65 live per-whale `/audit/<domain>` dossiers (14 live Sectigo RFC-3161 DER SLA witnesses) + Wave-1 inbox audit + 14 total verified corporate whale executive outreach deliveries (`evidence/wave1_live_outreach_receipts.json`: 4, `evidence/wave2_live_outreach_receipts.json`: 10).

## Live Causal Bazaar Curated Organs (`pjrpjr/causal-bazaar-cards` PR #29)
1. `empire_zero_egress_terraform_surgeon_v1` (`$0.25`, `r_2eccf39276ca`, `$0` SSRF `r_b3aee68a846e`)
2. `empire_cloud_sla_refund_witness_v1` (`$0.30`, `r_f0f82394645f`, live Sectigo `tsa_verified=true`)
3. `empire_prepaid_compileout_gateway_v1` (`$0.15`, `r_9fe2f575499a`)
4. `empire_compute_warrant_waterfall_v1` (`$0.20`, `r_6a89b1b3105d`)

## Honest External Accounting
- `S2_EXTERNALLY_DETONATED`: Public HTTPS gateway (`https://empire.fastmesh.dev`, 2 live LLM providers + zero-egress proxy + self-serve sandbox/x402/audit/coop/warrant), public Bittensor Axon (`https://axon.fastmesh.dev`), 4 live Bazaar x402 organs, Official MCP Registry + Glama, merged OSS PR `#8485`, live Veritas Polymarket/Hyperliquid/Kalshi alpha stream, and **19** verified corporate outreach deliveries (Wave-1: 4, Wave-2 Whales: 10, Engine-4 SEC Form D Startups: 5).
- `S3_STRANGER_CASH`: `$0.00` (Base Mainnet USDC balance on `0x3A12566500467fa34987BB54791E450680Aa4d7B` = `$0.000000`, `0` external customer settlements/replies yet).
