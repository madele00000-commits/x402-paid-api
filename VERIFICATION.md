# Verification Evidence — 2026-11-27

## Local functional validation

- `GET /scan/headers?url=https://example.com` with paywall disabled locally returned HTTP 200 scan JSON.
- Observed target status: 200.
- TLS metadata extracted successfully: TLSv1.3.
- Exposed-file probes for `/.env`, `/.git/config`, `/.git/HEAD`, `/composer.json`, `/package.json` all returned 404 and `exposed=false` for example.com.
- Loopback/private target `http://127.0.0.1:8403/health` was refused with HTTP 400: `blocked non-public resolved address 127.0.0.1`.

## Public x402 handshake validation

Ephemeral public tunnel: `https://afraid-trees-dig.loca.lt`

- `GET /health` returned HTTP 200 JSON with x402 testnet configuration.
- `GET /scan/headers?url=https%3A%2F%2Fexample.com` returned HTTP 402.
- Decoded scan payment requirement:
  - x402Version: 2
  - scheme: exact
  - network: `eip155:84532` (Base Sepolia testnet)
  - amount: `250000` atomic USDC units = $0.25
  - payTo: `0xec44d1e3ab0c776d6b2a310eab29bf5e1bcbbbe9`
  - Bazaar extension: present
- `GET /intel/agent-markets` returned HTTP 402.
- Decoded intel payment requirement:
  - x402Version: 2
  - scheme: exact
  - network: `eip155:84532`
  - amount: `500000` atomic USDC units = $0.50
  - payTo: `0xec44d1e3ab0c776d6b2a310eab29bf5e1bcbbbe9`
  - Bazaar extension: present

## Not yet verified

- No end-to-end payment settlement was performed: no funded Base Sepolia payer wallet/private key is available in this environment.
- No production mainnet settlement: CDP API keys are required.
- No durable production deployment: Vercel authentication is required.
- No Bazaar listing: CDP Bazaar indexes automatically only after a successful CDP-facilitated settlement.

## Production mainnet handshake — 2026-11-27 13:00 UTC

Production URL: `https://x402-paid-api.vercel.app`

Current production facilitator: PayAI (`https://facilitator.payai.network`) because it supports x402 v2 exact payments on Base mainnet without portal signup; CDP setup is still being completed in parallel.

Verified live responses:

- `GET /scan/headers?url=https%3A%2F%2Fexample.com` returned HTTP 402.
  - network: `eip155:8453` (Base mainnet)
  - asset: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (official Base USDC)
  - amount: `250000` atomic units = $0.25
  - payTo: `0xec44d1e3ab0c776d6b2a310eab29bf5e1bcbbbe9`
  - Bazaar extension: present
- `GET /intel/agent-markets` returned HTTP 402.
  - network: `eip155:8453`
  - asset: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
  - amount: `500000` atomic units = $0.50
  - payTo: `0xec44d1e3ab0c776d6b2a310eab29bf5e1bcbbbe9`
  - Bazaar extension: present

The Base recipient address was explicitly user-verified against the Bybit USDC Base Mainnet deposit page.

## CDP production facilitator verification — 2026-11-27 13:09 UTC

Production now uses the CDP facilitator directly:

- `/health`: facilitator `https://api.cdp.coinbase.com/platform/v2/x402`, network `eip155:8453`.
- `/scan/headers?url=https%3A%2F%2Fexample.com`: HTTP 402, exact scheme, official Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, amount `250000`, recipient `0xec44d1e3ab0c776d6b2a310eab29bf5e1bcbbbe9`, Bazaar metadata present.
- `/intel/agent-markets`: HTTP 402, same network/asset/recipient, amount `500000`, Bazaar metadata present.

CDP `/supported` authentication was tested locally with the production credentials before redeploy. No real settlement has been performed because no funded payer wallet is available in this environment.

## Expanded catalog local validation — 2026-11-27

Validated locally with paywall disabled:

- `/scan/headers/free?url=https://example.com` → HTTP 200 shallow scan JSON.
- `/scan/domain?url=https://example.com` → HTTP 200 DNS/TLS/redirect/metadata recon JSON.
- `/scan/url-reputation?url=https://example.com` → HTTP 200 heuristic reputation JSON; example.com scored low visible risk.
- `/scan/contract?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` → HTTP 200 Base bytecode sanity JSON; opcode detection uses PUSH-data-aware decoding.
- `/intel/dead-platforms` → HTTP 200 machine-readable blacklist feed.


## Demand-backed catalog expansion local validation — 2026-11-27

Demand source: x402-list public API traction across 1,200 services. Category aggregates observed: Finance ~$229,870 30d volume (heavily concentrated), AI ~$25,297, Data ~$4,180 with ~614,674 transactions, Blockchain ~$2,729, Verification ~$912.

Validated locally with paywall disabled:

- `/intel/crypto?ids=bitcoin,ethereum&vs=usd` → HTTP 200 live CoinGecko market JSON.
- `/intel/github-repo?repo=vercel/next.js` → HTTP 200 repository health JSON.
- `/intel/webpage?url=https://example.com` → HTTP 200 structured webpage snapshot.
- `POST /text/summarize` → HTTP 200 deterministic extractive summary; explicitly non-LLM.
- `POST /code/review-lite` → HTTP 200 deterministic security findings on a test snippet.

## Production expanded-catalog handshake — 2026-11-27 13:18 UTC

Live production CDP/Base-mainnet HTTP 402 challenges verified for all new paid endpoints:

- `/intel/crypto` → `50000` atomic USDC = $0.05.
- `/intel/github-repo` → `150000` = $0.15.
- `/intel/webpage` → `100000` = $0.10.
- `POST /text/summarize` → `150000` = $0.15.
- `POST /code/review-lite` → `200000` = $0.20.

All used network `eip155:8453`, official Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, recipient `0xec44d1e3ab0c776d6b2a310eab29bf5e1bcbbbe9`, and Bazaar metadata.


## Commodity and scraping/search batch validation — 2026-11-27

Validated locally with paywall disabled: `/time`, `/uuid`, `/random`, `/crypto/price`, `/webpage/markdown`, `/web/search`, `/web/extract` returned HTTP 200. `/weather` returned HTTP 200 through the transparent wttr.in fallback because Open-Meteo was rate-limited/unreachable from the validation environment. `/web/search` returned real parsed x402 documentation results. The production catalog exposes 22 functional endpoints total: 21 x402-paid plus 1 free shallow discovery scan.

Production commodity/scraping validation — 2026-11-27: all eight new paid endpoints returned HTTP 402 on Base mainnet through the CDP facilitator with the canonical Base USDC asset: `/time`, `/uuid`, `/random`, `/weather`, `/crypto/price`, `/webpage/markdown`, `/web/search`, `/web/extract`. `/health` reported `network=eip155:8453` and `facilitator=https://api.cdp.coinbase.com/platform/v2/x402`. Final catalog count: 22 functional endpoints total — 21 x402-paid plus 1 free shallow discovery scan.

EIP-55 recipient metadata fix — 2026-11-27: eth_utils/web3 both computed the checksummed recipient as `0xec44d1E3ab0c776d6B2a310eAB29Bf5e1BCbbBE9`. The app default and Vercel production `PAY_TO` were updated, production redeployed, and `/scan/headers` returned HTTP 402 with that exact EIP-55 `payTo` on `eip155:8453`. A YourAITools resubmission attempt returned HTTP 409 because the URL is already under review; no update/respond API exists in the documented submission schema.

Discovery expansion — 2026-11-27: added a public `/.well-known/x402` manifest and enriched `/openapi.json` with contact, route summaries, descriptions, tags, and explicit unprotected metadata for free/infrastructure endpoints. Verified production x402scan registration through its public tRPC API: 21 paid resources registered plus 4 public resources, 0 failed/skipped, origin id `c44b9b53-c8f8-468b-a362-104146e8d59c`. Agent402 registration returned `listed:true`, `routable:true`, 23 tools, networks `eip155:8453`. x402dash returned verified registrations for `/scan/headers`, `/scan/domain`, `/scan/url-reputation`, `/intel/wallet-risk`, and `/web/search`. 402 Index accepted `/scan/headers` as pending review. PayAPI Market accepted `/time`, `/uuid`, `/random`, `/crypto/price`, and `/intel/dead-platforms` as pending review; no settlement had occurred at the time of submission.

Demand-driven product addition — 2026-11-27: x402scan seller leaderboard showed strongest volume in pay-per-call AI/search/data infrastructure, enrichment, wallet data, and extraction. Added `/intel/token` ($0.05): EVM token liquidity/market intelligence using public DexScreener data plus transparent risk heuristics. Local unpaywalled validation returned HTTP 200 with 5 pairs for Base USDC; production returned HTTP 402. x402scan refresh registered 22 paid resources + 4 public resources, 0 failed/skipped.
