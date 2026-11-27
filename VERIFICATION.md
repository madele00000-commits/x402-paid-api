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
