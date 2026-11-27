# Qodnai x402 Security Intelligence API

Two x402-paid endpoints:

- `GET /scan/headers?url=https://example.com` — $0.25 passive security configuration scan.
- `GET /intel/agent-markets` — $0.50 verified agent-market payout intelligence dataset.

Environment:

- `PAY_TO` — receiving EVM address.
- `X402_NETWORK` — default `eip155:84532` (Base Sepolia); production Base mainnet is `eip155:8453`.
- `X402_FACILITATOR_URL` — default `https://x402.org/facilitator` (testnet only); production CDP is `https://api.cdp.coinbase.com/platform/v2/x402` and requires CDP API-key auth wiring.

Run:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app:app --host 0.0.0.0 --port 8402
```
