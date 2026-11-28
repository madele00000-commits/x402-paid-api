# qodnai-x402-mcp

MCP stdio server exposing the Qodnai x402 pay-per-call API catalog as agent tools: Base gas, transaction decoding, token metadata, web reading/search, FX, stocks, secure randomness, and security intelligence.

The upstream API is https://x402-paid-api.vercel.app with machine discovery at `/llms.txt`, `/.well-known/x402`, and `/openapi.json`.

## Run

```sh
npm install
X402_PRIVATE_KEY=0x... npm start
```

`X402_PRIVATE_KEY` must be a Base EVM key funded with a small amount of USDC for paid calls. Never commit the key. Without it, tools return the live HTTP 402 challenge and setup instructions instead of paying.

Smithery/session config may instead supply `x402PrivateKey`; map it to `X402_PRIVATE_KEY` as shown in `smithery.yaml`.
