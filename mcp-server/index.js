#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { wrapFetchWithPaymentFromConfig } from '@x402/fetch';
import { ExactEvmScheme } from '@x402/evm';
import { privateKeyToAccount } from 'viem/accounts';

const BASE = process.env.QODNAI_X402_BASE_URL || 'https://x402.qodn.site';
const key = process.env.X402_PRIVATE_KEY || process.env.EVM_PRIVATE_KEY || process.env.QODNAI_PRIVATE_KEY;
let paidFetch = fetch;
if (key) {
  const account = privateKeyToAccount(key.startsWith('0x') ? key : `0x${key}`);
  paidFetch = wrapFetchWithPaymentFromConfig(fetch, {
    schemes: [{ network: 'eip155:8453', client: new ExactEvmScheme(account) }],
  });
}

const server = new McpServer({ name: 'qodnai-x402-security-intel', version: '0.1.0' });

async function call(path, params = {}) {
  const url = new URL(BASE + path);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
  const res = await paidFetch(url, { headers: { accept: 'application/json' } });
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = text; }
  if (res.status === 402) {
    return `Payment required. Configure X402_PRIVATE_KEY (a funded Base EVM key) in the MCP server environment to pay automatically. Challenge: ${text}`;
  }
  if (!res.ok) return `HTTP ${res.status}: ${text}`;
  return typeof body === 'string' ? body : JSON.stringify(body, null, 2);
}
const out = async (path, args) => ({ content: [{ type: 'text', text: await call(path, args) }] });
function tool(name, price, description, schema, path, map = (x) => x) {
  server.registerTool(name, {
    title: name.replaceAll('_', ' '),
    description: `${description} Price: ${price} USDC paid per call through x402 on Base.`,
    inputSchema: schema,
  }, async (args) => out(path, map(args)));
}

tool('base_gas', '$0.001', 'Current Base gas oracle with slow/standard/fast EIP-1559 fee tiers.', {}, '/chain/gas');
tool('decode_transaction', '$0.002', 'Decode an EVM transaction hash: status, sender, contract, value, logs and receipt facts.', { hash: z.string().describe('0x transaction hash') }, '/chain/tx/decode');
tool('verify_receipt', '$0.002', 'Verify a payment receipt against payer, payee and amount.', { hash: z.string(), payer: z.string(), payee: z.string(), amount: z.string() }, '/chain/receipt/verify');
tool('token_metadata', '$0.001', 'Resolve ERC-20 token metadata on Base.', { address: z.string().describe('0x token contract') }, '/chain/token');
tool('fx_rate', '$0.001', 'Convert an amount between fiat currencies using current reference rates.', { base: z.string().default('USD'), quote: z.string().default('EUR'), amount: z.number().default(1) }, '/fx/rate');
tool('stock_quote', '$0.002', 'Latest public equity quote snapshot for a ticker.', { symbol: z.string().default('AAPL') }, '/stock/quote');
tool('web_read', '$0.001', 'Read one public webpage as clean Markdown-like text with robots.txt permission checks.', { url: z.string().url() }, '/web/read');
tool('web_render', '$0.005', 'Rendered public webpage extraction through Jina Reader with clean Markdown, metadata, and honest upstream errors.', { url: z.string().url() }, '/web/render');
tool('web_search', '$0.001', 'Low-cost web search results with transparent source limits.', { q: z.string().describe('search query') }, '/web/search');
tool('secure_random', '$0.001', 'Cryptographically secure random integer, hex token or UUID.', { type: z.enum(['integer','hex','uuid']).default('integer'), min: z.number().optional(), max: z.number().optional() }, '/random');
tool('weather', '$0.001', 'Current weather and short forecast for latitude/longitude.', { latitude: z.number(), longitude: z.number() }, '/weather');
tool('crypto_price', '$0.001', 'Low-cost crypto spot price snapshot.', { ids: z.string().default('bitcoin'), vs: z.string().default('usd') }, '/crypto/price');
tool('domain_check', '$0.002', 'Fast domain security/reputation check.', { domain: z.string() }, '/security/domain-check');
tool('scan_headers_free', 'free', 'Free shallow security-header discovery scan for a URL.', { url: z.string().url() }, '/scan/headers/free');
tool('scan_headers', '$0.25', 'Deep security headers, TLS, cookie, fingerprint and exposed-file metadata scan.', { url: z.string().url() }, '/scan/headers');
tool('token_intel', '$0.05', 'Higher-value token intelligence for a contract and chain.', { address: z.string(), chain: z.string().default('base') }, '/intel/token');
tool('token_verdict', '$0.02', 'Premium composite token decision verdict combining market, bytecode, and metadata evidence.', { address: z.string(), chain: z.string().default('base') }, '/intel/token/verdict');
tool('x402_trust_oracle', '$0.01', 'x402 endpoint trust and settlement oracle using unpaid probe evidence plus Base USDC settlement history.', { url: z.string().url() }, '/x402/oracle');
tool('wallet_risk', '$0.25', 'Wallet risk and behavioral intelligence for an EVM address.', { address: z.string() }, '/intel/wallet-risk');
tool('github_repo_intel', '$0.15', 'Repository intelligence and maintenance/security signals for owner/repo.', { repo: z.string().describe('owner/repo') }, '/intel/github-repo');

server.connect(new StdioServerTransport()).catch((err) => {
  console.error(err);
  process.exit(1);
});
