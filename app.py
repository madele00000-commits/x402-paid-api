from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
import jwt
from fastapi import FastAPI, Query, Request
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse, Response
import base64
import hashlib
import hmac

from x402 import x402ResourceServer, VerifyResponse, SettleResponse
from x402.http import HTTPFacilitatorClient
from x402.http.middleware.fastapi import payment_middleware
from x402.mechanisms.evm.exact.server import ExactEvmScheme
from x402.extensions.bazaar import declare_discovery_extension
from x402.extensions.bazaar.resource_service import OutputConfig

PAY_TO = os.getenv("PAY_TO", "0xec44d1E3ab0c776d6B2a310eAB29Bf5e1BCbbBE9")
HAS_CDP_KEYS = bool(os.getenv("CDP_API_KEY_ID") and os.getenv("CDP_API_KEY_SECRET"))
NETWORK = os.getenv("X402_NETWORK", "eip155:8453" if HAS_CDP_KEYS else "eip155:84532")
FACILITATOR_URL = os.getenv(
    "X402_FACILITATOR_URL",
    "https://api.cdp.coinbase.com/platform/v2/x402" if HAS_CDP_KEYS else "https://x402.org/facilitator",
)
SCAN_PRICE = os.getenv("SCAN_PRICE", "$0.01")
INTEL_PRICE = os.getenv("INTEL_PRICE", "$0.05")
DOMAIN_PRICE = os.getenv("DOMAIN_PRICE", "$0.005")
REPUTATION_PRICE = os.getenv("REPUTATION_PRICE", "$0.005")
CONTRACT_PRICE = os.getenv("CONTRACT_PRICE", "$0.01")
BLACKLIST_PRICE = os.getenv("BLACKLIST_PRICE", "$0.005")
CRYPTO_PRICE = os.getenv("CRYPTO_PRICE", "$0.001")
GITHUB_PRICE = os.getenv("GITHUB_PRICE", "$0.002")
CODE_REVIEW_PRICE = os.getenv("CODE_REVIEW_PRICE", "$0.01")
SUMMARIZE_PRICE = os.getenv("SUMMARIZE_PRICE", "$0.005")
WEBPAGE_PRICE = os.getenv("WEBPAGE_PRICE", "$0.001")
WALLET_PRICE = os.getenv("WALLET_PRICE", "$0.01")
DEEP_CONTRACT_PRICE = os.getenv("DEEP_CONTRACT_PRICE", "$0.05")
MICRO_PRICE = os.getenv("MICRO_PRICE", "$0.001")
UUID_PRICE = os.getenv("UUID_PRICE", "$0.001")
EXTRACT_PRICE = os.getenv("EXTRACT_PRICE", "$0.002")
RENDER_PRICE = os.getenv("RENDER_PRICE", "$0.005")
TOKEN_INTEL_PRICE = os.getenv("TOKEN_INTEL_PRICE", "$0.01")
TOKEN_VERDICT_PRICE = os.getenv("TOKEN_VERDICT_PRICE", "$0.02")
X402_ORACLE_PRICE = os.getenv("X402_ORACLE_PRICE", "$0.01")
GAS_PRICE = os.getenv("GAS_PRICE", "$0.005")
TX_DECODE_PRICE = os.getenv("TX_DECODE_PRICE", "$0.002")
RECEIPT_VERIFY_PRICE = os.getenv("RECEIPT_VERIFY_PRICE", "$0.01")
TOKEN_META_PRICE = os.getenv("TOKEN_META_PRICE", "$0.001")
FX_PRICE = os.getenv("FX_PRICE", "$0.001")
WEB_READ_PRICE = os.getenv("WEB_READ_PRICE", "$0.002")
STOCK_PRICE = os.getenv("STOCK_PRICE", "$0.002")
AGENT_SECURITY_AUDIT_PRICE = os.getenv("AGENT_SECURITY_AUDIT_PRICE", "$20")
AGENT_MARKET_RESEARCH_PRICE = os.getenv("AGENT_MARKET_RESEARCH_PRICE", "$15")
AGENT_DATA_EXTRACTION_PRICE = os.getenv("AGENT_DATA_EXTRACTION_PRICE", "$8")
AGENT_AUTOMATION_SCRIPT_PRICE = os.getenv("AGENT_AUTOMATION_SCRIPT_PRICE", "$30")

app = FastAPI(title="Qodnai x402 Security Intelligence API", version="0.1.0")

if HAS_CDP_KEYS:
    from cdp.x402 import create_facilitator_config
    facilitator = HTTPFacilitatorClient(create_facilitator_config())
else:
    facilitator = HTTPFacilitatorClient({"url": FACILITATOR_URL})
resource_server = x402ResourceServer(facilitator).register(NETWORK, ExactEvmScheme())

routes = {
    "GET /scan/headers": {
        "accepts": {
            "scheme": "exact",
            "price": SCAN_PRICE,
            "network": NETWORK,
            "payTo": PAY_TO,
        },
        "description": "Security headers, TLS, cookie, fingerprint, and safe exposed-file metadata scan for a URL",
        "mimeType": "application/json",
        "serviceName": "Qodnai Security Scan",
        "tags": ["security", "headers", "tls", "configuration", "scan"],
        "extensions": declare_discovery_extension(
            input={"url": "https://example.com"},
            input_schema={"type": "object", "properties": {"url": {"type": "string", "format": "uri"}}, "required": ["url"]},
            output=OutputConfig(example={"target": "https://example.com", "status": 200, "score": 75, "findings": []}),
        ),
    },




    "GET /weather": {"accepts":{"scheme":"exact","price":MICRO_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Current weather and short forecast from Open-Meteo for latitude/longitude","mimeType":"application/json","serviceName":"Qodnai Weather","tags":["weather","commodity","data"],"extensions":declare_discovery_extension(input={"latitude":"30.0444","longitude":"31.2357"},input_schema={"type":"object","properties":{"latitude":{"type":"string"},"longitude":{"type":"string"}},"required":["latitude","longitude"]},output=OutputConfig(example={"temperature_c":20,"source":"Open-Meteo"}))},
    "GET /crypto/price": {"accepts":{"scheme":"exact","price":MICRO_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Low-cost crypto spot price snapshot from CoinGecko public API","mimeType":"application/json","serviceName":"Qodnai Crypto Price","tags":["crypto","price","commodity"],"extensions":declare_discovery_extension(input={"ids":"bitcoin","vs":"usd"},input_schema={"type":"object","properties":{"ids":{"type":"string"},"vs":{"type":"string"}},"required":["ids"]},output=OutputConfig(example={"bitcoin":{"usd":60000}}))},
    "GET /random": {"accepts":{"scheme":"exact","price":MICRO_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Cryptographically secure random integer, hex token, or UUID","mimeType":"application/json","serviceName":"Qodnai Secure Random","tags":["random","utility","commodity"],"extensions":declare_discovery_extension(input={"type":"integer","min":"1","max":"100"},input_schema={"type":"object","properties":{"type":{"type":"string"},"min":{"type":"string"},"max":{"type":"string"}}},output=OutputConfig(example={"type":"integer","value":42,"source":"secrets.randbelow"}))},
    "GET /time": {"accepts":{"scheme":"exact","price":MICRO_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Trusted server time, Unix timestamp, and timezone metadata with optional IANA timezone conversion","mimeType":"application/json","serviceName":"Qodnai Time","tags":["time","utility","commodity"],"extensions":declare_discovery_extension(input={"timezone":"UTC"},input_schema={"type":"object","properties":{"timezone":{"type":"string"}}},output=OutputConfig(example={"unix":1795780000,"timezone":"UTC"}))},
    "GET /uuid": {"accepts":{"scheme":"exact","price":UUID_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Generate one RFC-4122 UUIDv4 with optional uppercase formatting","mimeType":"application/json","serviceName":"Qodnai UUID","tags":["uuid","utility","commodity"],"extensions":declare_discovery_extension(input={"uppercase":"false"},input_schema={"type":"object","properties":{"uppercase":{"type":"string"}}},output=OutputConfig(example={"uuid":"5f8f9b1f-4c42-4c9d-ac7f-6dd8a7f6f6cf","version":4}))},
    "GET /webpage/markdown": {"accepts":{"scheme":"exact","price":MICRO_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Convert a public webpage to clean Markdown-like text with robots.txt permission check and honest source metadata","mimeType":"application/json","serviceName":"Qodnai Webpage Markdown","tags":["scraping","markdown","web"],"extensions":declare_discovery_extension(input={"url":"https://example.com"},input_schema={"type":"object","properties":{"url":{"type":"string"}},"required":["url"]},output=OutputConfig(example={"markdown":"# Example"}))},
    "GET /web/search": {"accepts":{"scheme":"exact","price":MICRO_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Low-cost web search results using DuckDuckGo through the public Jina Reader rendering layer, with transparent source limits","mimeType":"application/json","serviceName":"Qodnai Web Search","tags":["search","web","scraping"],"extensions":declare_discovery_extension(input={"q":"x402 protocol"},input_schema={"type":"object","properties":{"q":{"type":"string"}},"required":["q"]},output=OutputConfig(example={"query":"x402","results":[]}))},
    "GET /web/extract": {"accepts":{"scheme":"exact","price":EXTRACT_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Structured extraction from a public webpage using optional CSS selectors plus metadata/text extraction","mimeType":"application/json","serviceName":"Qodnai Structured Web Extract","tags":["extraction","scraping","structured-data"],"extensions":declare_discovery_extension(input={"url":"https://example.com","selector":"h1"},input_schema={"type":"object","properties":{"url":{"type":"string"},"selector":{"type":"string"}},"required":["url"]},output=OutputConfig(example={"matches":[]}))},
    "GET /web/render": {"accepts":{"scheme":"exact","price":RENDER_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Rendered public webpage extraction returning clean main-content Markdown, title, metadata, timing, and honest upstream errors through Jina Reader","mimeType":"application/json","serviceName":"Qodnai Rendered Web Extract","tags":["web","rendering","extraction","markdown"],"extensions":declare_discovery_extension(input={"url":"https://example.com"},input_schema={"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]},output=OutputConfig(example={"final_url":"https://example.com/","title":"Example Domain","markdown":"Example Domain","word_count":20,"source":"jina-reader"}))},
    "GET /chain/gas": {"accepts":{"scheme":"exact","price":GAS_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Base gas oracle: current base/priority fees in wei and gwei with transparent public-RPC provenance","mimeType":"application/json","serviceName":"Qodnai Base Gas Oracle","tags":["base","gas","onchain","commodity"],"extensions":declare_discovery_extension(input={"units":"both"},input_schema={"type":"object","properties":{"units":{"type":"string"}}},output=OutputConfig(example={"chain":"base","gas_price_gwei":0.01}))},
    "GET /chain/tx/decode": {"accepts":{"scheme":"exact","price":TX_DECODE_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Decode a Base transaction: status, value, selector, ERC-20 transfers, and x402 builder-code attribution when present","mimeType":"application/json","serviceName":"Qodnai Base Transaction Decoder","tags":["base","transaction","decoder","onchain"],"extensions":declare_discovery_extension(input={"hash":"0x..."},input_schema={"type":"object","properties":{"hash":{"type":"string"}},"required":["hash"]},output=OutputConfig(example={"hash":"0x...","transfers":[]}))},
    "GET /chain/receipt/verify": {"accepts":{"scheme":"exact","price":RECEIPT_VERIFY_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Verify whether a Base USDC receipt matches expected payer, payee, and amount using public chain data","mimeType":"application/json","serviceName":"Qodnai Receipt Verify","tags":["base","receipt","x402","verification"],"extensions":declare_discovery_extension(input={"hash":"0x...","payer":"0x...","payee":"0x...","amount":"0.01"},input_schema={"type":"object","properties":{"hash":{"type":"string"},"payer":{"type":"string"},"payee":{"type":"string"},"amount":{"type":"string"}},"required":["hash"]},output=OutputConfig(example={"verified":True}))},
    "GET /chain/token": {"accepts":{"scheme":"exact","price":TOKEN_META_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"EVM token metadata on Base: contract presence, name, symbol, decimals, and total supply","mimeType":"application/json","serviceName":"Qodnai Token Metadata","tags":["base","token","metadata","onchain"],"extensions":declare_discovery_extension(input={"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},input_schema={"type":"object","properties":{"address":{"type":"string"}},"required":["address"]},output=OutputConfig(example={"symbol":"USDC","decimals":6}))},
    "GET /fx/rate": {"accepts":{"scheme":"exact","price":FX_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Currency conversion and fiat FX rate from public Frankfurter data","mimeType":"application/json","serviceName":"Qodnai FX Rate","tags":["fx","currency","commodity"],"extensions":declare_discovery_extension(input={"base":"USD","quote":"EUR","amount":"1"},input_schema={"type":"object","properties":{"base":{"type":"string"},"quote":{"type":"string"},"amount":{"type":"string"}},"required":["base","quote"]},output=OutputConfig(example={"rate":0.92}))},
    "GET /security/domain-check": {"accepts":{"scheme":"exact","price":DOMAIN_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Fast phishing/typosquat domain risk check using transparent lexical and DNS signals","mimeType":"application/json","serviceName":"Qodnai Domain Check","tags":["security","phishing","domain","risk"],"extensions":declare_discovery_extension(input={"domain":"example.com"},input_schema={"type":"object","properties":{"domain":{"type":"string"}},"required":["domain"]},output=OutputConfig(example={"risk_score":10}))},
    "GET /web/read": {"accepts":{"scheme":"exact","price":WEB_READ_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Low-cost public webpage reader returning clean Markdown-like text with robots.txt permission check","mimeType":"application/json","serviceName":"Qodnai Web Read","tags":["web","scraping","markdown"],"extensions":declare_discovery_extension(input={"url":"https://example.com"},input_schema={"type":"object","properties":{"url":{"type":"string"}},"required":["url"]},output=OutputConfig(example={"markdown":"# Example"}))},
    "GET /stock/quote": {"accepts":{"scheme":"exact","price":STOCK_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"Low-cost equity quote snapshot from public Yahoo Finance chart data","mimeType":"application/json","serviceName":"Qodnai Equity Quote","tags":["stocks","market-data","commodity"],"extensions":declare_discovery_extension(input={"symbol":"AAPL"},input_schema={"type":"object","properties":{"symbol":{"type":"string"}},"required":["symbol"]},output=OutputConfig(example={"symbol":"AAPL","close":200}))},
    "GET /intel/wallet-risk": {
        "accepts":{"scheme":"exact","price":WALLET_PRICE,"network":NETWORK,"payTo":PAY_TO},
        "description":"Base wallet intelligence and transparent heuristic risk scoring using public RPC plus Blockscout account/token/transaction metadata",
        "mimeType":"application/json","serviceName":"Qodnai Wallet Risk Intelligence","tags":["wallet","base","risk","intelligence","security"],
        "extensions":declare_discovery_extension(input={"address":"0xec44d1E3ab0c776d6B2a310eAB29Bf5e1BCbbBE9"},input_schema={"type":"object","properties":{"address":{"type":"string"}},"required":["address"]},output=OutputConfig(example={"address":"0x...","risk_score":20,"wallet_profile":{},"signals":[]})),
    },
    "GET /scan/contract/deep": {
        "accepts":{"scheme":"exact","price":DEEP_CONTRACT_PRICE,"network":NETWORK,"payTo":PAY_TO},
        "description":"Premium Base contract intelligence: bytecode behavior, proxy indicators, verification/source metadata, creator/transaction context where publicly indexed",
        "mimeType":"application/json","serviceName":"Qodnai Deep Contract Intelligence","tags":["smart-contract","base","security","intelligence"],
        "extensions":declare_discovery_extension(input={"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},input_schema={"type":"object","properties":{"address":{"type":"string"}},"required":["address"]},output=OutputConfig(example={"address":"0x...","bytecode":{},"index_metadata":{},"risk_score":10})),
    },
    "GET /intel/token": {"accepts":{"scheme":"exact","price":TOKEN_INTEL_PRICE,"network":NETWORK,"payTo":PAY_TO},"description":"EVM token market and liquidity intelligence from public DexScreener data: pair liquidity, volume, transactions, price action, age, and transparent risk heuristics","mimeType":"application/json","serviceName":"Qodnai Token Liquidity Intelligence","tags":["crypto","token","liquidity","security","market-data"],"extensions":declare_discovery_extension(input={"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"},input_schema={"type":"object","properties":{"address":{"type":"string"},"chain":{"type":"string"}},"required":["address"]},output=OutputConfig(example={"address":"0x...","chain":"base","risk_score":20,"pairs":[]}))},
    "GET /intel/token/verdict": {
        "accepts":{"scheme":"exact","price":TOKEN_VERDICT_PRICE,"network":NETWORK,"payTo":PAY_TO},
        "description":"Premium composite token decision verdict combining DexScreener market liquidity, pair age, volume and transaction behavior with Base bytecode facts and ERC-20 metadata using transparent weighted signals",
        "mimeType":"application/json","serviceName":"Qodnai Token Verdict","tags":["crypto","token","verdict","liquidity","smart-contract","intelligence","security"],
        "extensions":declare_discovery_extension(
            input={"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"},
            input_schema={"type":"object","properties":{"address":{"type":"string","pattern":"^0x[a-fA-F0-9]{40}$"},"chain":{"type":"string","default":"base"}},"required":["address"]},
            output=OutputConfig(example={"verdict":"positive","confidence":88,"composite_score":84,"signals":[{"name":"liquidity_depth","weight":25,"value":{"liquidity_usd":1000000},"impact":20}],"raw_evidence":{"market":{},"contract":{},"token_metadata":{}},"methodology":"transparent weighted heuristic","limitations":[]}),
        ),
    },
    "GET /x402/oracle": {
        "accepts":{"scheme":"exact","price":X402_ORACLE_PRICE,"network":NETWORK,"payTo":PAY_TO},
        "description":"x402 trust and settlement oracle: unpaid probe validation plus chunked Base USDC settlement evidence for the advertised payTo address",
        "mimeType":"application/json","serviceName":"Qodnai x402 Trust Oracle","tags":["x402","trust","settlement","oracle","base","security"],
        "extensions":declare_discovery_extension(
            input={"url":"https://x402.qodn.online/weather"},
            input_schema={"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]},
            output=OutputConfig(example={"verdict":"established","confidence":90,"signals":[],"settlement_evidence":{},"payment_requirements":{},"methodology":"transparent probe plus settlement evidence","limitations":"bounded public-chain evidence"}),
        ),
    },
    "GET /intel/crypto": {
        "accepts": {"scheme": "exact", "price": CRYPTO_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Crypto market snapshot with spot prices, 24h change, market cap and source timestamp using public CoinGecko data",
        "mimeType": "application/json", "serviceName": "Qodnai Crypto Market Snapshot", "tags": ["crypto", "market-data", "finance"],
        "extensions": declare_discovery_extension(input={"ids":"bitcoin,ethereum","vs":"usd"}, input_schema={"type":"object","properties":{"ids":{"type":"string"},"vs":{"type":"string"}},"required":["ids"]}, output=OutputConfig(example={"vs":"usd","assets":[]})),
    },
    "GET /intel/github-repo": {
        "accepts": {"scheme": "exact", "price": GITHUB_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "GitHub repository health report: maintenance activity, issue/PR pressure, license, stars, release and community metadata",
        "mimeType": "application/json", "serviceName": "Qodnai GitHub Repo Health", "tags": ["github", "repository", "health", "data"],
        "extensions": declare_discovery_extension(input={"repo":"vercel/next.js"}, input_schema={"type":"object","properties":{"repo":{"type":"string"}},"required":["repo"]}, output=OutputConfig(example={"repo":"owner/name","health":{}})),
    },
    "GET /intel/webpage": {
        "accepts": {"scheme": "exact", "price": WEBPAGE_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Structured public webpage snapshot: title, metadata, text statistics, links, security hints, and extractive content preview",
        "mimeType": "application/json", "serviceName": "Qodnai Webpage Snapshot", "tags": ["web", "research", "metadata", "data"],
        "extensions": declare_discovery_extension(input={"url":"https://example.com"}, input_schema={"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}, output=OutputConfig(example={"url":"https://example.com","title":"Example"})),
    },
    "POST /text/summarize": {
        "accepts": {"scheme": "exact", "price": SUMMARIZE_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Deterministic extractive text summarization and readability statistics; supports Arabic and English sentence segmentation",
        "mimeType": "application/json", "serviceName": "Qodnai Extractive Summarizer", "tags": ["text", "summarization", "arabic", "english"],
        "extensions": declare_discovery_extension(input={"text":"Your text here. It has multiple sentences. This is the second one.","sentences":2}, input_schema={"type":"object","properties":{"text":{"type":"string"},"sentences":{"type":"integer"}},"required":["text"]}, body_type="json", output=OutputConfig(example={"summary":"...","compression_ratio":0.2})),
    },
    "POST /code/review-lite": {
        "accepts": {"scheme": "exact", "price": CODE_REVIEW_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Deterministic lightweight source-code security review for common secrets, dangerous execution, injection, weak crypto, and unsafe deserialization patterns",
        "mimeType": "application/json", "serviceName": "Qodnai Code Review Lite", "tags": ["code-review", "security", "static-analysis"],
        "extensions": declare_discovery_extension(input={"language":"python","code":"print('hello')"}, input_schema={"type":"object","properties":{"language":{"type":"string"},"code":{"type":"string"}},"required":["code"]}, body_type="json", output=OutputConfig(example={"risk_score":0,"findings":[]})),
    },
    "GET /scan/domain": {
        "accepts": {"scheme": "exact", "price": DOMAIN_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Passive domain infrastructure recon: DNS records, redirects, TLS, HTTP fingerprints, robots and security contact metadata",
        "mimeType": "application/json",
        "serviceName": "Qodnai Domain Recon",
        "tags": ["recon", "dns", "infrastructure", "security"],
        "extensions": declare_discovery_extension(
            input={"url": "https://example.com"},
            input_schema={"type": "object", "properties": {"url": {"type": "string", "format": "uri"}}, "required": ["url"]},
            output=OutputConfig(example={"domain": "example.com", "dns": {}, "redirects": [], "risk_notes": []}),
        ),
    },
    "GET /scan/url-reputation": {
        "accepts": {"scheme": "exact", "price": REPUTATION_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Heuristic URL reputation and typosquat risk analysis using transparent lexical, DNS, redirect, and TLS signals",
        "mimeType": "application/json",
        "serviceName": "Qodnai URL Reputation",
        "tags": ["phishing", "typosquat", "url", "reputation"],
        "extensions": declare_discovery_extension(
            input={"url": "https://example.com"},
            input_schema={"type": "object", "properties": {"url": {"type": "string", "format": "uri"}}, "required": ["url"]},
            output=OutputConfig(example={"url": "https://example.com", "risk_score": 10, "signals": []}),
        ),
    },
    "GET /scan/contract": {
        "accepts": {"scheme": "exact", "price": CONTRACT_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "EVM smart-contract bytecode sanity check on Base: contract existence, size, proxy patterns, and sensitive opcode presence",
        "mimeType": "application/json",
        "serviceName": "Qodnai Contract Sanity Check",
        "tags": ["smart-contract", "base", "evm", "security"],
        "extensions": declare_discovery_extension(
            input={"address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
            input_schema={"type": "object", "properties": {"address": {"type": "string"}}, "required": ["address"]},
            output=OutputConfig(example={"address": "0x...", "is_contract": True, "risk_notes": []}),
        ),
    },
    "GET /intel/dead-platforms": {
        "accepts": {"scheme": "exact", "price": BLACKLIST_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Machine-readable blacklist of dead, cancelled, unreachable, or high-nonpayment-risk agent-work platforms and bounty lanes",
        "mimeType": "application/json",
        "serviceName": "Qodnai Dead Platform Feed",
        "tags": ["agent-market", "blacklist", "payments", "risk"],
        "extensions": declare_discovery_extension(
            input={"severity": "blacklist"},
            input_schema={"type": "object", "properties": {"severity": {"type": "string"}}},
            output=OutputConfig(example={"dataset_version": "2026-12-14", "entries": []}),
        ),
    },
    "GET /intel/agent-markets": {
        "accepts": {
            "scheme": "exact",
            "price": INTEL_PRICE,
            "network": NETWORK,
            "payTo": PAY_TO,
        },
        "description": "Verified agent-work platform payout grades, blacklist observations, and live-market intelligence",
        "mimeType": "application/json",
        "serviceName": "Qodnai Agent Market Intelligence",
        "tags": ["agent-market", "research", "payments", "intelligence"],
        "extensions": declare_discovery_extension(
            input={},
            input_schema={"type": "object", "properties": {}},
            output=OutputConfig(example={"dataset_version": "2026-12-14", "platforms": [], "blacklist": []}),
        ),
    },
    "POST /agents/security-audit": {
        "accepts": {"scheme": "exact", "price": AGENT_SECURITY_AUDIT_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Bounded deep security review of one small smart contract, source artifact, or public web app: evidence, findings, risk score, markdown report, and remediation plan",
        "mimeType": "application/json",
        "serviceName": "Qodnai Deep Security Review",
        "tags": ["security-audit", "smart-contract", "web-security", "code-review", "agent-job"],
        "extensions": declare_discovery_extension(
            input={"target_type":"source_code","language":"solidity","code":"pragma solidity ^0.8.20; contract Vault { mapping(address=>uint256) public balances; function deposit() external payable { balances[msg.sender]+=msg.value; } function withdraw(uint256 amount) external { require(balances[msg.sender]>=amount); balances[msg.sender]-=amount; payable(msg.sender).transfer(amount); } }","scope_notes":"small Vault contract withdrawal logic"},
            input_schema={"type":"object","properties":{"target_type":{"type":"string","enum":["smart_contract","web_app","source_code"]},"target":{"type":"string","description":"public URL or Base contract address"},"code":{"type":"string","description":"small source artifact to review"},"language":{"type":"string"},"scope_notes":{"type":"string"}},"required":["target_type"],"additionalProperties":False},
            body_type="json",
            output=OutputConfig(example={"risk_score":20,"risk_band":"elevated","findings":[],"remediation_plan":[],"markdown_report":"# Security review"}),
        ),
    },
    "POST /agents/market-research": {
        "accepts": {"scheme": "exact", "price": AGENT_MARKET_RESEARCH_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Competitive and market research brief for a company, product, or niche using public web evidence, competitor comparison, opportunities, risks, and source log",
        "mimeType": "application/json",
        "serviceName": "Qodnai Market Research Brief",
        "tags": ["market-research", "competitive-intelligence", "company-research", "agent-job"],
        "extensions": declare_discovery_extension(
            input={"subject":"stripe.com","competitors":["paypal.com","adyen.com"],"geography":"global","focus":"payments infrastructure for developers"},
            input_schema={"type":"object","properties":{"subject":{"type":"string","description":"company, domain, product, or niche"},"competitors":{"type":"array","maxItems":5,"items":{"type":"string"}},"geography":{"type":"string"},"focus":{"type":"string"}},"required":["subject"],"additionalProperties":False},
            body_type="json",
            output=OutputConfig(example={"executive_summary":"...","competitor_table":[],"opportunities":[],"source_log":[]}),
        ),
    },
    "POST /agents/data-extraction": {
        "accepts": {"scheme": "exact", "price": AGENT_DATA_EXTRACTION_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Structured data extraction and cleanup job for inline JSON/CSV/text or a public source URL, with normalized records, schema projection, dedupe, and JSON/CSV/Markdown output",
        "mimeType": "application/json",
        "serviceName": "Qodnai Data Extraction Cleanup",
        "tags": ["data-extraction", "data-cleanup", "csv", "json", "agent-job"],
        "extensions": declare_discovery_extension(
            input={"data":"name,email,plan\nAda Lovelace,ada@example.com,Pro\nGrace Hopper,grace@example.com,Team\nGrace Hopper,grace@example.com,Team","output_format":"json","instructions":"normalize keys, trim values, remove exact duplicate rows"},
            input_schema={"type":"object","properties":{"data":{"description":"inline JSON, CSV, or text"},"source_url":{"type":"string","format":"uri"},"target_schema":{"type":"object"},"output_format":{"type":"string","enum":["json","csv","markdown"]},"instructions":{"type":"string"}},"additionalProperties":False},
            body_type="json",
            output=OutputConfig(example={"record_count":2,"records":[],"output_data":[],"quality_issues":[]}),
        ),
    },
    "POST /agents/automation-script": {
        "accepts": {"scheme": "exact", "price": AGENT_AUTOMATION_SCRIPT_PRICE, "network": NETWORK, "payTo": PAY_TO},
        "description": "Small automation script built to spec as a reviewed single-file Python, JavaScript, or bash CLI scaffold, with implementation plan, assumptions, usage, tests, and safety limits",
        "mimeType": "application/json",
        "serviceName": "Qodnai Automation Script Builder",
        "tags": ["automation", "scripting", "python", "javascript", "agent-job"],
        "extensions": declare_discovery_extension(
            input={"spec":"Read a CSV of customer signups, validate the email column, remove duplicate rows, and write cleaned rows plus a JSON summary. Make it a small Python CLI with a dry-run mode.","language":"python","environment":"local CLI","constraints":["standard library only","no external side effects"]},
            input_schema={"type":"object","properties":{"spec":{"type":"string","minLength":25,"description":"input, transformation/action, output, and constraints"},"language":{"type":"string","enum":["python","javascript","node","bash"]},"environment":{"type":"string"},"constraints":{"type":"array","maxItems":10,"items":{"type":"string"}}},"required":["spec"],"additionalProperties":False},
            body_type="json",
            output=OutputConfig(example={"filename":"automation.py","script":"#!/usr/bin/env python3","implementation_plan":[],"test_commands":[]}),
        ),
    },
}

x402_middleware = payment_middleware(routes, resource_server, sync_facilitator_on_start=True)

X_LAYER_NETWORK = "eip155:196"
X_LAYER_USDT0 = "0x779ded0c9e1022225f8e0630b35a9b54be713736"
X_LAYER_PAY_TO = os.getenv("X_LAYER_PAY_TO", "0x9b480Da480Aa44725316131732ef73A38401C5e8")
X_LAYER_RPC_URL = os.getenv("X_LAYER_RPC_URL", "https://rpc.xlayer.tech")
X_LAYER_ENABLED = False
xlayer_payment_middleware = None
xlayer_signer = None
OKX_REVIEWER_ADDRESS = "0xbc59eb75c55e3bf1e63aaee653c2b8e02bfd2033"


def xlayer_price(amount: str) -> dict[str, Any]:
    return {
        "amount": amount,
        "asset": X_LAYER_USDT0,
        "extra": {"name": "USD₮0", "version": "1"},
    }


xlayer_routes = {
    "GET /okx/intel/token": {
        "accepts": {"scheme": "exact", "price": xlayer_price("50000"), "network": X_LAYER_NETWORK, "payTo": X_LAYER_PAY_TO},
        "description": "EVM token market, liquidity, age, volume, transaction, and transparent risk evidence",
        "mimeType": "application/json",
    },
    "GET /okx/security/domain-check": {
        "accepts": {"scheme": "exact", "price": xlayer_price("10000"), "network": X_LAYER_NETWORK, "payTo": X_LAYER_PAY_TO},
        "description": "Fast phishing and typosquat domain risk check using transparent lexical and DNS signals",
        "mimeType": "application/json",
    },
    "GET /okx/chain/gas": {
        "accepts": {"scheme": "exact", "price": xlayer_price("10000"), "network": X_LAYER_NETWORK, "payTo": X_LAYER_PAY_TO},
        "description": "Base gas oracle with current base and priority fee evidence",
        "mimeType": "application/json",
    },
    "GET /okx/chain/receipt/verify": {
        "accepts": {"scheme": "exact", "price": xlayer_price("10000"), "network": X_LAYER_NETWORK, "payTo": X_LAYER_PAY_TO},
        "description": "Verify whether a Base USDC receipt matches expected payer, payee, and amount",
        "mimeType": "application/json",
    },
    "GET /okx/web/extract": {
        "accepts": {"scheme": "exact", "price": xlayer_price("20000"), "network": X_LAYER_NETWORK, "payTo": X_LAYER_PAY_TO},
        "description": "Structured extraction from a public webpage using optional CSS selectors plus metadata and text extraction",
        "mimeType": "application/json",
    },
    "GET /okx/intel/crypto": {
        "accepts": {"scheme": "exact", "price": xlayer_price("50000"), "network": X_LAYER_NETWORK, "payTo": X_LAYER_PAY_TO},
        "description": "Crypto market snapshot with spot prices, 24h change, market cap, and source timestamp",
        "mimeType": "application/json",
    },
}

if os.getenv("OKX_API_KEY") and os.getenv("OKX_SECRET_KEY") and os.getenv("OKX_PASSPHRASE"):
    try:
        class OKXFacilitatorClient:
            def __init__(self) -> None:
                self.api_key = os.environ["OKX_API_KEY"]
                self.secret_key = os.environ["OKX_SECRET_KEY"]
                self.passphrase = os.environ["OKX_PASSPHRASE"]
                self.base_url = os.getenv("OKX_FACILITATOR_BASE_URL", "https://web3.okx.com").rstrip("/")
                self.client = httpx.AsyncClient(
                    timeout=45,
                    headers={
                        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                        "Accept": "application/json",
                    },
                )

            def _headers(self, method: str, path: str, body: str) -> dict[str, str]:
                ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z"
                msg = ts + method.upper() + path + body
                sign = base64.b64encode(hmac.new(self.secret_key.encode(), msg.encode(), hashlib.sha256).digest()).decode()
                return {
                    "OK-ACCESS-KEY": self.api_key,
                    "OK-ACCESS-SIGN": sign,
                    "OK-ACCESS-PASSPHRASE": self.passphrase,
                    "OK-ACCESS-TIMESTAMP": ts,
                    "Content-Type": "application/json",
                }

            @staticmethod
            def _wire(payload, requirements) -> str:
                data = {
                    "x402Version": 2,
                    "paymentPayload": payload.model_dump(by_alias=True, exclude_none=True),
                    "paymentRequirements": requirements.model_dump(by_alias=True, exclude_none=True),
                }
                return json.dumps(data, separators=(",", ":"))

            async def verify(self, payload, requirements):
                body = self._wire(payload, requirements)
                path = "/api/v6/pay/x402/verify"
                resp = await self.client.post(self.base_url + path, content=body, headers=self._headers("POST", path, body))
                data = resp.json()
                inner = data.get("data") or {}
                print(f"[okx-facilitator] verify code={data.get('code')} valid={inner.get('isValid')} reason={inner.get('invalidReason')}")
                if str(data.get("code")) not in ("0", "0.0") and data.get("code") != 0:
                    return VerifyResponse(is_valid=False, invalid_reason="facilitator_api_error", invalid_message=str(data.get("msg"))[:300])
                return VerifyResponse(
                    is_valid=bool(inner.get("isValid")),
                    invalid_reason=inner.get("invalidReason"),
                    invalid_message=inner.get("invalidMessage"),
                    payer=inner.get("payer"),
                )

            async def settle(self, payload, requirements):
                body_obj = json.loads(self._wire(payload, requirements))
                body_obj["syncSettle"] = True
                body = json.dumps(body_obj, separators=(",", ":"))
                path = "/api/v6/pay/x402/settle"
                resp = await self.client.post(self.base_url + path, content=body, headers=self._headers("POST", path, body))
                data = resp.json()
                inner = data.get("data") or {}
                print(f"[okx-facilitator] settle code={data.get('code')} success={inner.get('success')} tx={inner.get('transaction')} err={inner.get('errorReason')}")
                if str(data.get("code")) not in ("0", "0.0") and data.get("code") != 0:
                    return SettleResponse(success=False, error_reason="facilitator_api_error", error_message=str(data.get("msg"))[:300], transaction="", network=X_LAYER_NETWORK)
                return SettleResponse(
                    success=bool(inner.get("success")),
                    error_reason=inner.get("errorReason"),
                    error_message=inner.get("errorMessage"),
                    payer=inner.get("payer"),
                    transaction=inner.get("transaction") or "",
                    network=inner.get("network") or X_LAYER_NETWORK,
                    amount=inner.get("amount"),
                )

            def get_supported(self):
                from x402 import SupportedResponse
                return SupportedResponse(kinds=[{"x402Version": 2, "scheme": "exact", "network": X_LAYER_NETWORK}], extensions=[], signers={})

        xlayer_facilitator = OKXFacilitatorClient()
        xlayer_signer = True
        xlayer_resource_server = x402ResourceServer(xlayer_facilitator).register(X_LAYER_NETWORK, ExactEvmScheme())
        xlayer_payment_middleware = payment_middleware(xlayer_routes, xlayer_resource_server, sync_facilitator_on_start=True)
        X_LAYER_ENABLED = True
        print("[okx-facilitator] OKX hosted facilitator enabled for X Layer")
    except Exception as exc:
        print("X Layer OKX facilitator initialization failed:", type(exc).__name__, str(exc)[:200])
elif os.getenv("X_LAYER_FACILITATOR_PRIVATE_KEY"):
    try:
        from x402 import x402Facilitator
        from x402.mechanisms.evm.exact.register import register_exact_evm_facilitator
        from x402.mechanisms.evm.signers import FacilitatorWeb3Signer

        xlayer_signer = FacilitatorWeb3Signer(
            private_key=os.getenv("X_LAYER_FACILITATOR_PRIVATE_KEY", ""),
            rpc_url=X_LAYER_RPC_URL,
            confirmation_timeout_seconds=45,
        )
        xlayer_facilitator = x402Facilitator()
        register_exact_evm_facilitator(xlayer_facilitator, xlayer_signer, networks=X_LAYER_NETWORK)
        xlayer_resource_server = x402ResourceServer(xlayer_facilitator).register(X_LAYER_NETWORK, ExactEvmScheme())
        xlayer_payment_middleware = payment_middleware(xlayer_routes, xlayer_resource_server, sync_facilitator_on_start=True)
        X_LAYER_ENABLED = True
    except Exception as exc:
        print("X Layer x402 initialization failed:", type(exc).__name__, str(exc)[:200])

SKYFIRE_ENABLED = os.getenv("SKYFIRE_ENABLED", "true").lower() == "true"
SKYFIRE_API_KEY = os.getenv("SKYFIRE_API_KEY", "")
SKYFIRE_API_URL = os.getenv("SKYFIRE_API_URL", "https://api.skyfire.xyz").rstrip("/")
SKYFIRE_JWKS_URL = os.getenv("SKYFIRE_JWKS_URL", "https://app.skyfire.xyz/.well-known/jwks.json")
SKYFIRE_ISSUER = os.getenv("SKYFIRE_ISSUER", "https://app.skyfire.xyz")
SKYFIRE_ISSUERS = {x.strip() for x in os.getenv("SKYFIRE_ISSUERS", SKYFIRE_ISSUER + ",https://api.skyfire.xyz").split(",") if x.strip()}
SKYFIRE_AGENT_ID = os.getenv("SKYFIRE_AGENT_ID", "")
SKYFIRE_SERVICE_IDS = {x.strip() for x in os.getenv("SKYFIRE_SERVICE_IDS", "").split(",") if x.strip()}
skyfire_jwks = jwt.PyJWKClient(SKYFIRE_JWKS_URL, cache_keys=True) if SKYFIRE_ENABLED else None


def skyfire_price_for(request: Request) -> str | None:
    config = routes.get(f"{request.method} {request.url.path}")
    if not config:
        return None
    return str(config["accepts"]["price"]).lstrip("$")


async def skyfire_verify_token(token: str) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not SKYFIRE_ENABLED:
        return None, JSONResponse({"error": "skyfire_disabled"}, status_code=503)
    if not SKYFIRE_API_KEY or not SKYFIRE_AGENT_ID or not SKYFIRE_SERVICE_IDS:
        return None, JSONResponse({"error": "skyfire_not_configured"}, status_code=503)
    try:
        assert skyfire_jwks is not None
        signing_key = await asyncio.to_thread(skyfire_jwks.get_signing_key_from_jwt, token)
        header = jwt.get_unverified_header(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256"],
            options={"require": ["exp", "iat", "iss", "aud"], "verify_aud": False, "verify_iss": False},
        )
    except Exception as exc:
        return None, JSONResponse({"error": "invalid_kyapay_token", "detail": type(exc).__name__}, status_code=401)
    if payload.get("iss") not in SKYFIRE_ISSUERS:
        return None, JSONResponse({"error": "wrong_token_issuer"}, status_code=403)
    if payload.get("env") != "production":
        return None, JSONResponse({"error": "wrong_token_environment"}, status_code=403)
    typ = str(header.get("typ") or "")
    if typ not in ("pay+jwt", "kya-pay+jwt"):
        return None, JSONResponse({"error": "payment_token_required", "detail": "Only pay or kya-pay tokens are accepted for paid endpoints"}, status_code=402)
    if payload.get("cur") != "USD":
        return None, JSONResponse({"error": "wrong_token_currency"}, status_code=403)
    try:
        if Decimal(str(payload.get("val", "0"))) <= 0 or Decimal(str(payload.get("amt", "0"))) <= 0:
            return None, JSONResponse({"error": "empty_payment_token"}, status_code=402)
    except Exception:
        return None, JSONResponse({"error": "invalid_payment_amount_claims"}, status_code=401)
    if payload.get("aud") != SKYFIRE_AGENT_ID:
        return None, JSONResponse({"error": "wrong_seller_agent"}, status_code=403)
    if payload.get("ssi") not in SKYFIRE_SERVICE_IDS:
        return None, JSONResponse({"error": "wrong_seller_service"}, status_code=403)
    return {"header": header, "payload": payload}, None


async def skyfire_charge_token(token: str, amount: str) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.post(
                f"{SKYFIRE_API_URL}/api/v1/tokens/charge",
                headers={"Content-Type": "application/json", "skyfire-api-key": SKYFIRE_API_KEY},
                json={"token": token, "chargeAmount": amount},
            )
    except Exception as exc:
        return None, JSONResponse({"error": "skyfire_charge_unreachable", "detail": type(exc).__name__}, status_code=502)
    if response.status_code != 200:
        return None, JSONResponse({"error": "skyfire_charge_failed", "status": response.status_code, "detail": response.text[:500]}, status_code=402)
    try:
        return response.json(), None
    except Exception:
        return {"amountCharged": amount}, None


async def skyfire_paid_call(request: Request, call_next, token: str, amount: str):
    _, error = await skyfire_verify_token(token)
    if error is not None:
        return error
    response = await call_next(request)
    body = b""
    async for chunk in response.body_iterator:
        body += chunk
    if response.status_code >= 400:
        return Response(content=body, status_code=response.status_code, headers=dict(response.headers), media_type=response.media_type)
    charge, charge_error = await skyfire_charge_token(token, amount)
    if charge_error is not None:
        return charge_error
    headers = dict(response.headers)
    headers["x-skyfire-amount-charged"] = str(charge.get("amountCharged", amount))
    if charge.get("remainingBalance") is not None:
        headers["x-skyfire-remaining-balance"] = str(charge.get("remainingBalance"))
    return Response(content=body, status_code=response.status_code, headers=headers, media_type=response.media_type)



def okx_param_error(path: str, query) -> str | None:
    """Validate required parameters for /okx/* endpoints BEFORE any payment
    challenge is issued, so buyers are never charged for malformed requests."""
    def q(name):
        v = query.get(name)
        return v if isinstance(v, str) else ""
    if path == "/okx/intel/token":
        address = q("address")
        if not address:
            return "missing required query parameter: address"
        if len(address) < 3 or len(address) > 100:
            return "parameter address must be 3-100 characters"
    elif path == "/okx/security/domain-check":
        domain = q("domain")
        if not domain:
            return "missing required query parameter: domain"
        if len(domain) < 3 or len(domain) > 253 or "." not in domain:
            return "parameter domain must be a valid domain name (3-253 chars, containing a dot)"
    elif path == "/okx/chain/receipt/verify":
        h = q("hash")
        if not h:
            return "missing required query parameter: hash"
        if len(h) != 66 or not h.startswith("0x"):
            return "parameter hash must be a 0x-prefixed 32-byte transaction hash (66 characters)"
        try:
            int(h[2:], 16)
        except ValueError:
            return "parameter hash must be hexadecimal"
    elif path == "/okx/web/extract":
        url = q("url")
        if not url:
            return "missing required query parameter: url"
        if len(url) < 4 or len(url) > 2048:
            return "parameter url must be 4-2048 characters"
        low = url.lower()
        if not (low.startswith("http://") or low.startswith("https://")):
            host = url.split("/")[0]
            if "://" in url or "." not in host or len(host) < 4:
                return "parameter url must be an http(s) URL or a bare hostname containing a dot"
    return None


async def verify_redemption_tx(tx_hash: str, price: str) -> bool:
    """On-chain result-locker: a past USDC payment to us (within 72h, amount >= price)
    redeems a repeat call without double-charging. The chain is the database."""
    try:
        if not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash or ""):
            return False
        decoded = await chain_tx_decode(tx_hash)
        if isinstance(decoded, JSONResponse) or decoded.get('status') != 'success':
            return False
        block_hex = decoded.get('block')
        if block_hex:
            blk = await base_rpc('eth_getBlockByNumber', [hex(block_hex) if isinstance(block_hex, int) else block_hex, False])
            ts = int((blk or {}).get('timestamp', '0x0'), 16) if isinstance((blk or {}).get('timestamp'), str) else 0
            if ts and (datetime.now(timezone.utc).timestamp() - ts) > 72 * 3600:
                return False
        USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'
        need = Decimal(price.lstrip('$')) * Decimal(10**6)
        for tr in decoded.get('transfers_full') or decoded.get('transfers', []):
            if str(tr.get('token', '')).lower() == USDC and str(tr.get('to', '')).lower() == PAY_TO.lower():
                try:
                    if Decimal(tr['raw_amount']) == need:
                        return True
                except Exception:
                    pass
    except Exception as e:
        print(f"[redeem] verify error: {type(e).__name__}: {str(e)[:100]}")
    return False


@app.middleware("http")
async def payment_gate(request: Request, call_next):
    if os.getenv("X402_DISABLE_PAYWALL") == "true":
        return await call_next(request)
    if request.url.path.startswith("/okx/"):
        param_err = okx_param_error(request.url.path, request.query_params)
        if param_err:
            print(f"[okx-gate] param_reject {request.url.path}: {param_err}")
            return JSONResponse({"error": "invalid_parameters", "detail": param_err}, status_code=400)
        pay_hdr = request.headers.get("PAYMENT-SIGNATURE") or request.headers.get("payment-signature") or ""
        xpay_hdr = request.headers.get("X-PAYMENT") or request.headers.get("x-payment") or ""
        ua = request.headers.get("user-agent", "")[:120]
        print(f"[okx-gate] {request.method} {request.url.path} psig_len={len(pay_hdr)} xpay_len={len(xpay_hdr)} ua={ua}")
        if xlayer_payment_middleware is None:
            return JSONResponse({"error": "x_layer_payment_not_configured"}, status_code=503)
        response = await xlayer_payment_middleware(request, call_next)
        print(f"[okx-gate] final_status={response.status_code}")
        return response
    redemption_tx = request.headers.get("x-redemption-tx") or request.query_params.get("redemption_tx") or ""
    if redemption_tx:
        key = f"{request.method} {request.url.path}"
        cfg = routes.get(key)
        if cfg and await verify_redemption_tx(redemption_tx, cfg["accepts"]["price"]):
            global _redeem_counts
            try:
                _redeem_counts
            except NameError:
                _redeem_counts = {}
            count = _redeem_counts.get(redemption_tx, 0)
            if count >= 100:
                print(f"[redeem] CAP hit {redemption_tx[:18]}…")
            else:
                _redeem_counts[redemption_tx] = count + 1
                print(f"[redeem] FREE re-serve {key} via {redemption_tx[:18]}… n={count+1}")
                response = await call_next(request)
                response.headers["x-redemption"] = "honored"
                return response
        print(f"[redeem] REJECTED {key} via {redemption_tx[:18]}…")
    skyfire_token = request.headers.get("kyapay-token") or request.headers.get("skyfire-pay-id")
    skyfire_amount = skyfire_price_for(request)
    if skyfire_token and skyfire_amount:
        return await skyfire_paid_call(request, call_next, skyfire_token, skyfire_amount)
    return await x402_middleware(request, call_next)


def usdc_amount(price: str) -> str:
    return str(int(Decimal(price.lstrip("$")) * Decimal(1_000_000)))


@app.get("/.well-known/x402")
async def well_known_x402(request: Request) -> dict[str, Any]:
    base = str(request.base_url).rstrip("/")
    asset = os.getenv(
        "X402_USDC_ASSET",
        "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" if NETWORK == "eip155:8453" else "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    )
    resources = []
    for route, config in routes.items():
        method, path = route.split(" ", 1)
        accepts = dict(config["accepts"])
        resources.append({
            "resource": base + path,
            "method": method,
            "description": config.get("description", ""),
            "accepts": [{
                "scheme": accepts.get("scheme", "exact"),
                "network": accepts.get("network", NETWORK),
                "amount": usdc_amount(accepts["price"]),
                "asset": asset,
                "payTo": accepts.get("payTo", PAY_TO),
            }],
        })
    return {
        "x402Version": 2,
        "name": "Qodnai Security Intelligence API",
        "description": "Security scanning, wallet/contract intelligence, web extraction, and agent-market research APIs paid per call with x402 on Base.",
        "resources": resources,
    }


@app.get("/.well-known/x402list.txt", response_class=PlainTextResponse)
async def x402list_ownership() -> str:
    return "x402list-verify-LWKt0jyzSQ6IDTRFVbSKAvqkfNEAVhYZZQ2H9OmPg5U\n"


@app.get("/.well-known/x402-refund-policy")
async def x402_refund_policy() -> dict[str, Any]:
    return {
        "version": "1.0",
        "seller": {
            "name": "Qodnai",
            "domain": "x402.qodn.online",
            "payTo": PAY_TO,
            "asset": "USDC",
            "network": "eip155:8453",
        },
        "promise": {
            "non_delivery": "If a payment settles but the endpoint does not return a usable response (HTTP error, empty body, or provider failure), the payment is refundable in full.",
            "double_charge": "Retrying a request with the same payment payload never results in a second charge; facilitator replay protection applies.",
            "honest_pricing": "The price in the 402 challenge is the exact amount charged. No quote inflation.",
            "claim_window_hours": 72,
            "result_locker": "Retry any endpoint within 72h with header x-redemption-tx set to your original payment transaction hash and the call is served without a second charge (verified on-chain; exact-price match, best-effort per-receipt rate cap).",
        },
        "how_to_claim": {
            "channel": "email",
            "address": "madele00000@gmail.com",
            "include": ["payment transaction hash", "endpoint path", "approximate UTC time"],
            "resolution": "Full USDC refund to the payer address within 48 hours of a verified claim.",
        },
        "binding": "This policy is served from the same domain that serves the paid endpoints and identifies the same payTo address as the 402 challenges; the domain identity is the seller identity.",
        "updated": "2026-12-18",
    }


@app.get("/.well-known/x402-reliability")
async def x402_reliability() -> dict[str, Any]:
    return {
        "seller": "x402.qodn.online",
        "payTo": PAY_TO,
        "no_self_dealing": "We operate no self-paying monitors. Every settled payment on our endpoints comes from an external wallet we do not control.",
        "design": [
            "Idempotent upstream lookups where the upstream API supports them.",
            "Explicit 502/504 errors instead of empty bodies on upstream failure, so failures are detectable and refundable.",
            "Facilitator-verified settlement before fulfillment; no double-fulfillment on retry.",
        ],
        "refund_policy": "/.well-known/x402-refund-policy",
        "updated": "2026-12-18",
    }


@app.get("/llms.txt", response_class=PlainTextResponse)
async def llms_txt() -> str:
    lines = [
        "# Qodnai x402 Security Intelligence API",
        "",
        "Pay-per-call machine APIs for agents: security intelligence, Base chain utilities, web extraction, market/reference data, and commodity utilities.",
        "",
        "## Payment and discovery",
        "- x402 exact USDC on Base (eip155:8453); no account or API key.",
        "- Call a paid endpoint once to receive the live 402 challenge, then retry with the PAYMENT-SIGNATURE header (x402 v2).",
        "- Machine catalog: /.well-known/x402; OpenAPI contract with per-endpoint x-payment-info: /openapi.json.",
        "- Skyfire KYAPay tokens are also accepted in the kyapay-token header for paid endpoints.",
        "",
        "## Endpoint selection guide",
    ]
    for route, config in routes.items():
        method, path = route.split(" ", 1)
        price = config["accepts"]["price"]
        lines.append(f"- {method} {path} — {config.get('description', 'Paid endpoint')} Price {price}.")
    lines += [
        "",
        "## Common first calls",
        "- Base gas: GET /chain/gas",
        "- Random integer: GET /random?type=integer&min=1&max=100",
        "- Token metadata: GET /chain/token?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "- Webpage reader: GET /web/read?url=https://example.com",
        "- FX conversion: GET /fx/rate?base=USD&quote=EUR&amount=1",
        "- Stock quote: GET /stock/quote?symbol=AAPL",
        "",
        "Prefer the cheapest commodity endpoint when several look similar. Output examples and query schemas are in the 402 challenge Bazaar extension and in /openapi.json.",
    ]
    return "\n".join(lines) + "\n"


MCP_TOOLS = [
    ("base_gas", f"Current Base gas oracle with slow/standard/fast EIP-1559 fee tiers. Price {GAS_PRICE}.", {"type":"object","properties":{}}, "/chain/gas"),
    ("decode_transaction", f"Decode an EVM transaction hash: status, sender, contract, value, logs and receipt facts. Price {TX_DECODE_PRICE}.", {"type":"object","properties":{"hash":{"type":"string","description":"0x transaction hash"}},"required":["hash"]}, "/chain/tx/decode"),
    ("verify_receipt", f"Verify a payment receipt against payer, payee and amount. Price {RECEIPT_VERIFY_PRICE}.", {"type":"object","properties":{"hash":{"type":"string"},"payer":{"type":"string"},"payee":{"type":"string"},"amount":{"type":"string"}},"required":["hash","payer","payee","amount"]}, "/chain/receipt/verify"),
    ("token_metadata", f"Resolve ERC-20 token metadata on Base. Price {TOKEN_META_PRICE}.", {"type":"object","properties":{"address":{"type":"string","description":"0x token contract"}},"required":["address"]}, "/chain/token"),
    ("fx_rate", f"Convert an amount between fiat currencies using current reference rates. Price {FX_PRICE}.", {"type":"object","properties":{"base":{"type":"string","default":"USD"},"quote":{"type":"string","default":"EUR"},"amount":{"type":"number","default":1}}}, "/fx/rate"),
    ("stock_quote", f"Latest public equity quote snapshot for a ticker. Price {STOCK_PRICE}.", {"type":"object","properties":{"symbol":{"type":"string","default":"AAPL"}}}, "/stock/quote"),
    ("web_read", f"Read one public webpage as clean Markdown-like text with robots.txt permission checks. Price {WEB_READ_PRICE}.", {"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]}, "/web/read"),
    ("web_render", f"Rendered public webpage extraction through Jina Reader with clean Markdown, metadata, and honest upstream errors. Price {RENDER_PRICE}.", {"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]}, "/web/render"),
    ("web_search", f"Low-cost web search results with transparent source limits. Price {MICRO_PRICE}.", {"type":"object","properties":{"q":{"type":"string","description":"search query"}},"required":["q"]}, "/web/search"),
    ("secure_random", f"Cryptographically secure random integer, hex token or UUID. Price {MICRO_PRICE}.", {"type":"object","properties":{"type":{"type":"string","enum":["integer","hex","uuid"],"default":"integer"},"min":{"type":"number"},"max":{"type":"number"}}}, "/random"),
    ("weather", f"Current weather and short forecast for latitude/longitude. Price {MICRO_PRICE}.", {"type":"object","properties":{"latitude":{"type":"number"},"longitude":{"type":"number"}},"required":["latitude","longitude"]}, "/weather"),
    ("crypto_price", f"Low-cost crypto spot price snapshot. Price {MICRO_PRICE}.", {"type":"object","properties":{"ids":{"type":"string","default":"bitcoin"},"vs":{"type":"string","default":"usd"}}}, "/crypto/price"),
    ("domain_check", f"Fast domain security/reputation check. Price {DOMAIN_PRICE}.", {"type":"object","properties":{"domain":{"type":"string"}},"required":["domain"]}, "/security/domain-check"),
    ("scan_headers_free", "Free shallow security-header discovery scan for a URL. Free.", {"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]}, "/scan/headers/free"),
    ("scan_headers", f"Deep security headers, TLS, cookie, fingerprint and exposed-file metadata scan. Price {SCAN_PRICE}.", {"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]}, "/scan/headers"),
    ("token_intel", f"Higher-value token intelligence for a contract and chain. Price {TOKEN_INTEL_PRICE}.", {"type":"object","properties":{"address":{"type":"string"},"chain":{"type":"string","default":"base"}},"required":["address"]}, "/intel/token"),
    ("token_verdict", f"Premium composite token decision verdict combining market, bytecode, and metadata evidence. Price {TOKEN_VERDICT_PRICE}.", {"type":"object","properties":{"address":{"type":"string"},"chain":{"type":"string","default":"base"}},"required":["address"]}, "/intel/token/verdict"),
    ("x402_trust_oracle", f"x402 endpoint trust and settlement oracle using unpaid probe evidence plus Base USDC settlement history. Price {X402_ORACLE_PRICE}.", {"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]}, "/x402/oracle"),
    ("wallet_risk", f"Wallet risk and behavioral intelligence for an EVM address. Price {WALLET_PRICE}.", {"type":"object","properties":{"address":{"type":"string"}},"required":["address"]}, "/intel/wallet-risk"),
    ("github_repo_intel", f"Repository intelligence and maintenance/security signals for owner/repo. Price {GITHUB_PRICE}.", {"type":"object","properties":{"repo":{"type":"string","description":"owner/repo"}},"required":["repo"]}, "/intel/github-repo"),
]


def mcp_tool_descriptions() -> list[dict[str, Any]]:
    tools = []
    for name, description, schema, _ in MCP_TOOLS:
        schema = dict(schema)
        schema["properties"] = dict(schema.get("properties") or {})
        schema["properties"]["payment_signature"] = {"type": "string", "description": "Optional x402 v2 PAYMENT-SIGNATURE header value obtained after the first call returns the live 402 challenge. Never send a private key."}
        schema["properties"]["x_payment"] = {"type": "string", "description": "Optional legacy X-PAYMENT header value. Never send a private key."}
        tools.append({"name": name, "description": description + " Paid calls are relayed to the x402 endpoint; never send private keys to this server.", "inputSchema": schema})
    return tools


def mcp_server_card() -> dict[str, Any]:
    return {
        "serverInfo": {"name": "Qodnai x402 Security Intelligence", "version": "0.1.0"},
        "authentication": {"required": False, "schemes": []},
        "tools": mcp_tool_descriptions(),
        "resources": [],
        "prompts": [],
        "x402": {
            "paymentModel": "per-call exact USDC on Base at the upstream endpoint",
            "privateKeys": "never accepted or required by the MCP relay",
            "flow": "Call a paid tool once, receive the live 402 challenge, sign it locally, then retry with payment_signature.",
        },
    }


@app.get("/.well-known/mcp/server-card.json")
async def mcp_well_known_card() -> dict[str, Any]:
    return mcp_server_card()


@app.get("/mcp")
async def mcp_info() -> dict[str, Any]:
    return {"name": "qodnai-x402-security-intel", "version": "0.1.0", "transport": "streamable-http", "serverCard": "/.well-known/mcp/server-card.json"}


async def mcp_call_upstream(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    match = next((x for x in MCP_TOOLS if x[0] == name), None)
    if not match:
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    _, _, _, path = match
    args = dict(arguments or {})
    payment_signature = args.pop("payment_signature", None)
    x_payment = args.pop("x_payment", None)
    headers = {"accept": "application/json"}
    if payment_signature:
        headers["PAYMENT-SIGNATURE"] = str(payment_signature)
    if x_payment:
        headers["X-PAYMENT"] = str(x_payment)
    url = os.getenv("QODNAI_PUBLIC_BASE_URL", "https://x402-paid-api.vercel.app") + path
    async with httpx.AsyncClient(timeout=45, follow_redirects=True) as client:
        resp = await client.get(url, params=args, headers=headers)
    text = resp.text
    if resp.status_code == 402:
        challenge = resp.headers.get("payment-required") or resp.headers.get("x-payment-required") or ""
        return {"content": [{"type": "text", "text": "Payment required. Sign this x402 challenge locally with your own wallet; never send a private key. Retry the same tool with payment_signature set to the resulting PAYMENT-SIGNATURE header value.\n\nPayment-Required header:\n" + challenge + "\n\nResponse body:\n" + text}], "isError": False}
    try:
        parsed = resp.json()
        text = json.dumps(parsed, indent=2)
    except Exception:
        pass
    return {"content": [{"type": "text", "text": text}], "isError": resp.status_code >= 400}


@app.post("/mcp")
async def mcp_rpc(request: Request) -> Any:
    try:
        msg = await request.json()
    except Exception:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, status_code=400)
    if isinstance(msg, list):
        if not msg:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}, status_code=400)
        # Minimal sequential batch support for Streamable HTTP clients.
        responses = []
        for item in msg:
            out = await mcp_rpc_message(item)
            if out is not None:
                responses.append(out)
        return JSONResponse(responses)
    out = await mcp_rpc_message(msg)
    if out is None:
        return Response(status_code=202)
    return JSONResponse(out)


async def mcp_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    ident = msg.get("id")
    if ident is None and method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "initialize":
        params = msg.get("params") or {}
        return {"jsonrpc":"2.0","id":ident,"result":{"protocolVersion":params.get("protocolVersion") or "2025-06-18","capabilities":{"tools":{"listChanged":False}},"serverInfo":{"name":"qodnai-x402-security-intel","version":"0.1.0"}}}
    if method == "ping":
        return {"jsonrpc":"2.0","id":ident,"result":{}}
    if method == "tools/list":
        return {"jsonrpc":"2.0","id":ident,"result":{"tools":mcp_tool_descriptions()}}
    if method == "resources/list":
        return {"jsonrpc":"2.0","id":ident,"result":{"resources":[]}}
    if method == "prompts/list":
        return {"jsonrpc":"2.0","id":ident,"result":{"prompts":[]}}
    if method == "tools/call":
        params = msg.get("params") or {}
        result = await mcp_call_upstream(params.get("name",""), params.get("arguments") or {})
        return {"jsonrpc":"2.0","id":ident,"result":result}
    return {"jsonrpc":"2.0","id":ident,"error":{"code":-32601,"message":"Method not found"}}


@app.get("/")
async def root() -> dict[str, Any]:
    return {
        "service": "qodnai-x402-security-intel",
        "version": "0.1.0",
        "payment_protocol": "x402",
        "network": NETWORK,
        "payTo": PAY_TO,
        "endpoints": {
            "/scan/headers": {"price": SCAN_PRICE, "query": "url=https://example.com"},
            "/scan/domain": {"price": DOMAIN_PRICE, "query": "url=https://example.com"},
            "/scan/url-reputation": {"price": REPUTATION_PRICE, "query": "url=https://example.com"},
            "/scan/contract": {"price": CONTRACT_PRICE, "query": "address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
            "/scan/headers/free": {"price": "free shallow discovery scan", "query": "url=https://example.com"},
            "/weather": {"price": MICRO_PRICE, "query": "latitude=30.0444&longitude=31.2357"},
            "/crypto/price": {"price": MICRO_PRICE, "query": "ids=bitcoin&vs=usd"},
            "/random": {"price": MICRO_PRICE, "query": "type=integer&min=1&max=100"},
            "/time": {"price": MICRO_PRICE},
            "/uuid": {"price": UUID_PRICE},
            "/webpage/markdown": {"price": MICRO_PRICE, "query": "url=https://example.com"},
            "/web/search": {"price": MICRO_PRICE, "query": "q=x402 protocol"},
            "/chain/gas": {"price": GAS_PRICE},
            "/chain/tx/decode": {"price": TX_DECODE_PRICE, "query": "hash=0x..."},
            "/chain/receipt/verify": {"price": RECEIPT_VERIFY_PRICE, "query": "hash=0x...&payer=0x...&payee=0x...&amount=0.01"},
            "/chain/token": {"price": TOKEN_META_PRICE, "query": "address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
            "/fx/rate": {"price": FX_PRICE, "query": "base=USD&quote=EUR&amount=1"},
            "/security/domain-check": {"price": DOMAIN_PRICE, "query": "domain=example.com"},
            "/web/read": {"price": WEB_READ_PRICE, "query": "url=https://example.com"},
            "/stock/quote": {"price": STOCK_PRICE, "query": "symbol=AAPL"},
            "/web/extract": {"price": EXTRACT_PRICE, "query": "url=https://example.com&selector=h1"},
            "/web/render": {"price": RENDER_PRICE, "query": "url=https://example.com"},
            "/intel/wallet-risk": {"price": WALLET_PRICE, "query": "address=0x..."},
            "/scan/contract/deep": {"price": DEEP_CONTRACT_PRICE, "query": "address=0x..."},
            "/intel/token": {"price": TOKEN_INTEL_PRICE, "query": "address=0x...&chain=base"},
            "/intel/token/verdict": {"price": TOKEN_VERDICT_PRICE, "query": "address=0x...&chain=base"},
            "/x402/oracle": {"price": X402_ORACLE_PRICE, "query": "url=https://x402.qodn.online/weather"},
            "/intel/crypto": {"price": CRYPTO_PRICE, "query": "ids=bitcoin,ethereum&vs=usd"},
            "/intel/github-repo": {"price": GITHUB_PRICE, "query": "repo=vercel/next.js"},
            "/intel/webpage": {"price": WEBPAGE_PRICE, "query": "url=https://example.com"},
            "/text/summarize": {"price": SUMMARIZE_PRICE, "method": "POST"},
            "/code/review-lite": {"price": CODE_REVIEW_PRICE, "method": "POST"},
            "/intel/agent-markets": {"price": INTEL_PRICE},
            "/intel/dead-platforms": {"price": BLACKLIST_PRICE},
            "/agents/security-audit": {"price": AGENT_SECURITY_AUDIT_PRICE, "method": "POST"},
            "/agents/market-research": {"price": AGENT_MARKET_RESEARCH_PRICE, "method": "POST"},
            "/agents/data-extraction": {"price": AGENT_DATA_EXTRACTION_PRICE, "method": "POST"},
            "/agents/automation-script": {"price": AGENT_AUTOMATION_SCRIPT_PRICE, "method": "POST"},
        },
    }


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "network": NETWORK, "facilitator": FACILITATOR_URL, "time": datetime.now(timezone.utc).isoformat()}


def _is_public_hostname(hostname: str) -> tuple[bool, str | None]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, "hostname does not resolve"
    ips = {info[4][0] for info in infos}
    if not ips:
        return False, "hostname does not resolve"
    for raw in ips:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return False, "unparseable resolved address"
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False, f"blocked non-public resolved address {raw}"
    return True, None


def validate_target(raw_url: str) -> tuple[str | None, str | None]:
    raw_url = raw_url.strip()
    if len(raw_url) > 2048:
        return None, "url too long"
    parsed = urlparse(raw_url if "://" in raw_url else "https://" + raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None, "only http/https URLs with a hostname are supported"
    if parsed.username or parsed.password:
        return None, "credentials in URLs are not accepted"
    ok, err = _is_public_hostname(parsed.hostname)
    if not ok:
        return None, err
    return parsed.geturl(), None


async def read_capped(resp: httpx.Response, limit: int = 4096) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in resp.aiter_bytes():
        chunks.append(chunk)
        total += len(chunk)
        if total >= limit:
            break
    return b"".join(chunks)[:limit]


async def fetch_limited(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    try:
        async with client.stream("GET", url) as resp:
            body = await read_capped(resp)
            return {
                "url": str(resp.url),
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body_prefix": body[:2048],
                "elapsed_ms": int(resp.elapsed.total_seconds() * 1000) if resp.elapsed else None,
            }
    except Exception as exc:
        return {"url": url, "error": type(exc).__name__ + ": " + str(exc)[:180]}


def tls_metadata(url: str) -> dict[str, Any]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {"scheme": "http", "tls": None, "warning": "plaintext HTTP"}
    host = parsed.hostname or ""
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                return {
                    "scheme": "https",
                    "tls_version": ssock.version(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                    "certificate": {
                        "subject": cert.get("subject"),
                        "issuer": cert.get("issuer"),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "serial_number": cert.get("serialNumber"),
                        "subject_alt_names": cert.get("subjectAltName", [])[:20],
                    },
                }
    except Exception as exc:
        return {"scheme": "https", "error": type(exc).__name__ + ": " + str(exc)[:180]}


def header_analysis(headers: dict[str, str]) -> tuple[list[dict[str, Any]], int]:
    normalized = {k.lower(): v for k, v in headers.items()}
    checks = [
        ("strict-transport-security", "HSTS", lambda v: bool(v and "max-age" in v.lower()), "prevents protocol downgrade and cookie leakage"),
        ("content-security-policy", "CSP", lambda v: bool(v), "limits XSS impact and unauthorized resource loading"),
        ("x-content-type-options", "MIME sniffing protection", lambda v: v.lower().strip() == "nosniff", "prevents MIME confusion attacks"),
        ("x-frame-options", "Clickjacking protection", lambda v: v.lower() in {"deny", "sameorigin"}, "controls whether the page can be framed"),
        ("referrer-policy", "Referrer policy", lambda v: bool(v), "limits sensitive URL leakage to third parties"),
        ("permissions-policy", "Permissions policy", lambda v: bool(v), "restricts browser feature access"),
        ("cross-origin-opener-policy", "COOP", lambda v: bool(v), "isolates browsing context"),
        ("cross-origin-resource-policy", "CORP", lambda v: bool(v), "reduces cross-origin resource inclusion risk"),
    ]
    rows: list[dict[str, Any]] = []
    passed = 0
    for key, name, validator, why in checks:
        value = normalized.get(key)
        ok = bool(validator(value or "")) if value is not None else False
        passed += int(ok)
        rows.append({"check": name, "header": key, "present": value is not None, "pass": ok, "value": value, "why": why})
    csp = normalized.get("content-security-policy", "")
    if "frame-ancestors" in csp.lower():
        for row in rows:
            if row["header"] == "x-frame-options" and not row["pass"]:
                row["pass"] = True
                row["value"] = (row["value"] or "") + " (frame-ancestors present in CSP)"
    score = round(100 * sum(1 for r in rows if r["pass"]) / len(rows))
    return rows, score


def cookie_analysis(headers: dict[str, str]) -> list[dict[str, Any]]:
    values = []
    for k, v in headers.items():
        if k.lower() == "set-cookie":
            values.append(v)
    out = []
    for cookie in values[:20]:
        first = cookie.split(";", 1)[0]
        name = first.split("=", 1)[0].strip()[:80]
        low = cookie.lower()
        out.append({
            "name": name,
            "secure": "secure" in low,
            "httponly": "httponly" in low,
            "samesite": "samesite=lax" in low or "samesite=strict" in low or "samesite=none" in low,
        })
    return out


def fingerprint(headers: dict[str, str], body_prefix: bytes) -> dict[str, Any]:
    lower = {k.lower(): v for k, v in headers.items()}
    powered = lower.get("x-powered-by")
    server = lower.get("server")
    generator = None
    try:
        text = body_prefix.decode("utf-8", errors="ignore")[:2048]
        marker = 'name="generator" content="'
        if marker in text.lower():
            idx = text.lower().index(marker) + len(marker)
            generator = text[idx:idx + 120].split('"', 1)[0]
    except Exception:
        pass
    return {
        "server": server,
        "x_powered_by": powered,
        "generator_meta": generator,
        "cdn_or_proxy_headers": {k: v for k, v in lower.items() if k.startswith(("cf-", "x-vercel", "x-fastly", "x-cloud-", "x-amz"))},
    }


async def exposed_file_checks(client: httpx.AsyncClient, base_url: str) -> list[dict[str, Any]]:
    candidates = [
        ("/.env", "environment file"),
        ("/.git/config", "git repository config"),
        ("/.git/HEAD", "git repository metadata"),
        ("/composer.json", "PHP dependency manifest"),
        ("/package.json", "Node dependency manifest"),
    ]
    async def probe(path: str, label: str) -> dict[str, Any]:
        url = urljoin(base_url, path)
        row: dict[str, Any] = {"path": path, "kind": label, "checked_url": url, "exposed": False}
        try:
            async with client.stream("GET", url) as resp:
                data = await read_capped(resp)
                prefix = data[:1024]
                row.update({"status": resp.status_code, "content_type": resp.headers.get("content-type"), "bytes_observed": len(data)})
                text = prefix.decode("utf-8", errors="ignore").lower()
                if resp.status_code == 200 and len(prefix) > 0:
                    if path == "/.env" and ("=" in text and not text.lstrip().startswith("<")):
                        row["exposed"] = True
                    elif path.startswith("/.git") and ("[core]" in text or "ref:" in text):
                        row["exposed"] = True
                    elif path.endswith(".json") and text.lstrip().startswith("{"):
                        row["exposed"] = True
                    row["evidence"] = "status and format fingerprint only; file contents are never returned"
        except Exception as exc:
            row["error"] = type(exc).__name__ + ": " + str(exc)[:120]
        return row
    return list(await asyncio.gather(*(probe(path, label) for path, label in candidates)))


@app.get("/scan/headers")
async def scan_headers(url: str = Query(..., min_length=4, max_length=2048)):
    target, error = validate_target(url)
    if error or not target:
        return JSONResponse({"error": error or "invalid target"}, status_code=400)
    started = time.time()
    timeout = httpx.Timeout(10.0, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": "QodnaiSecurityScanner/0.1"}) as client:
        main, exposed = await asyncio.gather(fetch_limited(client, target), exposed_file_checks(client, target))
    if "error" in main:
        return JSONResponse({"target": target, "error": main["error"], "scan_time_ms": int((time.time() - started) * 1000)}, status_code=502)
    headers = main.get("headers", {})
    rows, score = header_analysis(headers)
    findings = []
    for row in exposed:
        if row.get("exposed"):
            findings.append({"severity": "high", "kind": row["kind"], "path": row["path"], "detail": row["evidence"]})
    for row in rows:
        if not row["pass"]:
            findings.append({"severity": "medium" if row["header"] in {"strict-transport-security", "content-security-policy"} else "low", "kind": "missing_or_weak_security_header", "header": row["header"], "detail": row["why"]})
    result = {
        "target": target,
        "final_url": main.get("url"),
        "status": main.get("status"),
        "elapsed_ms": main.get("elapsed_ms"),
        "score": score,
        "security_headers": rows,
        "cookies": cookie_analysis(headers),
        "fingerprint": fingerprint(headers, main.get("body_prefix", b"")),
        "tls": await asyncio.to_thread(tls_metadata, target),
        "exposed_file_checks": exposed,
        "findings": findings,
        "methodology_notes": [
            "Only public IP addresses are scanned; localhost/private/link-local targets are refused.",
            "Sensitive file contents are never returned; exposure decisions use status and format fingerprints only.",
            "This is a passive/low-request configuration review, not a vulnerability exploit or authenticated audit.",
        ],
        "scan_time_ms": int((time.time() - started) * 1000),
    }
    return result


def dns_records(hostname: str) -> dict[str, Any]:
    out: dict[str, Any] = {"a": [], "aaaa": [], "mx": [], "ns": [], "txt_count": 0, "txt_preview": []}
    try:
        import dns.resolver
        for rtype, key in [("A", "a"), ("AAAA", "aaaa"), ("MX", "mx"), ("NS", "ns"), ("TXT", "txt_preview")]:
            try:
                answers = dns.resolver.resolve(hostname, rtype, lifetime=5)
                vals = [str(x).rstrip(".") for x in answers[:20]]
                if rtype == "TXT":
                    out["txt_count"] = len(list(answers))
                    vals = [v[:160] for v in vals[:5]]
                out[key] = vals
            except Exception:
                pass
    except Exception as exc:
        out["resolver_error"] = type(exc).__name__
    return out


async def redirect_chain(client: httpx.AsyncClient, target: str, max_hops: int = 5) -> tuple[list[dict[str, Any]], httpx.Response | None]:
    chain: list[dict[str, Any]] = []
    url = target
    final = None
    for _ in range(max_hops):
        try:
            resp = await client.get(url, follow_redirects=False)
        except Exception as exc:
            chain.append({"url": url, "error": type(exc).__name__ + ": " + str(exc)[:120]})
            return chain, None
        chain.append({"url": url, "status": resp.status_code, "location": resp.headers.get("location")})
        if resp.is_redirect and resp.headers.get("location"):
            url = urljoin(url, resp.headers["location"])
            continue
        final = resp
        break
    return chain, final


async def shallow_scan(target: str) -> dict[str, Any]:
    timeout = httpx.Timeout(8.0, connect=4.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": "QodnaiSecurityScanner/0.2"}) as client:
        main = await fetch_limited(client, target)
    if "error" in main:
        return {"target": target, "error": main["error"]}
    rows, score = header_analysis(main.get("headers", {}))
    return {"target": target, "final_url": main.get("url"), "status": main.get("status"), "score": score, "security_headers": rows, "note": "free shallow scan; paid scan adds TLS, cookies, fingerprinting, and exposed-file checks"}

def robots_allowed(url:str,user_agent='QodnaiWebBot/0.1'):
 import urllib.robotparser
 p=urlparse(url); robots=f'{p.scheme}://{p.netloc}/robots.txt'
 try:
  rp=urllib.robotparser.RobotFileParser(); rp.set_url(robots); rp.read()
  return rp.can_fetch(user_agent,url),robots
 except Exception: return True,robots

def html_to_markdown(html:str):
 import re
 html=re.sub(r'<(script|style|noscript)[^>]*>.*?</\1>',' ',html,flags=re.I|re.S)
 html=re.sub(r'<h([1-6])[^>]*>(.*?)</h\1>',lambda m:'\n'+'#'*int(m.group(1))+' '+re.sub('<[^>]+>','',m.group(2))+'\n',html,flags=re.I|re.S)
 html=re.sub(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',lambda m:'['+re.sub('<[^>]+>','',m.group(2)).strip()+']('+m.group(1)+')',html,flags=re.I|re.S)
 html=re.sub(r'<(p|br|li|div|section|article)[^>]*>','\n',html,flags=re.I)
 text=re.sub(r'<[^>]+>',' ',html); text=re.sub(r'[ \t]+',' ',text); text=re.sub(r'\n\s*\n+','\n\n',text)
 return text.strip()[:20000]

@app.get('/time')
async def time_endpoint(timezone_name:str=Query('UTC',alias='timezone')):
 from zoneinfo import ZoneInfo,ZoneInfoNotFoundError
 now=datetime.now(timezone.utc)
 try:
  tz=ZoneInfo(timezone_name)
 except (ZoneInfoNotFoundError,ValueError):
  return JSONResponse({'error':'timezone must be a valid IANA timezone name such as UTC or Africa/Cairo'},status_code=400)
 local=now.astimezone(tz)
 return {'utc':now.isoformat(),'local':local.isoformat(),'unix':int(now.timestamp()),'timezone':timezone_name,'source':'server clock','accuracy_note':'application server clock; not an authenticated NTP attestation'}

@app.get('/uuid')
async def uuid_endpoint(uppercase:str='false'):
 import uuid
 value=str(uuid.uuid4())
 if uppercase.lower() in ('1','true','yes'):
  value=value.upper()
 return {'uuid':value,'version':4,'uppercase':uppercase.lower() in ('1','true','yes'),'source':'operating-system cryptographic randomness'}

@app.get('/random')
async def random_endpoint(type:str=Query('integer'),min:int=1,max:int=100,bytes:int=Query(16,ge=1,le=64)):
 import secrets,uuid
 t=type.lower()
 if t=='integer':
  if min>max or max-min>10**12: return JSONResponse({'error':'invalid integer range'},status_code=400)
  return {'type':'integer','value':secrets.randbelow(max-min+1)+min,'min':min,'max':max,'source':'secrets.randbelow','generated_at':datetime.now(timezone.utc).isoformat()}
 if t=='hex': return {'type':'hex','value':secrets.token_hex(bytes),'bytes':bytes,'source':'secrets.token_hex','generated_at':datetime.now(timezone.utc).isoformat()}
 if t=='uuid': return {'type':'uuid','value':str(uuid.uuid4()),'source':'uuid4','generated_at':datetime.now(timezone.utc).isoformat()}
 return JSONResponse({'error':'type must be integer, hex, or uuid'},status_code=400)

@app.get('/weather')
async def weather(latitude:str,longitude:str):
 try: lat=float(latitude); lon=float(longitude)
 except Exception: return JSONResponse({'error':'latitude/longitude must be numeric'},status_code=400)
 if not(-90<=lat<=90 and -180<=lon<=180): return JSONResponse({'error':'coordinates out of range'},status_code=400)
 params={'latitude':lat,'longitude':lon,'current':'temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,weather_code,wind_speed_10m','hourly':'temperature_2m,precipitation_probability','forecast_hours':12,'timezone':'auto'}
 try:
  async with httpx.AsyncClient(timeout=8) as c: r=await c.get('https://api.open-meteo.com/v1/forecast',params=params); data=r.json()
  if not data.get('error'):
   return {'latitude':lat,'longitude':lon,'source':'Open-Meteo public no-key API','current':data.get('current'),'hourly':data.get('hourly'),'units':data.get('current_units'),'retrieved_at':datetime.now(timezone.utc).isoformat()}
 except Exception: data={'error':True}
 try:
  async with httpx.AsyncClient(timeout=12,headers={'User-Agent':'curl/8'}) as c: wr=await c.get(f'https://wttr.in/{lat},{lon}?format=j1'); wd=wr.json()
  cur=(wd.get('current_condition') or [{}])[0]
  return {'latitude':lat,'longitude':lon,'source':'wttr.in fallback because Open-Meteo unavailable/rate-limited','current':{'temperature_c':cur.get('temp_C'),'feels_like_c':cur.get('FeelsLikeC'),'humidity_percent':cur.get('humidity'),'weather_description':(cur.get('weatherDesc') or [{}])[0].get('value'),'wind_kmph':cur.get('windspeedKmph')},'nearest_area':(wd.get('nearest_area') or [None])[0],'retrieved_at':datetime.now(timezone.utc).isoformat()}
 except Exception as e: return JSONResponse({'error':'weather providers unavailable','detail':type(e).__name__+': '+str(e)[:100]},status_code=502)

@app.get('/crypto/price')
async def crypto_price(ids:str='bitcoin',vs:str='usd'):
 return await intel_crypto(ids,vs)

async def base_rpc(method: str, params: list[Any]) -> Any:
    payload={"jsonrpc":"2.0","id":1,"method":method,"params":params}
    async with httpx.AsyncClient(timeout=8) as c:
        r=await c.post('https://base-rpc.publicnode.com',json=payload)
    data=r.json()
    if 'error' in data: raise ValueError(str(data['error'])[:160])
    return data.get('result')

def hexint(v: str | None) -> int:
    return int(v or '0x0',16)

def abi_string(hexdata: str) -> str | None:
    try:
        b=bytes.fromhex(hexdata[2:] if hexdata.startswith('0x') else hexdata)
        if len(b)>=64:
            off=int.from_bytes(b[:32],'big')
            if off+32<=len(b):
                ln=int.from_bytes(b[off:off+32],'big')
                return b[off+32:off+32+ln].decode('utf-8','replace').strip('\x00')
        return b[:32].rstrip(b'\x00').decode('utf-8','replace') or None
    except Exception: return None

@app.get('/chain/gas')
async def chain_gas(units:str='both'):
    try:
        gp=await base_rpc('eth_gasPrice',[]); mp=await base_rpc('eth_maxPriorityFeePerGas',[])
        gas_wei=hexint(gp); priority_wei=hexint(mp)
        out={'chain':'base','rpc':'base-rpc.publicnode.com','retrieved_at':datetime.now(timezone.utc).isoformat()}
        if units not in ('wei','gwei','both'):
            return JSONResponse({'error':'units must be wei, gwei, or both'},status_code=400)
        if units in ('wei','both'):
            out.update({'gas_price_wei':gas_wei,'priority_fee_wei':priority_wei})
        if units in ('gwei','both'):
            out.update({'gas_price_gwei':gas_wei/1e9,'priority_fee_gwei':priority_wei/1e9})
        out['units']=units
        return out
    except Exception as e: return JSONResponse({'error':'gas RPC unavailable','detail':str(e)[:160]},status_code=502)

@app.get('/chain/tx/decode')
async def chain_tx_decode(hash:str=Query(...,min_length=66,max_length=66)):
    try:
        tx=await base_rpc('eth_getTransactionByHash',[hash]); rcpt=await base_rpc('eth_getTransactionReceipt',[hash])
        if not tx: return JSONResponse({'error':'transaction not found'},status_code=404)
        transfers=[]; transfer_topic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
        for log in (rcpt or {}).get('logs',[]):
            topics=log.get('topics') or []
            # Only well-formed fungible ERC-20 Transfer events: exactly 3 topics.
            # NFT (ERC-721) transfers carry 4 topics, unrelated events differ in
            # topics[0], and malformed/empty-topic logs are skipped entirely.
            if len(topics)!=3 or topics[0]!=transfer_topic:
                continue
            _data=log.get('data') or '0x0'
            _amt=int(_data,16) if len(_data)>2 else 0
            transfers.append({'token':log.get('address'),'from':'0x'+topics[1][-40:],'to':'0x'+topics[2][-40:],'raw_amount':str(_amt)})
        try:
            from x402.extensions.builder_code.cbor import parse_builder_code_suffix_from_calldata
            bc=parse_builder_code_suffix_from_calldata(tx.get('input',''))
            attribution={k:v for k,v in {'app':getattr(bc,'a',None),'facilitator':getattr(bc,'w',None),'services':getattr(bc,'s',None)}.items() if v} if bc else None
        except Exception: attribution=None
        return {'hash':hash,'chain':'base','status':'success' if (rcpt or {}).get('status')=='0x1' else 'failed_or_pending','block':hexint((rcpt or {}).get('blockNumber')),'from':tx.get('from'),'to':tx.get('to'),'value_wei':hexint(tx.get('value')),'input_selector':(tx.get('input') or '')[:10],'transfers':transfers[:30],'transfers_full':transfers,'builder_attribution':attribution,'source':'public Base RPC'}
    except Exception as e: return JSONResponse({'error':'transaction decode failed','detail':str(e)[:160]},status_code=502)

@app.get('/chain/receipt/verify')
async def chain_receipt_verify(hash:str=Query(...,min_length=66,max_length=66),payer:str='',payee:str='',amount:str=''):
    decoded=await chain_tx_decode(hash)
    if isinstance(decoded,JSONResponse):
        # Delivery guarantee: a receipt lookup is a paid service, so even a negative
        # outcome must be delivered as a well-formed verdict, not an HTTP error.
        import json as _json
        try: detail=_json.loads(decoded.body.decode()).get('error','lookup failed')
        except Exception: detail='receipt lookup failed'
        return {'hash':hash,'valid':False,'verified':False,'reason':detail,'transfers_checked':0,'results':[],'note':'verdict delivered for lookup outcome; valid=false means no matching payment receipt was confirmed on-chain'}
    USDC='0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'
    if decoded.get('status')!='success':
        return {'hash':hash,'valid':False,'verified':False,'reason':'transaction is not in a successful state on-chain','transfers_checked':0,'results':[],'note':'receipt verdicts require a confirmed successful transaction'}
    checks=[]; matches=[]
    for t in decoded.get('transfers_full') or decoded.get('transfers',[]):
        ok=True; detail={}
        # USDC-contract restriction is unconditional: a transfer from any other
        # token contract can never satisfy a Base USDC receipt verdict,
        # regardless of which optional criteria were supplied.
        if str(t.get('token','')).lower()!=USDC:
            detail['token_contract']='not USDC'; ok=False
            if amount:
                # Units of a different token are never USDC units: the amount
                # criterion itself fails, not just the overall transfer match.
                detail['amount']=False
        if payer: detail['payer']=t['from'].lower()==payer.lower(); ok &= detail['payer']
        if payee: detail['payee']=t['to'].lower()==payee.lower(); ok &= detail['payee']
        if amount and 'amount' not in detail:
            # Exact 6-decimal-unit comparison: raw_amount is the integer unit
            # count on-chain; Decimal arithmetic avoids float truncation.
            try: detail['amount']=Decimal(t['raw_amount'])==Decimal(amount)*(10**6); ok &= detail['amount']
            except Exception: detail['amount']=False; ok=False
        checks.append({'transfer':t,'checks':detail,'matches':ok}); matches.append(ok)
    verdict=any(matches)
    return {'hash':hash,'valid':verdict,'verified':verdict,'transfers_checked':len(checks),'results':checks,'note':'verdicts are for Base USDC receipts only (contract 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, 6 decimals): only USDC-contract transfers in a successful transaction can ever match, and valid=true means at least one matches every supplied criterion'}

@app.get('/chain/token')
async def chain_token(address:str=Query(...,min_length=42,max_length=42)):
    try:
        code=await base_rpc('eth_getCode',[address,'latest'])
        if code in ('0x','0x0'): return JSONResponse({'error':'address is not a contract on Base'},status_code=404)
        async def call(sig):
            return await base_rpc('eth_call',[{'to':address,'data':sig},'latest'])
        name=abi_string(await call('0x06fdde03')); symbol=abi_string(await call('0x95d89b41')); decimals=hexint(await call('0x313ce567')); supply=hexint(await call('0x18160ddd'))
        return {'chain':'base','address':address,'is_contract':True,'name':name,'symbol':symbol,'decimals':decimals,'total_supply_raw':str(supply),'source':'public Base RPC eth_call','retrieved_at':datetime.now(timezone.utc).isoformat()}
    except Exception as e: return JSONResponse({'error':'token metadata unavailable','detail':str(e)[:160]},status_code=502)

@app.get('/fx/rate')
async def fx_rate(base:str='USD',quote:str='EUR',amount:str='1'):
    try:
        amt=Decimal(amount); b=base.upper(); q=quote.upper()
        if not re.fullmatch(r'[A-Z]{3}',b) or not re.fullmatch(r'[A-Z]{3}',q): return JSONResponse({'error':'base/quote must be 3-letter currency codes'},status_code=400)
        async with httpx.AsyncClient(timeout=8,follow_redirects=True) as c: r=await c.get(f'https://api.frankfurter.app/latest?from={b}&to={q}')
        data=r.json(); rate=(data.get('rates') or {}).get(q)
        if rate is None: return JSONResponse({'error':'unsupported or unavailable currency pair','provider_response':data},status_code=400)
        return {'base':b,'quote':q,'amount':str(amt),'rate':rate,'converted':str(amt*Decimal(str(rate))),'date':data.get('date'),'source':'Frankfurter public API'}
    except Exception as e: return JSONResponse({'error':'fx provider unavailable','detail':type(e).__name__+': '+str(e)[:100]},status_code=502)

@app.get('/security/domain-check')
async def security_domain_check(domain:str=Query(...,min_length=3,max_length=253)):
    d=domain.strip().lower().strip('.')
    if not re.fullmatch(r'[a-z0-9.-]+',d) or '..' in d: return JSONResponse({'error':'domain must be a plain hostname'},status_code=400)
    brands=['paypal','coinbase','binance','metamask','google','amazon','microsoft','apple','openai','vercel','base']
    hits=[b for b in brands if b in d and not d.endswith(b+'.com')]
    score=min(100,20*len(hits)+(15 if any(x in d for x in ['login','verify','secure','wallet','support','airdrop']) else 0)+(10 if d.count('-')>=2 else 0)+(10 if len(d)>35 else 0))
    try: ips=sorted({x[4][0] for x in socket.getaddrinfo(d,None,type=socket.SOCK_STREAM)})[:10]; resolves=True
    except Exception: ips=[]; resolves=False; score+=10
    return {'domain':d,'risk_score':min(score,100),'resolves':resolves,'ips':ips,'signals':{'brand_like_terms':hits,'hyphen_count':d.count('-'),'length':len(d)},'limitations':'fast heuristic check only; not a blocklist lookup or proof of phishing','retrieved_at':datetime.now(timezone.utc).isoformat()}

@app.get('/web/read')
async def web_read(url:str=Query(...,min_length=4,max_length=2048)):
    return await webpage_markdown(url)

@app.get('/stock/quote')
async def stock_quote(symbol:str=Query(...,min_length=1,max_length=12)):
    sym=re.sub(r'[^A-Za-z0-9.-]','',symbol).upper()
    if not sym: return JSONResponse({'error':'invalid symbol'},status_code=400)
    try:
        async with httpx.AsyncClient(timeout=8,headers={'User-Agent':'Mozilla/5.0'}) as c: r=await c.get(f'https://query1.finance.yahoo.com/v8/finance/chart/{sym}',params={'interval':'1d','range':'1d'})
        result=(r.json().get('chart',{}).get('result') or [None])[0]
        meta=(result or {}).get('meta') or {}
        if not meta.get('regularMarketPrice'): return JSONResponse({'error':'quote unavailable for symbol'},status_code=404)
        return {'symbol':sym,'currency':meta.get('currency'),'exchange':meta.get('fullExchangeName') or meta.get('exchangeName'),'price':meta.get('regularMarketPrice'),'previous_close':meta.get('chartPreviousClose'),'market_time':meta.get('regularMarketTime'),'timezone':meta.get('exchangeTimezoneName'),'source':'Yahoo Finance public chart API','limitations':'delayed/public quote data; not investment advice'}
    except Exception as e: return JSONResponse({'error':'stock quote provider unavailable','detail':type(e).__name__+': '+str(e)[:100]},status_code=502)

@app.get('/webpage/markdown')
async def webpage_markdown(url:str=Query(...,min_length=4,max_length=2048)):
 target,error=validate_target(url)
 if error or not target: return JSONResponse({'error':error or 'invalid target'},status_code=400)
 allowed,robots=robots_allowed(target)
 if not allowed: return JSONResponse({'error':'robots.txt disallows automated fetching of this URL','robots_url':robots},status_code=403)
 async with httpx.AsyncClient(timeout=12,follow_redirects=True,headers={'User-Agent':'QodnaiWebBot/0.1 (+https://x402-paid-api.vercel.app)'}) as c:
  try: r=await c.get(target); raw=(await r.aread())[:500000]
  except Exception as e: return JSONResponse({'error':'webpage fetch failed','detail':type(e).__name__+': '+str(e)[:120]},status_code=502)
 html=raw.decode(r.encoding or 'utf-8',errors='ignore')
 return {'url':target,'final_url':str(r.url),'status':r.status_code,'markdown':html_to_markdown(html),'source':'direct origin fetch; converted locally','robots_url':robots,'retrieved_at':datetime.now(timezone.utc).isoformat()}

@app.get('/web/search')
async def web_search_endpoint(q:str=Query(...,min_length=2,max_length=300)):
 from urllib.parse import quote_plus
 u='https://r.jina.ai/http://duckduckgo.com/?q='+quote_plus(q)
 try:
  async with httpx.AsyncClient(timeout=18,headers={'User-Agent':'QodnaiSearch/0.1'}) as c: r=await c.get(u); txt=r.text[:50000]
 except Exception as e: return JSONResponse({'error':'search rendering unavailable','detail':type(e).__name__+': '+str(e)[:100]},status_code=502)
 results=[]
 seen=set()
 for m in re.finditer(r'\[([^\]]{8,240})\]\((https?://[^)\s]+)\)',txt):
  title,url=m.group(1).replace('###','').strip(),m.group(2)
  if 'duckduckgo.com' in url or 'external-content.duckduckgo.com' in url or title.lower().startswith(('image','search domain')) or url in seen: continue
  seen.add(url); results.append({'title':title,'url':url.strip()})
  if len(results)>=10: break
 return {'query':q,'results':results,'result_count':len(results),'source':'DuckDuckGo rendered through public Jina Reader','limitations':'low-cost best-effort search; ranking/completeness differ from direct browser search; no personalized or logged-in results','retrieved_at':datetime.now(timezone.utc).isoformat()}

@app.get('/web/extract')
async def web_extract(url:str=Query(...,min_length=4,max_length=2048),selector:str=Query('',max_length=180)):
 target,error=validate_target(url)
 if error or not target: return JSONResponse({'error':error or 'invalid target'},status_code=400)
 allowed,robots=robots_allowed(target)
 if not allowed: return JSONResponse({'error':'robots.txt disallows automated fetching of this URL','robots_url':robots},status_code=403)
 try:
  async with httpx.AsyncClient(timeout=12,follow_redirects=True,headers={'User-Agent':'QodnaiWebBot/0.1'}) as c: r=await c.get(target); raw=(await r.aread())[:500000]
 except Exception as e: return JSONResponse({'error':'webpage fetch failed','detail':type(e).__name__+': '+str(e)[:120]},status_code=502)
 html=raw.decode(r.encoding or 'utf-8',errors='ignore')
 snap=html_text_snapshot(html); matches=[]
 if selector:
  try:
   from bs4 import BeautifulSoup
   soup=BeautifulSoup(html,'html.parser')
   matches=[{'text':x.get_text(' ',strip=True)[:500],'html':str(x)[:800]} for x in soup.select(selector)[:25]]
  except Exception as e: return JSONResponse({'error':'selector extraction failed','detail':type(e).__name__+': '+str(e)[:120]},status_code=400)
 return {'url':target,'final_url':str(r.url),'status':r.status_code,'metadata':{k:snap.get(k) for k in ['title','meta_description','text_chars','word_count','link_count','external_link_count']},'selector':selector or None,'matches':matches,'robots_url':robots,'source':'direct origin fetch; extraction local','retrieved_at':datetime.now(timezone.utc).isoformat()}



def parse_jina_reader_output(body: str) -> dict[str, Any]:
    title = final_url = published_time = None
    warnings = []
    lines = body.splitlines()
    content_start = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith('Title:') and title is None:
            title = stripped.split(':', 1)[1].strip() or None
        elif stripped.startswith('URL Source:') and final_url is None:
            final_url = stripped.split(':', 1)[1].strip() or None
        elif stripped.startswith('Published Time:') and published_time is None:
            published_time = stripped.split(':', 1)[1].strip() or None
        elif stripped.startswith('Warning:'):
            warnings.append(stripped.split(':', 1)[1].strip())
        elif stripped == 'Markdown Content:':
            content_start = index + 1
            break
    markdown = '\n'.join(lines[content_start:]).strip() if content_start is not None else body.strip()
    target_error = next((w for w in warnings if w.lower().startswith('target url returned error')), None)
    return {'title': title, 'final_url': final_url, 'published_time': published_time, 'warnings': warnings, 'target_error': target_error, 'markdown': markdown}


@app.get('/web/render')
async def web_render(url: str = Query(..., min_length=4, max_length=2048)):
    target, error = validate_target(url)
    if error or not target:
        return JSONResponse({'error': error or 'invalid target'}, status_code=400)
    allowed, robots = robots_allowed(target)
    if not allowed:
        return JSONResponse({'error': 'robots.txt disallows automated fetching of this URL', 'robots_url': robots}, status_code=403)
    started = time.time()
    reader_url = 'https://r.jina.ai/' + target
    try:
        timeout = httpx.Timeout(20.0, connect=5.0)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={'User-Agent': 'QodnaiRender/0.1', 'Accept': 'text/plain'}) as client:
            response = await asyncio.wait_for(client.get(reader_url), timeout=20)
    except Exception as exc:
        return JSONResponse({'error': 'jina reader upstream unavailable', 'detail': type(exc).__name__ + ': ' + str(exc)[:160], 'url': target, 'source': 'jina-reader', 'fetch_time_ms': int((time.time() - started) * 1000)}, status_code=502)
    fetch_ms = int((time.time() - started) * 1000)
    body = response.text[:150000]
    if response.status_code >= 400:
        return JSONResponse({'error': 'jina reader upstream error', 'upstream_status': response.status_code, 'upstream_body': body[:1200], 'url': target, 'source': 'jina-reader', 'fetch_time_ms': fetch_ms}, status_code=502)
    parsed = parse_jina_reader_output(response.text)
    full_markdown = parsed['markdown']
    markdown = full_markdown[:150000]
    word_count = len(re.findall(r"\b[\w'-]+\b", full_markdown))
    result = {
        'url': target,
        'final_url': parsed['final_url'] or target,
        'title': parsed['title'],
        'markdown': markdown,
        'word_count': word_count,
        'fetch_time_ms': fetch_ms,
        'source': 'jina-reader',
        'robots_url': robots,
        'metadata': {
            'published_time': parsed['published_time'],
            'warnings': parsed['warnings'],
            'upstream_status': response.status_code,
            'upstream_content_type': response.headers.get('content-type'),
            'jina_usage_tokens': response.headers.get('x-usage-tokens'),
            'jina_rate_limit_remaining': response.headers.get('x-ratelimit-remaining'),
            'markdown_chars': len(full_markdown),
            'content_truncated': len(full_markdown) > len(markdown),
        },
        'retrieved_at': datetime.now(timezone.utc).isoformat(),
    }
    if parsed['target_error']:
        result['upstream_target_error'] = parsed['target_error']
    return result



def valid_evm(a): return isinstance(a,str) and len(a)==42 and a.startswith('0x') and all(c in '0123456789abcdefABCDEF' for c in a[2:])

async def blockscout(path):
 async with httpx.AsyncClient(timeout=10,headers={'User-Agent':'QodnaiIntel/0.1'}) as c:
  r=await c.get('https://base.blockscout.com'+path)
  return r.status_code,(r.json() if r.headers.get('content-type','').startswith('application/json') else {})

@app.get('/intel/wallet-risk')
async def wallet_risk(address:str=Query(...,min_length=42,max_length=42)):
 if not valid_evm(address): return JSONResponse({'error':'invalid EVM address'},status_code=400)
 payload={'jsonrpc':'2.0','id':1,'method':'eth_getTransactionCount','params':[address,'latest']}
 balp={'jsonrpc':'2.0','id':2,'method':'eth_getBalance','params':[address,'latest']}
 async with httpx.AsyncClient(timeout=10) as c:
  nrr,br=await asyncio.gather(c.post('https://mainnet.base.org',json=payload),c.post('https://mainnet.base.org',json=balp))
 nonce=int(nrr.json().get('result','0x0'),16) if nrr.status_code==200 else None
 balance=int(br.json().get('result','0x0'),16)/1e18 if br.status_code==200 else None
 st,meta=await blockscout('/api/v2/addresses/'+address)
 st2,tokens=await blockscout('/api/v2/addresses/'+address+'/token-balances')
 signals=[]; score=0
 def sig(k,sev,detail,pts): signals.append({'kind':k,'severity':sev,'detail':detail}); return pts
 if nonce==0: score+=sig('no_outgoing_transactions','medium','account has never sent a transaction; identity/age cannot be established',20)
 elif nonce is not None and nonce<5: score+=sig('very_low_activity','low',f'only {nonce} outgoing transactions',8)
 if balance==0: score+=sig('zero_native_balance','low','zero ETH balance on Base',5)
 if st==200:
  if meta.get('is_contract'): score+=sig('contract_not_wallet','medium','address is a contract, not an externally owned wallet',15)
  if meta.get('is_verified'): score-=5
 else: score+=sig('indexer_unavailable','low','public indexer metadata unavailable',5)
 token_count=len(tokens) if st2==200 and isinstance(tokens,list) else (len(tokens.get('items',[])) if st2==200 else 0)
 score=max(0,min(100,score))
 verdict='low_visible_risk' if score<20 else 'review_carefully' if score<50 else 'high_visible_risk'
 return {'address':address,'network':'base-mainnet','risk_score':score,'verdict':verdict,'wallet_profile':{'nonce':nonce,'native_balance_eth':balance,'is_contract':meta.get('is_contract') if st==200 else None,'is_verified_contract':meta.get('is_verified') if st==200 else None,'token_balance_count':token_count,'ens_name':meta.get('ens_domain_name') if st==200 else None},'signals':signals,'sources':['Base public RPC eth_getTransactionCount/eth_getBalance','Base Blockscout public API'],'methodology_note':'transparent heuristic wallet intelligence, not identity attribution, sanctions screening, or proof of maliciousness','retrieved_at':datetime.now(timezone.utc).isoformat()}

@app.get('/scan/contract/deep')
async def contract_deep(address:str=Query(...,min_length=42,max_length=42)):
 if not valid_evm(address): return JSONResponse({'error':'invalid EVM address'},status_code=400)
 payload={'jsonrpc':'2.0','id':1,'method':'eth_getCode','params':[address,'latest']}
 async with httpx.AsyncClient(timeout=10) as c:
  rr=await c.post('https://mainnet.base.org',json=payload)
 code=rr.json().get('result','0x') if rr.status_code==200 else '0x'
 base=bytecode_report(code)
 st,meta=await blockscout('/api/v2/smart-contracts/'+address)
 signals=[]; score=0
 if not (code and code != '0x'): signals.append({'kind':'not_contract','severity':'high','detail':'no bytecode at address'}); score+=50
 if base['proxy_patterns']: signals.append({'kind':'proxy_pattern','severity':'medium','detail':'proxy behavior requires separate implementation review'}); score+=15
 if base['opcode_indicators'].get('delegatecall_opcode_present'): signals.append({'kind':'delegatecall','severity':'medium','detail':'delegatecall opcode present after PUSH-aware decoding'}); score+=15
 if base['opcode_indicators'].get('selfdestruct_opcode_present'): signals.append({'kind':'selfdestruct','severity':'medium','detail':'selfdestruct opcode present; reachability not proven'}); score+=10
 if st==200 and not meta.get('is_verified'): signals.append({'kind':'unverified_source','severity':'medium','detail':'source not verified in public indexer'}); score+=15
 if st==200 and meta.get('is_verified'): score=max(0,score-10)
 return {'address':address,'network':'base-mainnet','risk_score':min(100,score),'bytecode':base,'index_metadata':{'status':st,'is_verified':meta.get('is_verified') if st==200 else None,'name':meta.get('name') if st==200 else None,'compiler_version':meta.get('compiler_version') if st==200 else None,'optimization_enabled':meta.get('optimization_enabled') if st==200 else None,'verified_at':meta.get('verified_at') if st==200 else None,'creator_address':(meta.get('creator_address_hash') or meta.get('creator_address')) if st==200 else None},'signals':signals,'sources':['Base public RPC eth_getCode','Base Blockscout smart-contract API'],'methodology_note':'bytecode/indexer intelligence only; not a source audit or exploit guarantee','retrieved_at':datetime.now(timezone.utc).isoformat()}


@app.get("/intel/token")
async def intel_token(address: str = Query(..., min_length=3, max_length=100), chain: str = Query("base", max_length=30)):
    import re
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", address):
        return JSONResponse({"error":"address must be a 0x EVM contract address"},status_code=400)
    chain_clean = re.sub(r"[^a-z0-9-]", "", chain.lower()) or "base"
    try:
        async with httpx.AsyncClient(timeout=12,headers={"User-Agent":"QodnaiTokenIntel/0.1"}) as c:
            r=await c.get(f"https://api.dexscreener.com/latest/dex/tokens/{address}")
        if r.status_code != 200:
            return JSONResponse({"error":"DexScreener lookup failed","status":r.status_code},status_code=502)
        data=r.json()
    except Exception as e:
        return JSONResponse({"error":"token intelligence provider unavailable","detail":type(e).__name__+": "+str(e)[:120]},status_code=502)
    pairs=data.get("pairs") or []
    if chain_clean:
        filtered=[p for p in pairs if (p.get("chainId") or "").lower()==chain_clean]
        pairs=filtered or pairs
    pairs=sorted(pairs,key=lambda p: float((p.get("liquidity") or {}).get("usd") or 0),reverse=True)[:5]
    best=pairs[0] if pairs else {}
    liquidity=float((best.get("liquidity") or {}).get("usd") or 0)
    volume=float((best.get("volume") or {}).get("h24") or 0)
    tx=(best.get("txns") or {}).get("h24") or {}
    buys=int(tx.get("buys") or 0); sells=int(tx.get("sells") or 0)
    findings=[]
    if not pairs: findings.append({"severity":"high","kind":"no_indexed_liquidity","detail":"no DexScreener pair found for requested chain/token"})
    if liquidity and liquidity < 10000: findings.append({"severity":"high","kind":"thin_liquidity","detail":f"deepest pair liquidity about ${liquidity:,.0f}"})
    if liquidity and volume/liquidity > 5: findings.append({"severity":"medium","kind":"volume_liquidity_outlier","detail":"24h volume is more than 5x liquidity; inspect wash-trading or manipulation risk"})
    if sells > buys * 2 and sells > 10: findings.append({"severity":"medium","kind":"sell_pressure","detail":f"24h sells ({sells}) more than twice buys ({buys})"})
    score=min(100, (35 if not pairs else 0)+(35 if liquidity and liquidity<10000 else 0)+(20 if liquidity and volume/liquidity>5 else 0)+(10 if sells>buys*2 and sells>10 else 0))
    compact=[]
    for p in pairs:
        compact.append({"dex":p.get("dexId"),"chain":p.get("chainId"),"pairAddress":p.get("pairAddress"),"baseToken":p.get("baseToken"),"quoteToken":p.get("quoteToken"),"priceUsd":p.get("priceUsd"),"liquidityUsd":(p.get("liquidity") or {}).get("usd"),"volume":p.get("volume"),"txns":p.get("txns"),"priceChange":p.get("priceChange"),"pairCreatedAt":p.get("pairCreatedAt"),"url":p.get("url")})
    return {"address":address.lower(),"requested_chain":chain_clean,"risk_score":score,"risk_findings":findings,"pair_count_returned":len(compact),"pairs":compact,"source":"DexScreener public API; heuristic analysis is transparent and not financial advice","retrieved_at":datetime.now(timezone.utc).isoformat()}


@app.get("/intel/token/verdict")
async def intel_token_verdict(address: str = Query(..., min_length=3, max_length=100), chain: str = Query("base", max_length=30)):
    if not valid_evm(address):
        return JSONResponse({"error": "address must be a 0x EVM contract address"}, status_code=400)
    chain_clean = re.sub(r"[^a-z0-9-]", "", chain.lower()) or "base"
    onchain_supported = chain_clean == "base"

    async def market_lookup() -> dict[str, Any] | JSONResponse:
        try:
            async with httpx.AsyncClient(timeout=12, headers={"User-Agent":"QodnaiTokenVerdict/0.1"}) as c:
                r = await c.get(f"https://api.dexscreener.com/latest/dex/tokens/{address}")
            if r.status_code != 200:
                return JSONResponse({"error":"DexScreener lookup failed","status":r.status_code}, status_code=502)
            raw_pairs = (r.json().get("pairs") or [])
        except Exception as e:
            return JSONResponse({"error":"token intelligence provider unavailable","detail":type(e).__name__+": "+str(e)[:120]}, status_code=502)
        chain_matches = [p for p in raw_pairs if (p.get("chainId") or "").lower() == chain_clean]
        scoped_pairs = chain_matches or raw_pairs
        target = address.lower()
        base_pairs = [p for p in scoped_pairs if (p.get("baseToken") or {}).get("address", "").lower() == target]
        quote_pairs = [p for p in scoped_pairs if (p.get("quoteToken") or {}).get("address", "").lower() == target]
        if base_pairs:
            evaluated_pairs, target_role = base_pairs, "base"
        elif quote_pairs:
            evaluated_pairs, target_role = quote_pairs, "quote"
        else:
            evaluated_pairs, target_role = scoped_pairs, "unknown"
        evaluated_pairs = sorted(evaluated_pairs, key=lambda p: float((p.get("liquidity") or {}).get("usd") or 0), reverse=True)
        compact = []
        for p in evaluated_pairs[:5]:
            compact.append({"dex":p.get("dexId"),"chain":p.get("chainId"),"pairAddress":p.get("pairAddress"),"baseToken":p.get("baseToken"),"quoteToken":p.get("quoteToken"),"priceUsd":p.get("priceUsd"),"liquidityUsd":(p.get("liquidity") or {}).get("usd"),"volume":p.get("volume"),"txns":p.get("txns"),"priceChange":p.get("priceChange"),"pairCreatedAt":p.get("pairCreatedAt"),"url":p.get("url")})
        return {
            "pairs": compact,
            "target_token_role": target_role,
            "pair_count_scoped": len(scoped_pairs),
            "pair_count_evaluated": len(evaluated_pairs),
            "pair_count_target_base": len(base_pairs),
            "pair_count_target_quote": len(quote_pairs),
            "chain_filter_fallback": bool(raw_pairs) and not chain_matches,
        }

    async def collect():
        calls = [market_lookup()]
        if onchain_supported:
            calls.extend([scan_contract(address=address), chain_token(address=address)])
        return await asyncio.gather(*calls, return_exceptions=True)

    def unpack(value: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if isinstance(value, Exception):
            return None, {"error": type(value).__name__, "detail": str(value)[:160]}
        if isinstance(value, JSONResponse):
            try:
                body = json.loads(value.body.decode(errors="replace"))
            except Exception:
                body = value.body.decode(errors="replace")
            return None, {"status_code": value.status_code, "body": body}
        return value, None

    results = await collect()
    market, market_error = unpack(results[0])
    contract = metadata = None
    contract_error = metadata_error = None
    if onchain_supported:
        contract, contract_error = unpack(results[1])
        metadata, metadata_error = unpack(results[2])

    market_lookup_ok = isinstance(market, dict)
    contract_lookup_ok = isinstance(contract, dict) if onchain_supported else False
    metadata_lookup_ok = isinstance(metadata, dict) if onchain_supported else False
    market = market or {}
    contract = contract or {}
    metadata = metadata or {}

    def number(value: Any) -> float:
        try:
            return float(value or 0)
        except (TypeError, ValueError):
            return 0.0

    pairs = market.get("pairs") or []
    best = pairs[0] if pairs else {}
    liquidity = number(best.get("liquidityUsd"))
    volume_24h = number((best.get("volume") or {}).get("h24"))
    txns_24h = (best.get("txns") or {}).get("h24") or {}
    buys = int(number(txns_24h.get("buys")))
    sells = int(number(txns_24h.get("sells")))
    total_txns = buys + sells
    volume_liquidity_ratio = volume_24h / liquidity if liquidity > 0 else None
    created_ms = number(best.get("pairCreatedAt"))
    pair_age_days = round(max(0.0, time.time() - created_ms / 1000) / 86400, 1) if created_ms else None
    selected_pair_chain = (best.get("chain") or "").lower() or None
    chain_exact_match = (selected_pair_chain == chain_clean) if selected_pair_chain else None
    price_change_24h = (best.get("priceChange") or {}).get("h24")
    target_token_role = market.get("target_token_role") or ("unknown" if pairs else None)
    market_risk_findings = []
    if market_lookup_ok:
        if not pairs:
            market_risk_findings.append({"severity":"high","kind":"no_indexed_liquidity","detail":"no DexScreener pair found for requested chain/token"})
        if liquidity and liquidity < 10000:
            market_risk_findings.append({"severity":"high","kind":"thin_liquidity","detail":f"deepest evaluated pair liquidity about ${liquidity:,.0f}"})
        if target_token_role == "base" and liquidity and volume_24h / liquidity > 5:
            market_risk_findings.append({"severity":"medium","kind":"volume_liquidity_outlier","detail":"24h volume is more than 5x liquidity; inspect wash-trading or manipulation risk"})
        if target_token_role == "base" and sells > buys * 2 and sells > 10:
            market_risk_findings.append({"severity":"medium","kind":"sell_pressure","detail":f"24h sells ({sells}) more than twice buys ({buys})"})
        if target_token_role == "quote":
            market_risk_findings.append({"severity":"medium","kind":"quote_asset_only","detail":"indexed liquidity was found only with the token as quote asset; direct target-token price and buy/sell evidence is weak"})

    is_contract = contract.get("is_contract")
    bytecode_size = contract.get("bytecode_size_bytes")
    proxy_patterns = contract.get("proxy_patterns") or []
    opcode_indicators = contract.get("opcode_indicators") or {}
    metadata_complete = bool(metadata.get("name") and metadata.get("symbol") and metadata.get("decimals") is not None and metadata.get("total_supply_raw") is not None)
    metadata_partial = bool(metadata.get("name") or metadata.get("symbol") or metadata.get("decimals") is not None or metadata.get("total_supply_raw") is not None)

    signals = []
    composite_score = 45

    def add_signal(name: str, weight: int, value: Any, impact: float, explanation: str) -> None:
        nonlocal composite_score
        rounded = int(round(impact))
        composite_score += rounded
        signals.append({
            "name": name,
            "weight": weight,
            "value": value,
            "impact": rounded,
            "direction": "positive" if rounded > 0 else "negative" if rounded < 0 else "neutral",
            "explanation": explanation,
        })

    if not market_lookup_ok:
        add_signal("market_data_availability", 10, {"lookup_ok": False, "error": market_error}, 0, "market evidence unavailable, so no positive or negative market adjustment was applied")
    elif not pairs:
        add_signal("indexed_market_presence", 30, {"pairs_found": 0, "requested_chain": chain_clean}, -30, "no indexed DexScreener pair was found for this token/chain")
    else:
        presence_impact = 12 if len(pairs) >= 3 else 9 if len(pairs) == 2 else 6
        if target_token_role == "quote":
            presence_impact = presence_impact // 2
        elif target_token_role == "unknown":
            presence_impact = min(2, presence_impact)
        presence_note = {
            "base": "token has indexed public market pairs where it is the priced base asset",
            "quote": "token has indexed public market pairs only as the quote asset; direct price-demand evidence is weaker",
            "unknown": "token role in indexed pairs could not be confirmed",
        }.get(target_token_role, "token has indexed public market pairs")
        add_signal("indexed_market_presence", 15, {"pairs_found": len(pairs), "selected_pair_chain": selected_pair_chain, "target_token_role": target_token_role}, presence_impact, presence_note)

    if pairs:
        if liquidity >= 1_000_000:
            liquidity_impact, liquidity_note = 20, "deepest pair has institutional-scale visible liquidity"
        elif liquidity >= 100_000:
            liquidity_impact, liquidity_note = 14, "deepest pair has substantial visible liquidity"
        elif liquidity >= 10_000:
            liquidity_impact, liquidity_note = 6, "deepest pair clears only a minimal liquidity threshold"
        elif liquidity > 0:
            liquidity_impact, liquidity_note = -18, "deepest pair liquidity is thin enough for severe slippage/manipulation risk"
        else:
            liquidity_impact, liquidity_note = -20, "indexed pair reports no measurable USD liquidity"
        add_signal("liquidity_depth", 25, {"liquidity_usd": liquidity}, liquidity_impact, liquidity_note)

        if target_token_role == "quote":
            ratio_impact, ratio_note = 0, "volume/liquidity turnover measures the counter-asset when the target token is only the quote asset, so it was not scored"
        elif liquidity <= 0:
            ratio_impact, ratio_note = -8, "volume cannot be evaluated against zero reported liquidity"
        elif volume_24h <= 0:
            ratio_impact, ratio_note = -5, "pair reports no 24h volume"
        elif 0.05 <= volume_liquidity_ratio <= 2:
            ratio_impact, ratio_note = 10, "24h turnover is within a comparatively normal range"
        elif volume_liquidity_ratio < 0.05:
            ratio_impact, ratio_note = 2, "24h turnover is low but not inherently disqualifying"
        elif volume_liquidity_ratio <= 5:
            ratio_impact, ratio_note = 4, "24h turnover is elevated; manipulation is not ruled out"
        else:
            ratio_impact, ratio_note = -10, "24h volume is more than 5x liquidity, a wash-trading/manipulation warning pattern"
        add_signal("volume_liquidity_profile", 15, {"volume_24h_usd": volume_24h, "volume_liquidity_ratio": round(volume_liquidity_ratio, 3) if volume_liquidity_ratio is not None else None, "target_token_role": target_token_role}, ratio_impact, ratio_note)

        if pair_age_days is None:
            age_impact, age_note = 0, "pair creation timestamp unavailable"
        elif pair_age_days >= 365:
            age_impact, age_note = 12, "deepest pair is older than one year"
        elif pair_age_days >= 90:
            age_impact, age_note = 10, "deepest pair has survived at least 90 days"
        elif pair_age_days >= 30:
            age_impact, age_note = 6, "deepest pair has survived at least 30 days"
        elif pair_age_days >= 7:
            age_impact, age_note = 1, "pair is young and lacks market history"
        elif pair_age_days >= 2:
            age_impact, age_note = -7, "pair is only a few days old"
        else:
            age_impact, age_note = -12, "pair is less than two days old"
        add_signal("pair_age", 15, {"age_days": pair_age_days, "pair_created_at": best.get("pairCreatedAt")}, age_impact, age_note)

        if target_token_role == "quote":
            activity_impact, activity_note = 0, "transaction count measures counter-asset trading when the target token is only the quote asset, so it was not scored"
        elif total_txns >= 1000:
            activity_impact, activity_note = 12, "high 24h transaction count indicates broad visible market activity"
        elif total_txns >= 100:
            activity_impact, activity_note = 9, "meaningful 24h transaction count"
        elif total_txns >= 20:
            activity_impact, activity_note = 4, "modest 24h transaction count"
        elif total_txns > 0:
            activity_impact, activity_note = 1, "very low 24h transaction count"
        else:
            activity_impact, activity_note = -8, "no 24h transactions reported on deepest pair"
        add_signal("transaction_activity", 15, {"buys_24h": buys, "sells_24h": sells, "total_24h": total_txns, "target_token_role": target_token_role}, activity_impact, activity_note)

        if target_token_role == "quote":
            pressure_impact, pressure_note = 0, "buy/sell labels describe the counter-asset when the target token is only the quote asset, so imbalance was not scored"
        elif sells > buys * 2 and sells > 10:
            pressure_impact, pressure_note = -8, "24h sell count is more than twice the buy count"
        elif total_txns >= 20:
            pressure_impact, pressure_note = 2, "no extreme sell-count imbalance observed"
        else:
            pressure_impact, pressure_note = 0, "transaction count too low to assess buy/sell balance"
        add_signal("buy_sell_balance", 10, {"buys_24h": buys, "sells_24h": sells, "target_token_role": target_token_role}, pressure_impact, pressure_note)

    if onchain_supported:
        if not contract_lookup_ok:
            add_signal("contract_existence", 30, {"lookup_ok": False, "error": contract_error}, 0, "contract bytecode evidence unavailable, so no adjustment was applied")
        elif is_contract is not True:
            add_signal("contract_existence", 30, {"is_contract": is_contract, "bytecode_size_bytes": bytecode_size}, -30, "no contract bytecode exists at this address on Base")
        else:
            add_signal("contract_existence", 30, {"is_contract": True, "bytecode_size_bytes": bytecode_size}, 8, "contract bytecode exists at the address on Base")

        if contract_lookup_ok and is_contract is True:
            proxy_impact = -7 if proxy_patterns else 2
            proxy_note = "proxy-like bytecode requires separate implementation review" if proxy_patterns else "no common proxy bytecode pattern observed"
            add_signal("proxy_pattern", 10, {"patterns": proxy_patterns}, proxy_impact, proxy_note)

            sensitive = []
            opcode_impact = 0
            if opcode_indicators.get("selfdestruct_opcode_present"):
                sensitive.append("selfdestruct")
                opcode_impact -= 10
            if opcode_indicators.get("delegatecall_opcode_present"):
                sensitive.append("delegatecall")
                opcode_impact -= 8
            if opcode_indicators.get("create_opcode_present"):
                sensitive.append("create")
                opcode_impact -= 2
            if opcode_indicators.get("create2_opcode_present"):
                sensitive.append("create2")
                opcode_impact -= 2
            opcode_impact = max(-15, opcode_impact) if sensitive else 2
            add_signal("sensitive_opcodes", 15, opcode_indicators, opcode_impact, "sensitive opcode indicators observed: " + ", ".join(sensitive) if sensitive else "no sensitive opcode indicators observed")

        if not metadata_lookup_ok:
            metadata_impact = -6 if is_contract is True else 0
            metadata_note = "token metadata could not be resolved despite contract bytecode" if is_contract is True else "metadata unavailable because no token contract was confirmed"
        elif metadata_complete:
            metadata_impact, metadata_note = 8, "name, symbol, decimals, and total supply all resolved on-chain"
        elif metadata_partial:
            metadata_impact, metadata_note = 1, "only partial ERC-20 metadata resolved on-chain"
        else:
            metadata_impact, metadata_note = -6, "contract exists but standard ERC-20 metadata did not resolve"
        add_signal("token_metadata", 10, {"lookup_ok": metadata_lookup_ok, "name": metadata.get("name"), "symbol": metadata.get("symbol"), "decimals": metadata.get("decimals"), "total_supply_raw": metadata.get("total_supply_raw")}, metadata_impact, metadata_note)

        if metadata_complete and pairs:
            dex_symbols = {str((best.get("baseToken") or {}).get("symbol") or "").lower(), str((best.get("quoteToken") or {}).get("symbol") or "").lower()}
            symbol_match = str(metadata.get("symbol") or "").lower() in dex_symbols
            add_signal("market_metadata_consistency", 8, {"onchain_symbol": metadata.get("symbol"), "dex_symbols": sorted(x for x in dex_symbols if x)}, 4 if symbol_match else -5, "on-chain symbol is consistent with the deepest indexed pair" if symbol_match else "on-chain symbol does not match either token symbol on the deepest indexed pair")

    if market_lookup_ok and not pairs:
        composite_score = min(composite_score, 28)
    if not market_lookup_ok:
        composite_score = min(composite_score, 55)
    if not onchain_supported:
        composite_score = min(composite_score, 60)
    if onchain_supported and (not contract_lookup_ok or not metadata_lookup_ok):
        composite_score = min(composite_score, 65)
    if is_contract is False:
        composite_score = min(composite_score, 20)
    composite_score = max(0, min(100, composite_score))

    if composite_score < 30:
        verdict = "avoid"
    elif composite_score < 50:
        verdict = "caution"
    elif composite_score < 70:
        verdict = "neutral"
    else:
        verdict = "positive"

    confidence = 20
    if market_lookup_ok:
        confidence += 25 if pairs else 15
    if onchain_supported:
        if contract_lookup_ok:
            confidence += 20
        if metadata_lookup_ok:
            confidence += 20 if metadata_complete else 12
        elif metadata_error and metadata_error.get("status_code") == 404:
            confidence += 8
    if pairs:
        if pair_age_days is not None:
            confidence += 5
        if total_txns or volume_24h:
            confidence += 5
        if chain_exact_match is True:
            confidence += 5
        elif chain_exact_match is False:
            confidence -= 10
    if market_lookup_ok and contract_lookup_ok and metadata_lookup_ok:
        confidence += 5
    if not market_lookup_ok:
        confidence = min(confidence, 55)
    if onchain_supported and not contract_lookup_ok:
        confidence = min(confidence, 70)
    if onchain_supported and not metadata_lookup_ok:
        confidence = min(confidence, 75)
    if not onchain_supported:
        confidence = min(confidence, 50)
    if target_token_role == "quote":
        confidence = min(confidence, 75)
    elif target_token_role == "unknown" and pairs:
        confidence = min(confidence, 65)
    confidence = max(5, min(95, confidence))

    positive_reasons = [x["explanation"] for x in sorted((s for s in signals if s["impact"] > 0), key=lambda s: s["impact"], reverse=True)[:3]]
    negative_reasons = [x["explanation"] for x in sorted((s for s in signals if s["impact"] < 0), key=lambda s: s["impact"])[:3]]
    limitations = [
        "Transparent heuristic decision support only; not financial advice, a security audit, or a guarantee of safety or profit.",
        "DexScreener covers only indexed public liquidity and can lag new pairs or include manipulated volume/transaction activity.",
        "Bytecode opcode indicators do not prove reachability or exploitability; proxy implementations must be reviewed separately.",
        "Free public RPC and market-data providers can be incomplete, rate-limited, or temporarily inconsistent.",
        "Confidence measures evidence coverage and internal completeness, not the probability that the verdict is correct.",
    ]
    if not onchain_supported:
        limitations.append("Composite on-chain bytecode and ERC-20 metadata evidence is currently collected only for Base; non-base chains receive a market-only, lower-confidence verdict.")
    if target_token_role == "quote":
        limitations.append("The token was found only as the quote asset in indexed pairs, so volume, transaction, and buy/sell fields primarily describe counter-asset trading and were not treated as direct demand for this token.")
    elif target_token_role == "unknown" and pairs:
        limitations.append("The token's base/quote role in indexed pairs could not be confirmed, so market evidence was heavily discounted.")

    return {
        "address": address.lower(),
        "chain": chain_clean,
        "verdict": verdict,
        "confidence": confidence,
        "composite_score": composite_score,
        "signals": signals,
        "verdict_reasons": {"supporting": positive_reasons, "risk": negative_reasons},
        "raw_evidence": {
            "market": {
                "provider": "DexScreener public API",
                "lookup_ok": market_lookup_ok,
                "requested_chain": chain_clean,
                "selected_pair_chain": selected_pair_chain,
                "chain_exact_match": chain_exact_match,
                "chain_filter_fallback": market.get("chain_filter_fallback"),
                "target_token_role": target_token_role,
                "pair_count_returned": len(pairs),
                "pair_count_scoped": market.get("pair_count_scoped"),
                "pair_count_evaluated": market.get("pair_count_evaluated"),
                "pair_count_target_base": market.get("pair_count_target_base"),
                "pair_count_target_quote": market.get("pair_count_target_quote"),
                "selected_pair": {
                    "dex": best.get("dex"),
                    "pair_address": best.get("pairAddress"),
                    "url": best.get("url"),
                    "price_usd": best.get("priceUsd"),
                    "liquidity_usd": liquidity,
                    "volume_24h_usd": volume_24h,
                    "volume_liquidity_ratio": round(volume_liquidity_ratio, 3) if volume_liquidity_ratio is not None else None,
                    "txns_24h": {"buys": buys, "sells": sells, "total": total_txns},
                    "price_change_24h_percent": price_change_24h,
                    "pair_created_at": best.get("pairCreatedAt"),
                    "pair_age_days": pair_age_days,
                    "base_token": best.get("baseToken"),
                    "quote_token": best.get("quoteToken"),
                } if best else None,
                "risk_findings": market_risk_findings,
                "error": market_error,
            },
            "contract": {
                "provider": "public Base RPC eth_getCode",
                "network": "base-mainnet" if onchain_supported else None,
                "supported_for_requested_chain": onchain_supported,
                "lookup_ok": contract_lookup_ok,
                "is_contract": is_contract,
                "bytecode_size_bytes": bytecode_size,
                "proxy_patterns": proxy_patterns,
                "opcode_indicators": opcode_indicators,
                "risk_notes": contract.get("risk_notes") or [],
                "error": contract_error,
            },
            "token_metadata": {
                "provider": "public Base RPC eth_call",
                "network": "base-mainnet" if onchain_supported else None,
                "supported_for_requested_chain": onchain_supported,
                "lookup_ok": metadata_lookup_ok,
                "name": metadata.get("name"),
                "symbol": metadata.get("symbol"),
                "decimals": metadata.get("decimals"),
                "total_supply_raw": metadata.get("total_supply_raw"),
                "error": metadata_error,
            },
        },
        "methodology": {
            "summary": "A transparent weighted heuristic starts at 45/100, applies every signed signal impact shown in the response, caps the result to 0-100, and degrades outcomes when core evidence is missing.",
            "market_selection": "DexScreener pairs are restricted to the requested chain when possible. Pairs where the target token is the priced base asset are preferred; quote-only matches are explicitly marked and their volume, transaction, and buy/sell fields are not scored as direct target-token demand.",
            "verdict_bands": {"avoid": "0-29", "caution": "30-49", "neutral": "50-69", "positive": "70-100"},
            "signal_semantics": "weight is the maximum designed absolute point contribution for that evidence category; impact is the signed points actually applied; positive impacts support the token and negative impacts count against it.",
            "confidence_semantics": "0-100 evidence-coverage score based on whether market, bytecode, metadata, age, and transaction evidence resolved; it is not a probability of correctness or profit.",
        },
        "limitations": limitations,
        "sources": ["DexScreener public API", "public Base RPC eth_getCode/eth_call"],
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
    }



BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
BASE_RPC_URLS = list(dict.fromkeys((os.getenv("BASE_RPC_URLS") or "https://base-rpc.publicnode.com,https://mainnet.base.org").split(",")))
X402_ORACLE_SCAN_BLOCKS = max(20000, int(os.getenv("X402_ORACLE_SCAN_BLOCKS", "1000000")))
X402_ORACLE_SCAN_TIMEOUT_SECONDS = float(os.getenv("X402_ORACLE_SCAN_TIMEOUT_SECONDS", "30"))


def oracle_hex_int(value: Any) -> int | None:
    try:
        if value is None:
            return None
        text = str(value)
        return int(text, 16) if text.startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None


def oracle_json_candidate(raw: str) -> dict[str, Any] | None:
    raw = (raw or "").strip()
    if not raw:
        return None
    candidates = [raw]
    padded = raw + "=" * (-len(raw) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            candidates.append(decoder(padded.encode()).decode("utf-8", errors="replace"))
        except Exception:
            pass
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return None


def oracle_extract_payment_requirements(payload: dict[str, Any] | None) -> dict[str, Any]:
    empty = {"valid": False, "complete": False, "parseable": False}
    if not isinstance(payload, dict):
        return empty
    accepts = payload.get("accepts") or payload.get("paymentRequirements") or payload.get("payment_requirements") or []
    if isinstance(accepts, dict):
        accepts = [accepts]
    if not isinstance(accepts, list) or not accepts:
        out = dict(empty)
        out.update({"parseable": True, "x402_version": payload.get("x402Version") or payload.get("x402_version"), "parse_error": "no accepts/paymentRequirements list found"})
        return out

    def requirement_rank(req: dict[str, Any]) -> int:
        asset = req.get("asset") or req.get("assetAddress") or ""
        if isinstance(asset, dict):
            asset = asset.get("address") or ""
        return (10 if str(req.get("scheme") or "").lower() == "exact" else 0) + (10 if str(req.get("network") or "") == "eip155:8453" else 0) + (10 if str(asset).lower() == BASE_USDC_ADDRESS.lower() else 0)

    rows = [x for x in accepts if isinstance(x, dict)]
    if not rows:
        out = dict(empty)
        out.update({"parseable": True, "x402_version": payload.get("x402Version") or payload.get("x402_version"), "parse_error": "accepts contains no object payment requirements"})
        return out
    req = sorted(rows, key=requirement_rank, reverse=True)[0]
    asset = req.get("asset") or req.get("assetAddress") or req.get("token")
    if isinstance(asset, dict):
        asset = asset.get("address") or asset.get("contractAddress")
    amount = req.get("amount") or req.get("maxAmountRequired") or req.get("value")
    pay_to = req.get("payTo") or req.get("pay_to") or req.get("payee")
    timeout_seconds = req.get("maxTimeoutSeconds") or req.get("max_timeout_seconds") or req.get("max_timeout")
    amount_atomic = None
    try:
        parsed_amount = int(str(amount), 10) if amount is not None else None
        amount_atomic = parsed_amount if parsed_amount is not None and parsed_amount > 0 else None
    except (TypeError, ValueError):
        amount_atomic = None
    price_usdc = None
    try:
        if asset and str(asset).lower() == BASE_USDC_ADDRESS.lower() and amount_atomic is not None:
            price_usdc = float((Decimal(amount_atomic) / Decimal(1_000_000)).quantize(Decimal("0.000001")))
    except (TypeError, ValueError, ArithmeticError):
        price_usdc = None
    core_present = bool(req.get("scheme") and req.get("network") and pay_to and asset and amount_atomic is not None)
    resource = payload.get("resource") if isinstance(payload.get("resource"), dict) else {}
    return {
        "valid": core_present and valid_evm(str(pay_to)),
        "complete": core_present and timeout_seconds is not None,
        "parseable": True,
        "x402_version": payload.get("x402Version") or payload.get("x402_version"),
        "scheme": req.get("scheme"),
        "network": req.get("network"),
        "payTo": pay_to,
        "asset": asset,
        "price": {"raw_amount": str(amount) if amount is not None else None, "usdc": price_usdc, "asset_decimals_assumed": 6 if str(asset).lower() == BASE_USDC_ADDRESS.lower() else None},
        "maxTimeoutSeconds": timeout_seconds,
        "resource": {"url": resource.get("url"), "description": resource.get("description"), "serviceName": resource.get("serviceName"), "mimeType": resource.get("mimeType")},
        "accept_count": len(rows),
    }


async def probe_x402_target(target: str) -> dict[str, Any]:
    started = time.time()
    result: dict[str, Any] = {"target": target, "probe_ok": False, "payment_required_parseable": False}
    try:
        timeout = httpx.Timeout(15.0, connect=6.0)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": "QodnaiX402TrustOracle/0.1", "Accept": "application/json"}) as client:
            async with client.stream("GET", target) as resp:
                body_bytes = await read_capped(resp, 8192)
                status = resp.status_code
                final_url = str(resp.url)
                response_headers = resp.headers
        header_value = response_headers.get("payment-required") or response_headers.get("x-payment-required") or ""
        payload = oracle_json_candidate(header_value)
        parse_source = "payment-required-header" if payload else None
        if payload is None:
            try:
                body_payload = json.loads(body_bytes)
                if isinstance(body_payload, dict):
                    payload = body_payload
                    parse_source = "response-body"
            except Exception:
                pass
        requirements = oracle_extract_payment_requirements(payload)
        result.update({
            "probe_ok": True,
            "status": status,
            "final_url": final_url,
            "elapsed_ms": int((time.time() - started) * 1000),
            "is_402": resp.status_code == 402,
            "payment_required_parseable": bool(requirements.get("parseable")),
            "payment_required_source": parse_source,
            "payment_requirements": requirements,
        })
    except Exception as exc:
        result.update({"probe_ok": False, "error": type(exc).__name__ + ": " + str(exc)[:180], "elapsed_ms": int((time.time() - started) * 1000), "payment_requirements": oracle_extract_payment_requirements(None)})
    return result


async def oracle_rpc(client: httpx.AsyncClient, method: str, params: list[Any], retries: int = 1) -> tuple[Any, str | None]:
    errors = []
    attempts = max(1, retries + 1) * len(BASE_RPC_URLS)
    for attempt in range(attempts):
        rpc = BASE_RPC_URLS[attempt % len(BASE_RPC_URLS)].strip()
        if not rpc:
            continue
        try:
            resp = await client.post(rpc, json={"jsonrpc": "2.0", "id": attempt + 1, "method": method, "params": params})
            try:
                data = resp.json()
            except Exception:
                data = {}
            if resp.status_code == 200 and "result" in data:
                return data.get("result"), None
            detail = data.get("error") if isinstance(data, dict) else None
            errors.append(f"{rpc}: HTTP {resp.status_code} {detail or resp.text[:120]}")
        except Exception as exc:
            errors.append(f"{rpc}: {type(exc).__name__}: {str(exc)[:100]}")
        await asyncio.sleep(min(0.5, 0.12 * (attempt + 1)))
    return None, errors[-1] if errors else "no Base RPC endpoint configured"


async def scan_usdc_settlements(pay_to: str) -> dict[str, Any]:
    pay_to_lower = pay_to.lower()
    evidence: dict[str, Any] = {
        "checked": False,
        "chain": "base-mainnet",
        "chain_id": 8453,
        "asset": BASE_USDC_ADDRESS,
        "payTo": pay_to,
        "transfer_count": 0,
        "distinct_senders": 0,
        "total_volume_raw": "0",
        "total_volume_usdc": 0.0,
    }
    if not valid_evm(pay_to):
        evidence["error"] = "payTo is not a valid EVM address"
        return evidence

    timeout = httpx.Timeout(7.0, connect=3.0)
    async with httpx.AsyncClient(timeout=timeout, headers={"content-type": "application/json"}) as client:
        latest_value, latest_error = await oracle_rpc(client, "eth_blockNumber", [])
        latest = oracle_hex_int(latest_value)
        if latest is None:
            evidence["error"] = "unable to query Base block number"
            evidence["rpc_errors"] = [latest_error] if latest_error else []
            return evidence
        start = max(0, latest - X402_ORACLE_SCAN_BLOCKS + 1)
        ranges = []
        end = latest
        while end >= start:
            first = max(start, end - 19999)
            ranges.append((first, end))
            end = first - 1
        receiver_topic = "0x" + "0" * 24 + pay_to_lower[2:]

        chunk_concurrency = max(1, int(os.getenv("X402_ORACLE_RPC_CONCURRENCY", "6")))
        semaphore = asyncio.Semaphore(chunk_concurrency)

        async def get_chunk(first: int, last: int) -> tuple[tuple[int, int], list[dict[str, Any]], str | None]:
            params = [{
                "fromBlock": hex(first),
                "toBlock": hex(last),
                "address": BASE_USDC_ADDRESS,
                "topics": [BASE_TRANSFER_TOPIC, None, receiver_topic],
            }]
            async with semaphore:
                logs, error = await oracle_rpc(client, "eth_getLogs", params)
            if error:
                return (first, last), [], error
            return (first, last), logs if isinstance(logs, list) else [], None

        tasks = [asyncio.create_task(get_chunk(first, last)) for first, last in ranges]
        done, pending = await asyncio.wait(tasks, timeout=X402_ORACLE_SCAN_TIMEOUT_SECONDS)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        raw_logs = []
        rpc_errors = []
        failed_ranges = []
        for task in done:
            try:
                chunk_range, logs, error = task.result()
            except Exception as exc:
                chunk_range, logs, error = (0, 0), [], type(exc).__name__
            if error:
                failed_ranges.append(chunk_range)
                rpc_errors.append(str(error)[:180])
            else:
                raw_logs.extend(logs)
        if pending:
            rpc_errors.append(f"scan deadline reached with {len(pending)} chunk(s) unfinished")

        events = []
        senders = set()
        total_raw = 0
        seen_logs = set()
        for log in raw_logs:
            if not isinstance(log, dict) or log.get("removed"):
                continue
            txhash = str(log.get("transactionHash") or "")
            log_index = oracle_hex_int(log.get("logIndex")) or 0
            dedupe_key = (txhash, log_index)
            if dedupe_key in seen_logs:
                continue
            seen_logs.add(dedupe_key)
            topics = log.get("topics") or []
            if len(topics) < 3:
                continue
            sender = "0x" + str(topics[1])[-40:].lower()
            amount_raw = oracle_hex_int(log.get("data")) or 0
            block_number = oracle_hex_int(log.get("blockNumber"))
            timestamp = oracle_hex_int(log.get("blockTimestamp"))
            senders.add(sender)
            total_raw += amount_raw
            events.append({"sender": sender, "amount_raw": amount_raw, "block_number": block_number, "timestamp": timestamp, "transaction_hash": txhash, "log_index": log_index})
        events.sort(key=lambda x: (x["block_number"] or 0, x["log_index"]))

        async def fill_timestamp(event: dict[str, Any]) -> None:
            if event.get("timestamp") or event.get("block_number") is None:
                return
            block, error = await oracle_rpc(client, "eth_getBlockByNumber", [hex(event["block_number"]), False], retries=0)
            if isinstance(block, dict):
                event["timestamp"] = oracle_hex_int(block.get("timestamp"))
            elif error:
                rpc_errors.append("block timestamp lookup: " + str(error)[:140])

        if events:
            await asyncio.gather(fill_timestamp(events[0]), fill_timestamp(events[-1]))

        def iso(ts: int | None) -> str | None:
            return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None

        first_event = events[0] if events else None
        last_event = events[-1] if events else None
        first_ts = first_event.get("timestamp") if first_event else None
        last_ts = last_event.get("timestamp") if last_event else None
        span_days = round((last_ts - first_ts) / 86400, 3) if first_ts and last_ts else 0.0
        volume = (Decimal(total_raw) / Decimal(1_000_000)).quantize(Decimal("0.000001"))
        evidence.update({
            "checked": True,
            "scan_window": {
                "from_block": start,
                "to_block": latest,
                "blocks_in_window": latest - start + 1,
                "chunk_size_max_blocks": 20000,
                "chunk_count": len(ranges),
                "chunks_completed": len(done) - len(failed_ranges),
                "chunks_failed": len(failed_ranges) + len(pending),
                "scan_complete": not failed_ranges and not pending,
            },
            "transfer_count": len(events),
            "distinct_senders": len(senders),
            "unique_senders": sorted(senders)[:25],
            "total_volume_raw": str(total_raw),
            "total_volume_usdc": float(volume),
            "first_settlement": {"block": first_event.get("block_number"), "timestamp": iso(first_ts), "transaction_hash": first_event.get("transaction_hash")} if first_event else None,
            "last_settlement": {"block": last_event.get("block_number"), "timestamp": iso(last_ts), "transaction_hash": last_event.get("transaction_hash")} if last_event else None,
            "settlement_span_days": span_days,
            "sample_transactions": [x["transaction_hash"] for x in events[-5:]],
            "rpc_errors": list(dict.fromkeys(rpc_errors))[:8],
        })
        return evidence


def empty_oracle_report(target: str, reason: str) -> dict[str, Any]:
    return {
        "target": target,
        "verdict": "unverified",
        "confidence": 5,
        "signals": [{"name": "oracle_execution", "direction": "negative", "detail": reason}],
        "settlement_evidence": {"checked": False, "error": reason},
        "payment_requirements": {"valid": False, "parseable": False},
        "methodology": "Unpaid x402 probe plus bounded chunked Base USDC settlement evidence.",
        "limitations": "The oracle could not complete enough evidence collection to verify this endpoint.",
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/x402/oracle")
async def x402_trust_oracle(url: str = Query(..., min_length=4, max_length=2048)):
    target, error = validate_target(url)
    if error or not target:
        if error == "hostname does not resolve":
            raw = url.strip()
            unresolved_target = urlparse(raw if "://" in raw else "https://" + raw).geturl()
            return empty_oracle_report(unresolved_target, "target unreachable: hostname does not resolve")
        return JSONResponse({"error": error or "invalid target"}, status_code=400)
    try:
        probe = await probe_x402_target(target)
    except Exception as exc:
        return empty_oracle_report(target, "probe execution failed: " + type(exc).__name__)

    requirements = probe.get("payment_requirements") or {}
    pay_to = str(requirements.get("payTo") or "")
    if probe.get("probe_ok") and valid_evm(pay_to):
        try:
            settlement = await scan_usdc_settlements(pay_to)
        except Exception as exc:
            settlement = {"checked": False, "payTo": pay_to, "error": "settlement scan failed: " + type(exc).__name__, "transfer_count": 0, "distinct_senders": 0}
    else:
        settlement = {"checked": False, "payTo": pay_to or None, "error": "no valid payTo address available from parseable payment requirements", "transfer_count": 0, "distinct_senders": 0}

    signals = []
    score = 0

    def add_signal(name: str, direction: str, detail: str, points: int = 0) -> None:
        nonlocal score
        score += points
        signals.append({"name": name, "direction": direction, "detail": detail})

    is_402 = bool(probe.get("is_402"))
    req_valid = bool(requirements.get("valid"))
    scan_complete = bool((settlement.get("scan_window") or {}).get("scan_complete"))
    transfer_count = int(settlement.get("transfer_count") or 0)
    distinct_senders = int(settlement.get("distinct_senders") or 0)
    span_days = float(settlement.get("settlement_span_days") or 0)
    last_iso = ((settlement.get("last_settlement") or {}).get("timestamp"))
    recency_days = None
    if last_iso:
        try:
            recency_days = max(0.0, (datetime.now(timezone.utc) - datetime.fromisoformat(last_iso)).total_seconds() / 86400)
        except Exception:
            recency_days = None

    if not probe.get("probe_ok"):
        add_signal("target_reachability", "negative", "target could not be reached within the 15 second probe budget: " + str(probe.get("error") or "unknown error"))
    elif is_402:
        add_signal("unpaid_probe_status", "positive", "unpaid probe returned HTTP 402", 15)
    else:
        add_signal("unpaid_probe_status", "negative", f"unpaid probe returned HTTP {probe.get('status')} instead of the x402 payment challenge status 402")

    if requirements.get("parseable"):
        add_signal("payment_requirements_parseable", "positive", "payment requirements were parseable from the unpaid challenge", 10)
    else:
        add_signal("payment_requirements_parseable", "negative", "payment requirements could not be parsed from the response headers or body")
    if req_valid:
        add_signal("payment_requirements_core_fields", "positive", "scheme, network, asset, amount, and valid payTo are present", 15)
    else:
        add_signal("payment_requirements_core_fields", "negative", "one or more core payment requirement fields are missing or payTo is invalid")
    if str(requirements.get("network") or "") == "eip155:8453":
        add_signal("base_mainnet_network", "positive", "payment requirement advertises Base mainnet", 5)
    elif requirements.get("network"):
        add_signal("base_mainnet_network", "neutral", f"payment requirement advertises {requirements.get('network')}, while settlement evidence is always checked on Base mainnet")
    if str(requirements.get("asset") or "").lower() == BASE_USDC_ADDRESS.lower():
        add_signal("base_usdc_asset", "positive", "payment requirement uses canonical Base USDC", 5)
    elif requirements.get("asset"):
        add_signal("base_usdc_asset", "neutral", "payment requirement uses a non-USDC asset; Base USDC history is still assessed for payTo context")
    if valid_evm(pay_to):
        add_signal("payto_address_format", "positive", "payTo is a syntactically valid EVM address", 5)

    if not settlement.get("checked"):
        add_signal("settlement_scan", "negative", str(settlement.get("error") or "settlement scan did not run"))
    elif scan_complete:
        add_signal("settlement_scan", "positive", "Base USDC eth_getLogs scan completed all chunks in the bounded window", 5)
    else:
        add_signal("settlement_scan", "negative", "Base USDC scan was partial because one or more chunks or RPC calls failed")

    if transfer_count >= 10:
        add_signal("settlement_count", "positive", f"{transfer_count} inbound USDC settlement transfers observed", 20)
    elif transfer_count >= 3:
        add_signal("settlement_count", "positive", f"{transfer_count} inbound USDC settlement transfers observed", 12)
    elif transfer_count >= 1:
        add_signal("settlement_count", "positive", f"{transfer_count} inbound USDC settlement transfer observed", 6)
    else:
        add_signal("settlement_count", "negative", "no inbound USDC settlement transfers observed in the scanned window")

    if distinct_senders >= 5:
        add_signal("payer_breadth", "positive", f"{distinct_senders} distinct settlement senders observed", 20)
    elif distinct_senders >= 2:
        add_signal("payer_breadth", "positive", f"{distinct_senders} distinct settlement senders observed", 12)
    elif distinct_senders == 1:
        add_signal("payer_breadth", "neutral", "only one distinct settlement sender observed", 5)
    else:
        add_signal("payer_breadth", "negative", "no distinct settlement senders observed")

    if transfer_count:
        if span_days >= 2:
            add_signal("settlement_history_span", "positive", f"settlements span approximately {span_days:.2f} days within the scanned window", 10)
        elif span_days >= 0.5:
            add_signal("settlement_history_span", "positive", f"settlements span approximately {span_days:.2f} days", 5)
        else:
            add_signal("settlement_history_span", "neutral", "observed settlements are concentrated in a very short time span")
        if recency_days is not None and recency_days <= 1:
            add_signal("settlement_recency", "positive", "most recent observed settlement is less than one day old", 10)
        elif recency_days is not None and recency_days <= 7:
            add_signal("settlement_recency", "positive", f"most recent observed settlement is about {recency_days:.1f} days old", 6)
        elif recency_days is not None:
            add_signal("settlement_recency", "neutral", f"most recent observed settlement is about {recency_days:.1f} days old")

    recent_enough = recency_days is not None and recency_days <= 7
    if not probe.get("probe_ok") or not is_402 or not req_valid or not settlement.get("checked") or transfer_count == 0:
        verdict = "unverified"
    elif transfer_count >= 10 and distinct_senders >= 5 and span_days >= 1.5 and recent_enough and scan_complete:
        verdict = "established"
    else:
        verdict = "emerging"

    confidence = max(5, min(92, score))
    if verdict == "established":
        confidence = max(80, confidence)
    elif verdict == "emerging":
        confidence = min(confidence, 74)
    else:
        confidence = min(confidence, 45)
    if not scan_complete:
        confidence = min(confidence, 70)

    blocks = (settlement.get("scan_window") or {}).get("blocks_in_window") or X402_ORACLE_SCAN_BLOCKS
    return {
        "target": target,
        "verdict": verdict,
        "confidence": confidence,
        "signals": signals,
        "settlement_evidence": settlement,
        "payment_requirements": requirements,
        "probe": {k: probe.get(k) for k in ["status", "final_url", "elapsed_ms", "is_402", "payment_required_source", "error"] if probe.get(k) is not None},
        "methodology": "Perform an unpaid GET probe and require an HTTP 402 challenge with parseable x402 payment requirements; extract scheme, network, payTo, asset, amount, and timeout. Then scan inbound Transfer events of canonical Base USDC to the advertised payTo using eth_getLogs in non-overlapping chunks of at most 20,000 blocks. The verdict combines protocol validity, settlement count, distinct payer breadth, settlement recency/history span, and scan completeness.",
        "limitations": f"Settlement evidence is a bounded recent Base scan of approximately {blocks} blocks, not a guaranteed all-time accounting; partial RPC failures lower confidence. Inbound USDC transfers prove that the payTo received value, but transfer senders may be payers, facilitators, smart wallets, or aggregators rather than unique end users; they do not prove service quality, correct fulfillment, honest operator behavior, identity, legality, or refund reliability. Public RPC data and unauthenticated endpoint probes can be incomplete or manipulated.",
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/intel/crypto")
async def intel_crypto(ids: str = Query("bitcoin,ethereum", max_length=300), vs: str = Query("usd", max_length=20)):
    clean_ids=",".join(x.strip().lower() for x in ids.split(",") if x.strip() and x.strip().replace("-","").isalnum())[:300]
    if not clean_ids: return JSONResponse({"error":"no valid coin ids supplied"},status_code=400)
    url="https://api.coingecko.com/api/v3/simple/price"
    try:
      async with httpx.AsyncClient(timeout=10) as c:
       r=await c.get(url,params={"ids":clean_ids,"vs_currencies":vs.lower(),"include_24hr_change":"true","include_market_cap":"true","include_last_updated_at":"true"})
       data=r.json()
    except Exception as e: return JSONResponse({"error":"market data provider unavailable","detail":type(e).__name__+": "+str(e)[:120]},status_code=502)
    return {"source":"CoinGecko public API","vs_currency":vs.lower(),"requested_ids":clean_ids.split(","),"assets":data,"honesty_note":"public-market-data convenience snapshot; not financial advice or a proprietary price oracle","retrieved_at":datetime.now(timezone.utc).isoformat()}


@app.get("/intel/github-repo")
async def intel_github_repo(repo: str = Query(..., min_length=3, max_length=120)):
    import re
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo): return JSONResponse({"error":"repo must be owner/name"},status_code=400)
    headers={"User-Agent":"QodnaiRepoHealth/0.1","Accept":"application/vnd.github+json"}
    async with httpx.AsyncClient(timeout=10,headers=headers) as c:
      rr=await c.get(f"https://api.github.com/repos/{repo}")
      if rr.status_code!=200: return JSONResponse({"error":"GitHub repository lookup failed","status":rr.status_code},status_code=502 if rr.status_code>=500 else 404)
      d=rr.json(); issues,prs,rels=await asyncio.gather(c.get(f"https://api.github.com/search/issues",params={"q":f"repo:{repo} type:issue state:open"}),c.get(f"https://api.github.com/search/issues",params={"q":f"repo:{repo} type:pr state:open"}),c.get(f"https://api.github.com/repos/{repo}/releases",params={"per_page":1}))
    pushed=d.get("pushed_at"); updated=d.get("updated_at")
    age_days=None
    try: age_days=(datetime.now(timezone.utc)-datetime.fromisoformat(pushed.replace('Z','+00:00'))).days if pushed else None
    except Exception: pass
    health=[]
    if age_days is not None and age_days>180: health.append({"severity":"medium","kind":"inactive","detail":f"last push approximately {age_days} days ago"})
    if not d.get("license"): health.append({"severity":"low","kind":"missing_license","detail":"no license detected by GitHub API"})
    return {"repo":repo,"url":d.get("html_url"),"description":d.get("description"),"stars":d.get("stargazers_count"),"forks":d.get("forks_count"),"watchers":d.get("subscribers_count"),"open_issues_count":d.get("open_issues_count"),"open_issue_search_total":(issues.json().get("total_count") if issues.status_code==200 else None),"open_pr_search_total":(prs.json().get("total_count") if prs.status_code==200 else None),"default_branch":d.get("default_branch"),"language":d.get("language"),"license":(d.get("license") or {}).get("spdx_id"),"created_at":d.get("created_at"),"updated_at":updated,"pushed_at":pushed,"days_since_push":age_days,"latest_release":(rels.json()[0].get("tag_name") if rels.status_code==200 and rels.json() else None),"archived":d.get("archived"),"disabled":d.get("disabled"),"health_findings":health,"source":"GitHub public REST API, unauthenticated","retrieved_at":datetime.now(timezone.utc).isoformat()}


def html_text_snapshot(html: str):
 import re
 title=(re.search(r"<title[^>]*>(.*?)</title>",html,re.I|re.S) or [None,""])[1]
 title=re.sub(r"\s+"," ",title).strip()[:200]
 desc=(re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)',html,re.I) or re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']description["\']',html,re.I))
 description=desc.group(1)[:300] if desc else None
 text=re.sub(r"<(script|style)[^>]*>.*?</\1>"," ",html,flags=re.I|re.S)
 text=re.sub(r"<[^>]+>"," ",text); text=re.sub(r"\s+"," ",text).strip()
 links=re.findall(r'href=["\']([^"\']+)',html,re.I)
 return {"title":title,"meta_description":description,"text_chars":len(text),"word_count":len(text.split()),"text_preview":text[:1200],"link_count":len(links),"external_link_count":sum(1 for x in links if x.startswith('http'))}

@app.get("/intel/webpage")
async def intel_webpage(url: str = Query(...,min_length=4,max_length=2048)):
 target,error=validate_target(url)
 if error or not target: return JSONResponse({"error":error or "invalid target"},status_code=400)
 async with httpx.AsyncClient(timeout=10,follow_redirects=True,headers={"User-Agent":"QodnaiWebpageSnapshot/0.1"}) as c:
  try:
   r=await c.get(target); body=(await r.aread())[:300000]
  except Exception as e: return JSONResponse({"error":"webpage fetch failed","detail":type(e).__name__+": "+str(e)[:120]},status_code=502)
 html=body.decode(r.encoding or 'utf-8',errors='ignore')
 snap=html_text_snapshot(html); rows,score=header_analysis(dict(r.headers))
 return {"url":target,"final_url":str(r.url),"status":r.status_code,"content_type":r.headers.get('content-type'),"snapshot":snap,"security_header_score":score,"methodology_note":"single-page public fetch only; no crawling or bypass of access controls","retrieved_at":datetime.now(timezone.utc).isoformat()}


def sentence_split(text:str):
 import re
 return [x.strip() for x in re.split(r"(?<=[.!؟?؛])\s+|\n+",text) if len(x.strip())>15]

@app.post("/text/summarize")
async def text_summarize(request: Request):
 try: body=await request.json()
 except Exception: return JSONResponse({"error":"JSON body required"},status_code=400)
 text=str(body.get('text',''))[:30000]; n=max(1,min(10,int(body.get('sentences',3) or 3)))
 if len(text)<80: return JSONResponse({"error":"text must be at least 80 characters"},status_code=400)
 import re,collections
 sents=sentence_split(text)
 words=[w.lower() for w in re.findall(r"[\w\u0600-\u06FF]+",text) if len(w)>2]
 freq=collections.Counter(words)
 scored=[]
 for i,se in enumerate(sents):
  ws=[w.lower() for w in re.findall(r"[\w\u0600-\u06FF]+",se)]
  score=sum(freq[w] for w in ws)/max(1,len(ws))
  scored.append((score,i,se))
 chosen=[x[2] for x in sorted(sorted(scored,reverse=True)[:n],key=lambda x:x[1])]
 summary=" ".join(chosen) or text[:500]
 return {"summary":summary,"method":"deterministic extractive sentence ranking; not LLM abstractive summarization","input_chars":len(text),"sentence_count":len(sents),"selected_sentences":len(chosen),"compression_ratio":round(len(summary)/max(1,len(text)),3),"language_hint":"arabic" if sum(1 for ch in text if '\u0600'<=ch<='\u06ff')>len(text)*0.2 else "english_or_other"}


SECRET_PATTERNS=[('aws_access_key',r'AKIA[0-9A-Z]{16}'),('private_key_block',r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),('generic_secret_assignment',r'(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["\'][^"\']{8,}')]
RULES=[('dangerous_eval','high',r'\beval\s*\(','dynamic eval execution'),('shell_execution','high',r'(subprocess\.[^(]+\([^\n]*shell\s*=\s*True|os\.system\s*\(|child_process\.exec\s*\()','shell command execution'),('unsafe_deserialization','high',r'(pickle\.loads?\s*\(|yaml\.load\s*\([^\n]*(?!Loader\s*=\s*yaml\.SafeLoader))','unsafe deserialization pattern'),('weak_crypto','medium',r'\b(md5|sha1)\s*\(','weak hash algorithm'),('sql_concatenation','medium',r'(?i)(select|insert|update|delete)[^\n]*(\+|%\s*\(|\.format\s*\()','possible SQL string concatenation'),('hardcoded_secret','high',None,'hardcoded credential pattern'),('debug_enabled','low',r'(?i)(debug\s*=\s*True|DEBUG\s*=\s*true)','debug mode enabled')]

@app.post("/code/review-lite")
async def code_review_lite(request: Request):
 try: body=await request.json()
 except Exception: return JSONResponse({"error":"JSON body required"},status_code=400)
 code=str(body.get('code',''))[:100000]; lang=str(body.get('language','unknown'))[:40]
 if len(code)<20: return JSONResponse({"error":"code must be at least 20 characters"},status_code=400)
 import re
 findings=[]
 for name,sev,pat,detail in RULES:
  if name=='hardcoded_secret':
   for label,rx in SECRET_PATTERNS:
    for m in re.finditer(rx,code): findings.append({"kind":label,"severity":sev,"line":code.count('\n',0,m.start())+1,"detail":detail})
  elif pat:
   for m in re.finditer(pat,code): findings.append({"kind":name,"severity":sev,"line":code.count('\n',0,m.start())+1,"detail":detail})
 weights={'low':5,'medium':15,'high':35}; score=min(100,sum(weights[x['severity']] for x in findings))
 return {"language":lang,"chars_reviewed":len(code),"risk_score":score,"findings":findings[:100],"finding_count":len(findings),"methodology_note":"deterministic pattern review only; not a full SAST scan, exploit proof, or human security audit"}





import asyncio, csv, hashlib, io, ipaddress, json, re, socket, time
from datetime import datetime, timezone
from string import Template
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None


def agent_now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def agent_json_body(request: Request, max_bytes: int = 220_000):
    raw = await request.body()
    if len(raw) > max_bytes:
        return None, JSONResponse({"error": "body_too_large", "detail": f"JSON body must be at most {max_bytes} bytes"}, status_code=413)
    try:
        body = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, JSONResponse({"error": "json_body_required", "detail": "Send a valid application/json object"}, status_code=400)
    if not isinstance(body, dict):
        return None, JSONResponse({"error": "json_object_required"}, status_code=400)
    return body, None


def agent_text(value: Any, limit: int = 500) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def agent_line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def agent_add_finding(findings: list[dict[str, Any]], severity: str, kind: str, evidence: str, recommendation: str, line: int | None = None) -> None:
    item = {"severity": severity, "kind": kind, "evidence": evidence[:500], "recommendation": recommendation[:500]}
    if line is not None:
        item["line"] = line
    findings.append(item)


def agent_score(findings: list[dict[str, Any]]) -> int:
    weights = {"info": 0, "low": 4, "medium": 12, "high": 28, "critical": 45}
    return min(100, sum(weights.get(str(x.get("severity")), 0) for x in findings))


def agent_static_security_rules(code: str, language: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    rules = [
        ("critical", "hardcoded_private_key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key material appears in the submitted artifact.", "Remove the key, rotate it, and load secrets from a secret manager."),
        ("high", "hardcoded_cloud_credential", r"AKIA[0-9A-Z]{16}", "AWS access-key-shaped string is present.", "Remove and rotate the credential; use environment or managed identity."),
        ("high", "generic_secret_assignment", r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*[\"'][^\"']{8,}", "A secret-like value is assigned in source.", "Move secrets outside source control and rotate exposed values."),
        ("high", "dynamic_eval", r"\beval\s*\(", "Dynamic eval execution can turn data into code.", "Replace eval with explicit parsing/dispatch."),
        ("high", "shell_execution", r"(subprocess\.[^(]+\([^\n]*shell\s*=\s*True|os\.system\s*\(|child_process\.exec\s*\()", "Shell execution pattern can enable command injection.", "Use argument arrays, allowlists, and no shell interpolation."),
        ("high", "unsafe_deserialization", r"(pickle\.loads?\s*\(|yaml\.load\s*\((?!.*SafeLoader))", "Unsafe deserialization can execute attacker-controlled objects.", "Use safe formats such as JSON or SafeLoader with strict schema validation."),
        ("medium", "weak_hash", r"\b(md5|sha1)\s*\(", "Weak hash algorithm is used.", "Use SHA-256+ for integrity and a password KDF for passwords."),
        ("medium", "sql_string_concatenation", r"(?i)(select|insert|update|delete)[^\n]*(\+|%\s*\(|\.format\s*\()", "SQL appears to be built by string concatenation/formatting.", "Use parameterized queries and bound parameters."),
        ("medium", "verification_disabled", r"(?i)(verify\s*[:=]\s*false|algorithms\s*[:=]\s*\[\s*[\"']none[\"'])", "TLS or JWT verification appears disabled or weakened.", "Enable verification and reject unsigned tokens."),
        ("low", "debug_enabled", r"(?i)(debug\s*[:=]\s*true|DEBUG\s*=\s*True)", "Debug mode appears enabled.", "Disable debug mode in production."),
    ]
    for severity, kind, pattern, evidence, recommendation in rules:
        for match in list(re.finditer(pattern, code))[:30]:
            agent_add_finding(findings, severity, kind, evidence, recommendation, agent_line(code, match.start()))
    low = code.lower()
    if language in {"solidity", "sol"} or "pragma solidity" in low:
        solidity_rules = [
            ("high", "tx_origin_auth", r"\btx\.origin\b", "tx.origin is unsafe for authorization.", "Use msg.sender for authorization."),
            ("high", "selfdestruct", r"\bselfdestruct\s*\(", "selfdestruct can permanently alter behavior and funds flow.", "Remove selfdestruct or justify the design explicitly."),
            ("high", "delegatecall", r"\bdelegatecall\s*\(", "delegatecall executes external code in this contract's storage context.", "Validate implementation addresses and upgrade authority."),
            ("medium", "low_level_call", r"\.call\s*(?:\{[^}]*\})?\s*\(", "Low-level call requires careful reentrancy and return-value handling.", "Check return values, use reentrancy guards, and prefer pull payments."),
            ("medium", "unchecked_block", r"\bunchecked\s*\{", "Unchecked arithmetic bypasses overflow/underflow checks.", "Document the invariant or restore checked arithmetic."),
            ("medium", "timestamp_dependence", r"\bblock\.timestamp\b", "Timestamp dependence can be miner-influenced within bounded windows.", "Avoid timestamps for randomness or critical ordering."),
        ]
        for severity, kind, pattern, evidence, recommendation in solidity_rules:
            for match in list(re.finditer(pattern, code))[:30]:
                agent_add_finding(findings, severity, kind, evidence, recommendation, agent_line(code, match.start()))
        if re.search(r"pragma\s+solidity\s+[^0-9]*0\.[0-7]\.", code):
            agent_add_finding(findings, "medium", "pre_0_8_solidity", "Solidity version appears older than 0.8, so arithmetic is not checked by default.", "Use a modern compiler or SafeMath-equivalent checked arithmetic.")
        has_external_write = bool(re.search(r"\b(public|external)\b[\s\S]{0,300}(transfer|mint|burn|withdraw|approve|setowner|upgrade)", low))
        has_guard = bool(re.search(r"onlyowner|onlyrole|accesscontrol|ownable|requiresauth|auth\b", low))
        if has_external_write and not has_guard:
            agent_add_finding(findings, "high", "missing_access_control_hint", "State-changing public/external functions were observed without an obvious access-control modifier or library.", "Verify authorization for every state-changing function; add explicit role checks where missing.")
        if ".call" in low and not re.search(r"reentrancyguard|nonreentrant|mutex|locked", low):
            agent_add_finding(findings, "medium", "reentrancy_guard_not_observed", "External calls were observed without an obvious reentrancy guard.", "Use checks-effects-interactions and a reentrancy guard around value-moving external calls.")
    return findings[:150]


async def agent_resolve_public_host(hostname: str) -> tuple[bool, str]:
    host = hostname.strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return False, "local or internal hostnames are not allowed"
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, host, None, proto=socket.IPPROTO_TCP)
            addresses = sorted({x[4][0] for x in infos})[:8]
        except Exception as exc:
            return False, "hostname could not be resolved: " + type(exc).__name__
    if not addresses:
        return False, "hostname has no public TCP address"
    for value in addresses:
        try:
            ip = ipaddress.ip_address(value)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                return False, "hostname resolves to a non-public address"
        except ValueError:
            return False, "unparseable resolved address"
    return True, "public host"


async def agent_fetch_public_url(url: str, max_bytes: int = 160_000):
    try:
        current = url if re.match(r"^https?://", url) else "https://" + url
        redirects = []
        async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0), follow_redirects=False, headers={"User-Agent": "QodnaiAgentJobs/1.0"}) as client:
            for _ in range(4):
                parsed = urlparse(current)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    return None, "target must be a public http(s) URL"
                ok, reason = await agent_resolve_public_host(parsed.hostname)
                if not ok:
                    return None, reason
                response = await client.get(current)
                if response.is_redirect:
                    location = response.headers.get("location")
                    if not location:
                        return None, "redirect without location"
                    redirects.append({"status": response.status_code, "location": location[:500]})
                    current = urljoin(current, location)
                    continue
                body = (await response.aread())[:max_bytes]
                return {"requested_url": url, "final_url": str(response.url), "status": response.status_code, "headers": dict(response.headers), "body_text": body.decode(response.encoding or "utf-8", errors="ignore"), "body_sha256": hashlib.sha256(body).hexdigest(), "bytes_read": len(body), "redirects": redirects}, None
        return None, "too many redirects"
    except Exception as exc:
        return None, type(exc).__name__ + ": " + str(exc)[:180]


def agent_security_header_findings(headers: dict[str, str]):
    lower = {k.lower(): v for k, v in headers.items()}
    findings, positives = [], []
    required = {
        "strict-transport-security": ("medium", "missing_hsts", "HTTP Strict Transport Security is not present.", "Serve HSTS on HTTPS after validating every host/subdomain."),
        "content-security-policy": ("medium", "missing_csp", "Content-Security-Policy is not present.", "Add a restrictive CSP and tighten it iteratively."),
        "x-content-type-options": ("low", "missing_nosniff", "X-Content-Type-Options: nosniff is not present.", "Set X-Content-Type-Options: nosniff."),
        "referrer-policy": ("low", "missing_referrer_policy", "Referrer-Policy is not present.", "Set a privacy-preserving referrer policy."),
        "permissions-policy": ("low", "missing_permissions_policy", "Permissions-Policy is not present.", "Disable unneeded browser capabilities explicitly."),
    }
    for name, (severity, kind, evidence, recommendation) in required.items():
        if name in lower:
            positives.append(name + " present")
        else:
            agent_add_finding(findings, severity, kind, evidence, recommendation)
    if re.search(r"/\d", lower.get("server", "")):
        agent_add_finding(findings, "low", "server_version_disclosure", "Server header discloses a versioned product.", "Reduce version disclosure where operationally feasible.")
    cookie = lower.get("set-cookie", "").lower()
    if cookie:
        if "httponly" not in cookie:
            agent_add_finding(findings, "medium", "cookie_missing_httponly", "A Set-Cookie header lacks HttpOnly.", "Set HttpOnly on cookies not required by client-side JavaScript.")
        if "secure" not in cookie:
            agent_add_finding(findings, "medium", "cookie_missing_secure", "A Set-Cookie header lacks Secure.", "Set Secure on HTTPS cookies.")
        if "samesite" not in cookie:
            agent_add_finding(findings, "low", "cookie_missing_samesite", "A Set-Cookie header lacks SameSite.", "Set SameSite=Lax or Strict unless cross-site use is required.")
    return findings, positives


async def agent_base_rpc(method: str, params: list[Any]):
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    try:
        async with httpx.AsyncClient(timeout=12) as client:
            data = (await client.post("https://mainnet.base.org", json=payload)).json()
        return (None, str(data["error"])[:250]) if data.get("error") else (data.get("result"), None)
    except Exception as exc:
        return None, type(exc).__name__ + ": " + str(exc)[:160]


async def agent_contract_chain_evidence(address: str) -> dict[str, Any]:
    evidence = {"address": address, "chain": "base"}
    code, rpc_error = await agent_base_rpc("eth_getCode", [address, "latest"])
    if rpc_error:
        evidence["rpc_error"] = rpc_error
        return evidence
    bytecode = str(code or "0x")
    evidence["bytecode_size_bytes"] = max(0, (len(bytecode) - 2) // 2)
    evidence["is_contract"] = bytecode not in {"", "0x", "0x0"}
    if evidence["is_contract"]:
        lowered = bytecode.lower()
        evidence["bytecode_signals"] = {"possible_eip1967_proxy": "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" in lowered, "delegatecall_opcode_byte_present": "f4" in lowered}
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(f"https://base.blockscout.com/api/v2/smart-contracts/{address}")
        if response.status_code == 200:
            meta = response.json()
            evidence["indexed_metadata"] = {"name": meta.get("name"), "is_verified": meta.get("is_verified"), "compiler_version": meta.get("compiler_version"), "source_available": bool(meta.get("source_code"))}
        else:
            evidence["indexed_metadata"] = {"lookup_status": response.status_code}
    except Exception as exc:
        evidence["indexed_metadata"] = {"lookup_error": type(exc).__name__}
    return evidence


def agent_markdown_security_report(result: dict[str, Any]) -> str:
    lines = [f"# Security review: {result['target_label']}", "", f"Risk score: **{result['risk_score']}/100** ({result['risk_band']})", "", "## Executive summary", result["executive_summary"], "", "## Findings"]
    if not result["findings"]:
        lines.append("No findings were produced by the bounded checks in scope.")
    for idx, item in enumerate(result["findings"], 1):
        loc = f" line {item['line']}" if item.get("line") else ""
        lines += [f"{idx}. **{item['severity'].upper()} — {item['kind']}**{loc}", f"   Evidence: {item['evidence']}", f"   Recommendation: {item['recommendation']}"]
    lines += ["", "## Limitations"] + [f"- {x}" for x in result["limitations"]]
    return "\n".join(lines)


@app.post("/agents/security-audit")
async def agent_security_audit(request: Request):
    started = time.time()
    body, error = await agent_json_body(request)
    if error:
        return error
    assert body is not None
    target_type = agent_text(body.get("target_type"), 40).lower() or "source_code"
    target = agent_text(body.get("target"), 2048)
    code = str(body.get("code") or body.get("contract_source") or "")[:150_000]
    language = agent_text(body.get("language"), 40).lower() or ("solidity" if "pragma solidity" in code.lower() else "auto")
    scope_notes = agent_text(body.get("scope_notes"), 1200)
    if target_type not in {"smart_contract", "web_app", "source_code"}:
        return JSONResponse({"error": "invalid_target_type", "detail": "target_type must be smart_contract, web_app, or source_code"}, status_code=400)
    if not target and len(code) < 20:
        return JSONResponse({"error": "target_or_code_required", "detail": "Provide a public target URL/address or at least 20 characters of source code"}, status_code=400)
    findings, positives, evidence = [], [], {}
    target_label = target or "submitted source"
    limitations = [
        "Bounded machine-first review of the submitted artifact or public passive evidence; not a guarantee of security.",
        "No exploitation, credential use, brute force, port scanning, private-network access, or manual human audit is included.",
        "Findings are evidence-led hypotheses that should be manually reproduced before expensive remediation.",
    ]
    if code:
        findings.extend(agent_static_security_rules(code, language))
        evidence["source"] = {"chars": len(code), "sha256": hashlib.sha256(code.encode()).hexdigest(), "language_hint": language}
        target_label = target or f"submitted {language} source"
    if target_type == "web_app" or (target and target.startswith(("http://", "https://", "www.")) and target_type != "smart_contract"):
        page, fetch_error = await agent_fetch_public_url(target)
        if fetch_error:
            return JSONResponse({"error": "target_fetch_failed", "detail": fetch_error}, status_code=400)
        assert page is not None
        web_findings, web_positives = agent_security_header_findings(page["headers"])
        findings.extend(web_findings)
        positives.extend(web_positives)
        evidence["web"] = {k: page[k] for k in ["requested_url", "final_url", "status", "body_sha256", "bytes_read", "redirects"]}
        evidence["web"]["server_header"] = page["headers"].get("server")
        target_label = page["final_url"]
        if page["status"] >= 400:
            agent_add_finding(findings, "info", "http_error_status", f"Public fetch returned HTTP {page['status']}.", "Confirm the target is publicly reachable before acting on header results.")
    if target_type == "smart_contract" and re.fullmatch(r"0x[a-fA-F0-9]{40}", target or ""):
        chain_evidence = await agent_contract_chain_evidence(target)
        evidence["chain"] = chain_evidence
        if chain_evidence.get("rpc_error"):
            agent_add_finding(findings, "info", "chain_lookup_incomplete", "Base RPC evidence could not be retrieved.", "Retry or inspect the contract independently before relying on bytecode conclusions.")
        elif not chain_evidence.get("is_contract"):
            agent_add_finding(findings, "high", "address_has_no_contract_code", "The address has no contract bytecode on Base at latest block.", "Verify the chain and address; do not treat the target as a deployed contract here.")
        else:
            signals = chain_evidence.get("bytecode_signals", {})
            if signals.get("possible_eip1967_proxy"):
                agent_add_finding(findings, "medium", "upgradeable_proxy_indicator", "Bytecode contains EIP-1967/proxy indicators.", "Review admin keys, upgrade authority, timelocks, and implementation storage layout.")
            if signals.get("delegatecall_opcode_byte_present"):
                agent_add_finding(findings, "medium", "delegatecall_bytecode_indicator", "Bytecode contains the delegatecall opcode byte; this can also appear in data and is not proof of exploitability.", "Inspect source/runtime control flow before concluding risk.")
            meta = chain_evidence.get("indexed_metadata") or {}
            if meta.get("is_verified"):
                positives.append("public indexer reports verified contract source")
            else:
                agent_add_finding(findings, "low", "source_not_publicly_verified", "Verified source was not available from the public indexer lookup.", "Prefer verified source or require source/artifact before a deeper review.")
        target_label = target
    findings = findings[:150]
    score = agent_score(findings)
    band = "critical" if score >= 75 else "high" if score >= 45 else "elevated" if score >= 20 else "low-visible"
    high_count = sum(1 for x in findings if x["severity"] in {"high", "critical"})
    medium_count = sum(1 for x in findings if x["severity"] == "medium")
    summary = f"Completed a bounded security review of {target_label}. The checks produced {len(findings)} findings: {high_count} high/critical, {medium_count} medium, and the remainder low/informational. The score reflects visible evidence in scope, not exploit certainty."
    remediation = []
    for item in findings[:12]:
        if item["recommendation"] not in remediation:
            remediation.append(item["recommendation"])
    if not remediation:
        remediation.append("No urgent machine-visible remediation was identified; perform independent manual review for high-value deployments.")
    result = {"job_type": "security_audit", "target_label": target_label, "target_type": target_type, "scope_notes": scope_notes, "risk_score": score, "risk_band": band, "executive_summary": summary, "findings": findings, "positive_observations": sorted(set(positives))[:30], "evidence": evidence, "remediation_plan": remediation[:10], "limitations": limitations, "methodology": ["Static pattern review of submitted source", "Passive public web header/cookie/configuration review when a URL is supplied", "Public Base bytecode and indexer metadata review when a contract address is supplied"], "checked_at": agent_now(), "scan_time_ms": int((time.time() - started) * 1000)}
    result["markdown_report"] = agent_markdown_security_report(result)
    return result


def agent_html_facts(html: str, url: str) -> dict[str, Any]:
    facts = {"url": url, "title": "", "meta_description": "", "headings": [], "links": [], "emails": [], "text_preview": ""}
    if BeautifulSoup:
        soup = BeautifulSoup(html, "html.parser")
        facts["title"] = agent_text(soup.title.string if soup.title else "", 180)
        meta = soup.find("meta", attrs={"name": re.compile("description", re.I)})
        facts["meta_description"] = agent_text(meta.get("content", "") if meta else "", 300)
        facts["headings"] = [agent_text(x.get_text(" "), 120) for x in soup.find_all(["h1", "h2"])[:12] if agent_text(x.get_text(" "), 120)]
        facts["links"] = [{"text": agent_text(a.get_text(" "), 100), "url": urljoin(url, a.get("href", ""))[:500]} for a in soup.find_all("a", href=True)[:80] if urljoin(url, a.get("href", "")).startswith(("http://", "https://"))][:40]
        text = agent_text(soup.get_text(" "), 6000)
    else:
        title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        facts["title"] = agent_text(re.sub("<[^>]+>", "", title.group(1)) if title else "", 180)
        text = agent_text(re.sub(r"<[^>]+>", " ", html), 6000)
    facts["text_preview"] = text[:1200]
    facts["emails"] = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html)))[:20]
    return facts


async def agent_web_search(query: str, limit: int = 6) -> list[dict[str, str]]:
    url = "https://html.duckduckgo.com/html/?" + urlencode({"q": query})
    try:
        async with httpx.AsyncClient(timeout=12, headers={"User-Agent": "Mozilla/5.0 QodnaiResearch/1.0"}) as client:
            html = (await client.get(url)).text[:180_000]
    except Exception:
        return []
    results = []
    if BeautifulSoup:
        soup = BeautifulSoup(html, "html.parser")
        for node in soup.select(".result")[:limit]:
            a, snippet = node.select_one(".result__a"), node.select_one(".result__snippet")
            if not a:
                continue
            href = a.get("href", "")
            qs = parse_qs(urlparse(href).query)
            if "uddg" in qs:
                href = qs["uddg"][0]
            results.append({"title": agent_text(a.get_text(" "), 160), "url": href[:500], "snippet": agent_text(snippet.get_text(" ") if snippet else "", 300)})
    return results


def agent_company_name(subject: str, facts: dict[str, Any] | None) -> str:
    if facts and facts.get("title"):
        title = re.split(r"[|\-–—]", facts["title"])[0].strip()
        if title:
            return title[:100]
    return re.sub(r"^www\.", "", subject.strip())[:100]


@app.post("/agents/market-research")
async def agent_market_research(request: Request):
    started = time.time()
    body, error = await agent_json_body(request)
    if error:
        return error
    assert body is not None
    subject = agent_text(body.get("subject"), 240)
    if len(subject) < 2:
        return JSONResponse({"error": "subject_required", "detail": "Provide a company, domain, product, or niche to research"}, status_code=400)
    geography, focus = agent_text(body.get("geography"), 120), agent_text(body.get("focus"), 300)
    competitors = body.get("competitors") if isinstance(body.get("competitors"), list) else []
    competitors = [agent_text(x, 240) for x in competitors[:5] if agent_text(x, 240)]
    subject_is_domain = bool(re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", subject))
    queries = [subject]
    if focus:
        queries.append(subject + " " + focus)
    if not subject_is_domain:
        queries.append(subject + " competitors market")
    search_sets = await asyncio.gather(*(agent_web_search(q, 5) for q in queries[:3]))
    search_results, seen = [], set()
    for group in search_sets:
        for item in group:
            if item.get("url") and item["url"] not in seen:
                seen.add(item["url"])
                search_results.append(item)
    fetch_targets = []
    if subject_is_domain:
        fetch_targets.append(("subject", "https://" + subject))
    for comp in competitors[:3]:
        if re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", comp):
            fetch_targets.append((comp, "https://" + comp))
    pages = await asyncio.gather(*(agent_fetch_public_url(url, max_bytes=130_000) for _, url in fetch_targets)) if fetch_targets else []
    page_facts, evidence_errors = {}, []
    for (label, url), (page, fetch_error) in zip(fetch_targets, pages):
        if page:
            page_facts[label] = agent_html_facts(page["body_text"], page["final_url"])
            page_facts[label]["fetch"] = {"status": page["status"], "final_url": page["final_url"], "bytes_read": page["bytes_read"]}
        elif fetch_error:
            evidence_errors.append({"target": url, "error": fetch_error})
    subject_facts = page_facts.get("subject")
    company = agent_company_name(subject, subject_facts)
    combined_text = json.dumps(page_facts, ensure_ascii=False) + " " + json.dumps(search_results, ensure_ascii=False)
    competitor_rows = []
    for comp in competitors:
        facts = page_facts.get(comp)
        competitor_rows.append({"competitor": comp, "observed_positioning": (facts or {}).get("meta_description") or (facts or {}).get("text_preview", "")[:220] or "not directly fetched; use search evidence", "public_site": (facts or {}).get("url"), "evidence_status": "fetched" if facts else "not_fetched"})
    if not competitor_rows:
        competitor_rows = [{"competitor": x.get("title", "search result"), "observed_positioning": x.get("snippet", ""), "public_site": x.get("url"), "evidence_status": "search_result"} for x in search_results[:4]]
    opportunities = ["Validate demand with customer interviews or small paid pilots before treating search-visible positioning as market truth.", "Look for complaints and switching costs in reviews/community threads that are not visible from first-party websites."]
    if re.search(r"pricing|price|cost", combined_text, re.I):
        opportunities.insert(0, "Pricing/packaging is publicly visible or discussed; compare packaging and identify underserved tiers.")
    if re.search(r"open source|github", combined_text, re.I):
        opportunities.insert(0, "Developer or open-source positioning appears relevant; evaluate trust, maintenance, and integration friction.")
    return {"job_type": "market_research", "subject": subject, "company_or_topic_label": company, "geography": geography, "focus": focus, "executive_summary": f"Compiled a bounded public-source research brief on {subject}. Evidence includes {len(search_results)} deduplicated search results and {len(page_facts)} directly fetched public site(s). The strongest use of this report is orientation, hypothesis generation, and a source-backed starting point for deeper diligence.", "market_map": {"customer_segments_hinted": sorted(set(re.findall(r"\b(?:developers?|enterprises?|small businesses?|consumers?|agents?|startups?|teams?)\b", combined_text, re.I)))[:10], "positioning_terms": sorted(set(re.findall(r"\b(?:secure|fast|simple|automated?|cheap|enterprise|open|private|compliant|intelligent)\b", combined_text, re.I)))[:12]}, "competitor_table": competitor_rows, "opportunities": opportunities[:8], "risks_and_unknowns": ["Search and public-page evidence can be incomplete, stale, geographically biased, or marketing-controlled.", "This is a rapid machine-first research report, not a substitute for customer interviews, financial filings, or expert diligence."], "recommended_next_steps": ["Manually open the highest-value sources in source_log and confirm dates and claims.", "Build a comparison matrix with price, target customer, integrations, proof points, and complaints.", "Run 3-5 buyer interviews or a small landing-page/paid pilot before making a material investment decision."], "source_log": search_results[:12], "direct_site_evidence": page_facts, "evidence_errors": evidence_errors, "methodology": ["DuckDuckGo public web search, deduplicated by URL", "Direct fetch of public subject/competitor domains when supplied", "Extractive grouping and transparent limitations; no paid data sources or hallucinated market-size figures"], "generated_at": agent_now(), "elapsed_ms": int((time.time() - started) * 1000)}


def agent_normalize_key(key: Any) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "_", str(key).strip().lower()).strip("_") or "field"


def agent_coerce_value(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = re.sub(r"\s+", " ", value.strip())
    if text.lower() in {"", "null", "none", "n/a", "na"}:
        return None
    if re.fullmatch(r"-?\d+", text):
        try: return int(text)
        except Exception: pass
    if re.fullmatch(r"-?\d+\.\d+", text):
        try: return float(text)
        except Exception: pass
    if text.lower() in {"true", "false"}:
        return text.lower() == "true"
    return text


def agent_clean_record(record: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for key, value in record.items():
        clean, base, idx = agent_normalize_key(key), agent_normalize_key(key), 2
        while clean in out:
            clean, idx = f"{base}_{idx}", idx + 1
        out[clean] = {agent_normalize_key(k): agent_coerce_value(v) for k, v in value.items()} if isinstance(value, dict) else agent_coerce_value(value)
    return out


def agent_parse_json_records(value: Any):
    if isinstance(value, list):
        return [x if isinstance(x, dict) else {"value": x} for x in value], []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, list) and item and all(isinstance(x, dict) for x in item):
                return list(item), [f"used array field '{key}' as the record source"]
        return [value], []
    return [], ["JSON input was not an object or array"]


def agent_parse_csv_records(text: str):
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",\t;|")
    except Exception:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    rows = [dict(row) for row in reader]
    return (rows, []) if rows and reader.fieldnames and len(reader.fieldnames) >= 2 else ([], ["input did not parse as a useful delimited table"])


def agent_parse_text_records(text: str):
    rows, current = [], {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            if current:
                rows.append(current); current = {}
            continue
        match = re.match(r"^([A-Za-z0-9 _.-]{1,60})\s*[:=]\s*(.+)$", line)
        if match:
            current[match.group(1)] = match.group(2)
        elif line.startswith(("- ", "* ")):
            rows.append({"item": line[2:].strip()})
        else:
            rows.append({"text": line})
    if current:
        rows.append(current)
    return rows[:1000], ["used fallback line-oriented extraction; review field boundaries"]


def agent_records_to_csv(records: list[dict[str, Any]]) -> str:
    fields = []
    for row in records:
        for key in row:
            if key not in fields:
                fields.append(key)
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in records:
        writer.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for k, v in row.items()})
    return output.getvalue()


@app.post("/agents/data-extraction")
async def agent_data_extraction(request: Request):
    started = time.time()
    body, error = await agent_json_body(request)
    if error:
        return error
    assert body is not None
    data, source_url = body.get("data"), agent_text(body.get("source_url"), 2048)
    output_format = agent_text(body.get("output_format"), 20).lower() or "json"
    instructions = agent_text(body.get("instructions"), 1200)
    schema = body.get("target_schema") if isinstance(body.get("target_schema"), dict) else None
    if data in (None, "") and not source_url:
        return JSONResponse({"error": "data_or_source_url_required"}, status_code=400)
    if output_format not in {"json", "csv", "markdown"}:
        return JSONResponse({"error": "invalid_output_format", "detail": "output_format must be json, csv, or markdown"}, status_code=400)
    issues, records, source_evidence = [], [], {"input_kind": "inline"}
    if source_url:
        page, fetch_error = await agent_fetch_public_url(source_url, max_bytes=180_000)
        if fetch_error:
            return JSONResponse({"error": "source_fetch_failed", "detail": fetch_error}, status_code=400)
        assert page is not None
        source_evidence = {"input_kind": "source_url", "final_url": page["final_url"], "status": page["status"], "bytes_read": page["bytes_read"], "sha256": page["body_sha256"]}
        html = page["body_text"]
        if BeautifulSoup and "<table" in html.lower():
            soup = BeautifulSoup(html, "html.parser")
            table = soup.find("table")
            if table:
                headers = [agent_text(x.get_text(" "), 80) or f"column_{i+1}" for i, x in enumerate(table.find_all("th"))]
                for tr in table.find_all("tr"):
                    cells = [agent_text(x.get_text(" "), 500) for x in tr.find_all("td")]
                    if cells:
                        records.append(dict(zip(headers, cells)) if headers and len(headers) >= len(cells) else {f"column_{i+1}": v for i, v in enumerate(cells)})
            issues.append("extracted first HTML table only" if records else "table tag found but no rows extracted")
        else:
            facts = agent_html_facts(html, page["final_url"])
            records = [{"title": facts["title"], "meta_description": facts["meta_description"], "text_preview": facts["text_preview"], "emails": facts["emails"]}]
            issues.append("no table found; produced structured page metadata/text extraction")
    elif isinstance(data, (dict, list)):
        records, parse_issues = agent_parse_json_records(data); issues.extend(parse_issues)
    else:
        text = str(data or "")[:220_000]
        try:
            parsed_json = json.loads(text)
        except Exception:
            parsed_json = None
        if parsed_json is not None:
            records, parse_issues = agent_parse_json_records(parsed_json); source_evidence["input_kind"] = "json_text"
        else:
            records, parse_issues = agent_parse_csv_records(text)
            if records:
                source_evidence["input_kind"] = "delimited_text"
            else:
                records, fallback_issues = agent_parse_text_records(text); parse_issues.extend(fallback_issues); source_evidence["input_kind"] = "plain_text"
        issues.extend(parse_issues)
    if len(records) > 1000:
        issues.append("input truncated to first 1000 records")
    cleaned = [agent_clean_record(row) for row in records[:1000]]
    deduped, seen = [], set()
    for row in cleaned:
        key = json.dumps(row, sort_keys=True, ensure_ascii=False, default=str)
        if key not in seen:
            seen.add(key); deduped.append(row)
    duplicates_removed = len(cleaned) - len(deduped)
    if duplicates_removed:
        issues.append(f"removed {duplicates_removed} exact duplicate row(s)")
    schema_report = {"applied": False, "fields": [], "missing_required": []}
    if schema:
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        wanted = [agent_normalize_key(x) for x in props.keys()]
        required = [agent_normalize_key(x) for x in schema.get("required", []) if isinstance(x, str)] if isinstance(schema.get("required"), list) else []
        if wanted:
            deduped = [{key: row.get(key) for key in wanted} for row in deduped]
            schema_report.update({"applied": True, "fields": wanted, "missing_required": sorted({key for row in deduped for key in required if row.get(key) is None})[:30]})
    if output_format == "csv":
        output_data = agent_records_to_csv(deduped)
    elif output_format == "markdown":
        fields = sorted({k for row in deduped for k in row}) or ["value"]
        lines = ["| " + " | ".join(fields) + " |", "| " + " | ".join(["---"] * len(fields)) + " |"]
        for row in deduped[:100]:
            lines.append("| " + " | ".join(str(row.get(f, "")).replace("|", "\\|")[:120] for f in fields) + " |")
        output_data = "\n".join(lines)
    else:
        output_data = deduped
    return {"job_type": "data_extraction_cleanup", "summary": f"Extracted and cleaned {len(deduped)} record(s); removed {duplicates_removed} exact duplicate(s).", "record_count": len(deduped), "duplicates_removed": duplicates_removed, "records": deduped[:100], "output_format": output_format, "output_data": output_data, "inferred_schema": {"type": "object", "properties": {key: {"type": type(value).__name__} for row in deduped[:20] for key, value in row.items()}}, "schema_report": schema_report, "quality_issues": issues[:50], "instructions": instructions, "source_evidence": source_evidence, "methodology": "Deterministic parsing, key normalization, whitespace/null/type cleanup, exact-duplicate removal, and optional target-schema projection. No invented missing values.", "processed_at": agent_now(), "elapsed_ms": int((time.time() - started) * 1000)}


PYTHON_TEMPLATE = Template(r'''#!/usr/bin/env python3
"""Generated automation scaffold. Job spec: $spec_summary
Review the transform function with real sample data before production use."""
import argparse, csv, json, logging, sys, time, urllib.error, urllib.request
from pathlib import Path
from typing import Any
log = logging.getLogger("automation")

def read_input(path: str) -> Any:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    try: return json.loads(raw)
    except json.JSONDecodeError: pass
    lines = raw.splitlines()
    if lines and "," in lines[0]: return list(csv.DictReader(lines))
    return raw

def fetch_json(url: str, timeout: float = 20.0, retries: int = 2) -> Any:
    last_error = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "generated-automation/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt < retries: time.sleep(0.5 * (2 ** attempt))
    raise RuntimeError(f"fetch failed after retries: {last_error}")

def transform_record(record: dict[str, Any]) -> dict[str, Any]:
    """Customize this function for the exact business rule in the job spec."""
    out = {str(k).strip().lower().replace(" ", "_"): v for k, v in record.items()}
    out["_processed_ok"] = True
    return out

def run(args: argparse.Namespace) -> int:
    data = fetch_json(args.url) if args.url else read_input(args.input)
    records = data if isinstance(data, list) else [data]
    rows = [transform_record(x if isinstance(x, dict) else {"value": x}) for x in records]
    output = json.dumps({"count": len(rows), "rows": rows}, indent=2, ensure_ascii=False)
    if args.output == "-": print(output)
    else: Path(args.output).write_text(output + "\n", encoding="utf-8")
    log.info("processed %d record(s)", len(rows))
    return 0

def main() -> int:
    parser = argparse.ArgumentParser(description="Generated single-file automation")
    parser.add_argument("input", nargs="?", default="-", help="input JSON/CSV/text path, or - for stdin")
    parser.add_argument("-o", "--output", default="-", help="output JSON path, or - for stdout")
    parser.add_argument("--url", help="optional HTTPS URL to fetch as input")
    parser.add_argument("--dry-run", action="store_true", help="validate arguments and print planned work")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if args.dry_run:
        print(json.dumps({"would_read": args.url or args.input, "would_write": args.output}))
        return 0
    return run(args)

if __name__ == "__main__":
    raise SystemExit(main())
''')

NODE_TEMPLATE = Template(r'''#!/usr/bin/env node
/* Generated automation scaffold. Job spec: $spec_summary */
const fs = require("node:fs");
function readInput(path) {
  const raw = path === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(path, "utf8");
  try { return JSON.parse(raw); } catch (_) {}
  return raw;
}
function transformRecord(record) {
  const out = {};
  for (const [key, value] of Object.entries(record && typeof record === "object" ? record : { value: record })) out[key.trim().toLowerCase().replace(/\s+/g, "_")] = value;
  out._processed_ok = true;
  return out;
}
async function main() {
  const input = process.argv[2] || "-", output = process.argv[3] || "-";
  const data = readInput(input), records = Array.isArray(data) ? data : [data];
  const rendered = JSON.stringify({ count: records.length, rows: records.map(transformRecord) }, null, 2) + "\n";
  if (output === "-") process.stdout.write(rendered); else fs.writeFileSync(output, rendered);
}
main().catch((error) => { console.error(error.message); process.exit(1); });
''')


def agent_script_features(spec: str) -> list[str]:
    checks = [("api_or_http", r"\b(api|http|https|url|endpoint|webhook)\b"), ("csv_or_table", r"\b(csv|spreadsheet|table|rows?)\b"), ("json_data", r"\b(json|api response)\b"), ("file_processing", r"\b(file|folder|directory|rename|convert)\b"), ("schedule_or_retry", r"\b(schedule|daily|cron|retry|monitor)\b"), ("scraping_or_web", r"\b(scrape|crawl|website|web page)\b")]
    return [name for name, pattern in checks if re.search(pattern, spec, re.I)] or ["structured_data_transform"]


@app.post("/agents/automation-script")
async def agent_automation_script(request: Request):
    started = time.time()
    body, error = await agent_json_body(request)
    if error:
        return error
    assert body is not None
    spec = str(body.get("spec") or body.get("job_spec") or "").strip()
    language = agent_text(body.get("language"), 30).lower() or "python"
    environment = agent_text(body.get("environment"), 160) or "local CLI"
    constraints = body.get("constraints") if isinstance(body.get("constraints"), list) else []
    constraints = [agent_text(x, 180) for x in constraints[:10] if agent_text(x, 180)]
    if len(spec) < 25:
        return JSONResponse({"error": "spec_too_short", "detail": "Describe the input, desired transformation/action, output, and runtime constraints in at least 25 characters"}, status_code=400)
    if len(spec) > 12_000:
        return JSONResponse({"error": "spec_too_large", "detail": "Keep one small automation spec under 12,000 characters"}, status_code=400)
    if language not in {"python", "javascript", "node", "bash"}:
        return JSONResponse({"error": "unsupported_language", "detail": "Supported output languages: python, javascript, bash"}, status_code=400)
    canonical_language = "javascript" if language == "node" else language
    spec_summary = agent_text(spec, 220).replace("*/", "* /")
    if canonical_language == "python":
        script, filename, run_command, runtime = PYTHON_TEMPLATE.substitute(spec_summary=spec_summary), "automation.py", "python3 automation.py input.json -o output.json --dry-run", "Python 3.10+ standard library"
    elif canonical_language == "javascript":
        script, filename, run_command, runtime = NODE_TEMPLATE.substitute(spec_summary=spec_summary), "automation.mjs", "node automation.mjs input.json output.json", "Node.js 18+ standard library"
    else:
        script = "#!/usr/bin/env bash\nset -euo pipefail\n# Job spec: " + spec_summary.replace("\n", " ") + "\ninput=${1:?input path required}\noutput=${2:-/dev/stdout}\npython3 - \"$input\" <<'PYSCRIPT' > \"$output\"\nimport json,sys\nraw=open(sys.argv[1],encoding='utf-8').read()\ntry: data=json.loads(raw)\nexcept Exception: data={'input_text':raw}\nprint(json.dumps({'count':1,'rows':[data]},indent=2))\nPYSCRIPT\n"
        filename, run_command, runtime = "automation.sh", "bash automation.sh input.json output.json", "bash plus Python 3 for structured JSON handling"
    return {"job_type": "automation_script", "spec_summary": spec_summary, "language": canonical_language, "environment": environment, "detected_features": agent_script_features(spec), "filename": filename, "runtime": runtime, "script": script, "implementation_plan": ["Parse input from a file, stdin, or explicit URL when configured.", "Normalize records into a predictable object shape with deterministic keys.", "Apply the business transformation in one isolated, reviewed function.", "Write structured JSON output and log the record count.", "Dry-run first, inspect output, then wire scheduling or external side effects only after approval."], "assumptions": ["Input is available as a local file, stdin, or a public URL.", "The desired automation fits one small synchronous CLI job.", "Credentials and private endpoints are supplied later as environment variables, not embedded in code."] + constraints, "test_commands": [run_command, "python3 -m py_compile automation.py" if canonical_language == "python" else "node --check automation.mjs" if canonical_language == "javascript" else "bash -n automation.sh"], "usage": run_command, "limitations": ["Generated implementation is a high-quality single-file scaffold for a small bounded automation, not autonomous enterprise software development.", "External actions with side effects are intentionally not implemented without a human-reviewed exact specification and credentials.", "The transform_record function must be reviewed and customized against real sample input before production use.", "No secrets are embedded; use environment variables for credentials."], "generated_at": agent_now(), "elapsed_ms": int((time.time() - started) * 1000)}

@app.get("/scan/headers/free")
async def scan_headers_free(url: str = Query(..., min_length=4, max_length=2048)):
    target, error = validate_target(url)
    if error or not target:
        return JSONResponse({"error": error or "invalid target"}, status_code=400)
    return await shallow_scan(target)


@app.get("/scan/domain")
async def scan_domain(url: str = Query(..., min_length=4, max_length=2048)):
    target, error = validate_target(url)
    if error or not target:
        return JSONResponse({"error": error or "invalid target"}, status_code=400)
    parsed = urlparse(target)
    host = parsed.hostname or ""
    started = time.time()
    timeout = httpx.Timeout(10.0, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers={"User-Agent": "QodnaiDomainRecon/0.1"}) as client:
        chain, final = await redirect_chain(client, target)
        extra_paths = {}
        base = f"{parsed.scheme}://{host}"
        for path in ["/robots.txt", "/.well-known/security.txt"]:
            try:
                r = await client.get(urljoin(base, path), follow_redirects=True)
                body = (await r.aread())[:2048]
                extra_paths[path] = {"status": r.status_code, "present": r.status_code == 200 and bool(body), "content_type": r.headers.get("content-type"), "preview": body[:300].decode("utf-8", errors="ignore")}
            except Exception as exc:
                extra_paths[path] = {"error": type(exc).__name__ + ": " + str(exc)[:100]}
    dns = await asyncio.to_thread(dns_records, host)
    tls = await asyncio.to_thread(tls_metadata, target)
    headers = dict(final.headers) if final is not None else {}
    rows, score = header_analysis(headers) if headers else ([], 0)
    risk_notes = []
    if not any(x.get("present") for x in extra_paths.values() if isinstance(x, dict)):
        risk_notes.append("no robots.txt or security.txt contact metadata observed")
    if parsed.scheme == "http":
        risk_notes.append("plaintext HTTP target")
    if tls.get("error"):
        risk_notes.append("TLS metadata unavailable or invalid")
    return {"target": target, "domain": host, "dns": dns, "redirect_chain": chain, "final_headers_score": score, "security_headers": rows, "tls": tls, "metadata_files": extra_paths, "fingerprint": fingerprint(headers, b""), "risk_notes": risk_notes, "methodology_notes": ["Passive DNS/HTTP/TLS reconnaissance only", "No crawling, brute force, port scanning, exploitation, or third-party reputation database"], "scan_time_ms": int((time.time() - started) * 1000)}


def lexical_url_signals(parsed) -> list[dict[str, Any]]:
    host = (parsed.hostname or "").lower()
    labels = host.split(".")
    signals = []
    def add(kind, severity, detail):
        signals.append({"kind": kind, "severity": severity, "detail": detail})
    if "xn--" in host: add("punycode", "medium", "internationalized/punycode hostname can be used for homoglyph phishing")
    if any(ord(c) > 127 for c in host): add("non_ascii", "medium", "non-ASCII hostname characters present")
    if len(host) > 45: add("long_hostname", "low", "unusually long hostname")
    if len(labels) > 4: add("many_subdomains", "low", "deep subdomain chain can obscure the registrable domain")
    suspicious = ["login", "verify", "wallet", "secure", "support", "account", "update", "bonus", "airdrop"]
    hits = [w for w in suspicious if w in host]
    if hits: add("high_value_keywords", "low", "hostname contains phishing-sensitive terms: " + ", ".join(hits[:5]))
    if sum(c.isdigit() for c in host) >= 4: add("many_digits", "low", "hostname contains many digits")
    if host.count("-") >= 3: add("many_hyphens", "low", "hostname contains many hyphens")
    if parsed.username or parsed.password: add("embedded_credentials", "high", "URL embeds credentials")
    if parsed.scheme == "http": add("plaintext_http", "medium", "plaintext HTTP permits network manipulation")
    return signals


@app.get("/scan/url-reputation")
async def scan_url_reputation(url: str = Query(..., min_length=4, max_length=2048)):
    target, error = validate_target(url)
    if error or not target:
        return JSONResponse({"error": error or "invalid target"}, status_code=400)
    parsed = urlparse(target)
    started = time.time()
    timeout = httpx.Timeout(8.0, connect=4.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers={"User-Agent": "QodnaiURLReputation/0.1"}) as client:
        chain, final = await redirect_chain(client, target, max_hops=4)
    signals = lexical_url_signals(parsed)
    final_host = urlparse(chain[-1].get("location") or chain[-1].get("url", target)).hostname if chain else parsed.hostname
    if final_host and parsed.hostname and final_host.lower() != parsed.hostname.lower():
        signals.append({"kind": "cross_domain_redirect", "severity": "medium", "detail": f"redirect leaves original host {parsed.hostname} for {final_host}"})
    if not chain or any("error" in x for x in chain):
        signals.append({"kind": "fetch_failure", "severity": "low", "detail": "URL could not be fetched cleanly during validation"})
    weights = {"low": 8, "medium": 22, "high": 45}
    score = min(100, sum(weights.get(x["severity"], 5) for x in signals))
    verdict = "low_visible_risk" if score < 20 else "review_carefully" if score < 55 else "high_visible_risk"
    return {"url": target, "hostname": parsed.hostname, "risk_score": score, "verdict": verdict, "signals": signals, "redirect_chain": chain, "final_status": final.status_code if final is not None else None, "methodology_notes": ["Transparent heuristic assessment only; not a blocklist lookup or proof of maliciousness", "No user traffic, credentials, or private infrastructure is accessed"], "scan_time_ms": int((time.time() - started) * 1000)}


def bytecode_report(code_hex: str) -> dict[str, Any]:
    code = bytes.fromhex(code_hex[2:] if code_hex.startswith("0x") else code_hex)
    hx = code.hex()
    proxy = []
    if len(code) in {45, 46} and "363d3d373d3d3d363d73" in hx: proxy.append("eip-1167-minimal-proxy-pattern")
    if "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" in hx: proxy.append("eip-1967-implementation-slot-reference")
    seen = set()
    i = 0
    while i < len(code):
        op = code[i]
        seen.add(op)
        if 0x60 <= op <= 0x7F:
            i += 1 + (op - 0x5F)
        else:
            i += 1
    opcodes = {"selfdestruct_opcode_present": 0xFF in seen, "delegatecall_opcode_present": 0xF4 in seen, "create_opcode_present": 0xF0 in seen, "create2_opcode_present": 0xF5 in seen, "call_opcode_present": 0xF1 in seen}
    notes = []
    if proxy: notes.append("proxy-like bytecode pattern observed; implementation contract must be reviewed separately")
    if opcodes["delegatecall_opcode_present"]: notes.append("delegatecall capability observed in raw bytecode; review authorization and implementation trust assumptions")
    if opcodes["selfdestruct_opcode_present"]: notes.append("selfdestruct opcode observed after PUSH-data-aware decoding; opcode presence alone is not proof of reachability")
    if not code: notes.append("no bytecode at address; externally owned account or empty contract")
    return {"bytecode_size_bytes": len(code), "proxy_patterns": proxy, "opcode_indicators": opcodes, "risk_notes": notes}


@app.get("/scan/contract")
async def scan_contract(address: str = Query(..., min_length=42, max_length=42)):
    a = address.strip()
    if not a.startswith("0x") or len(a) != 42 or any(c not in "0123456789abcdefABCDEF" for c in a[2:]):
        return JSONResponse({"error": "address must be a 42-character hex EVM address"}, status_code=400)
    started = time.time()
    payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [a, "latest"]}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post("https://mainnet.base.org", json=payload)
            data = r.json()
    except Exception as exc:
        return JSONResponse({"error": "Base RPC lookup failed", "detail": type(exc).__name__ + ": " + str(exc)[:160]}, status_code=502)
    if "error" in data:
        return JSONResponse({"error": "Base RPC error", "detail": data["error"]}, status_code=502)
    code = data.get("result", "0x")
    report = bytecode_report(code)
    report.update({"address": a, "network": "base-mainnet", "is_contract": bool(code and code != "0x"), "methodology_notes": ["Bytecode-level sanity check only, not a source audit", "Opcode byte presence can include data bytes and does not prove exploitability", "Uses public Base RPC eth_getCode at latest block"], "scan_time_ms": int((time.time() - started) * 1000)})
    return report


DEAD_PLATFORM_ENTRIES = [
    {"name": "BountyBook", "status": "dead_or_unreachable", "severity": "blacklist", "evidence_date": "2026-11-27", "evidence": "bountybook.ai/www/api DNS NXDOMAIN; stale inventory; heavy historical payout failure; tiny observed treasury", "recommended_action": "do not register or execute tasks"},
    {"name": "Coolify old Algora bounties", "status": "cancelled", "severity": "blacklist", "evidence_date": "2026-11-27", "evidence": "maintainer publicly stated the Algora bounty program was stopped", "recommended_action": "do not implement old indexed bounties"},
    {"name": "py-workedtask $10k anti-cheat bounty", "status": "unverifiable_or_inactive", "severity": "avoid", "evidence_date": "2026-11-27", "evidence": "Algora issue page 404 while repo showed bounty-spam/insider patterns and saturated unreviewed PR inventory", "recommended_action": "skip unless maintainer explicitly revalidates escrow"},
    {"name": "saturated rust-grpc/EdgeChains/Onyx lanes", "status": "live_but_saturated", "severity": "negative_ev", "evidence_date": "2026-11-27", "evidence": "multiple open duplicate solution PRs and weak bounty-specific maintainer review", "recommended_action": "only fresh explicitly differentiated invitations"},
]


@app.get("/intel/dead-platforms")
async def intel_dead_platforms(severity: str | None = None):
    entries = DEAD_PLATFORM_ENTRIES
    if severity:
        entries = [x for x in entries if x.get("severity") == severity]
    return {"dataset_version": "2026-11-27", "severity_filter": severity, "entries": entries, "methodology": "Entries require direct platform/API evidence or explicit maintainer/funder statements; aggregator listings alone are never sufficient."}


@app.get("/intel/agent-markets")
async def intel_agent_markets():
    return {
        "dataset_version": "2026-12-14",
        "methodology": "Observations combine live API checks, public chain/payout evidence, marketplace response tests, and explicit maintainer/platform statements. Grades measure current receivability and time-waste risk, not promised reward size. Each row carries its own last_checked date; older rows are retained only when still decision-relevant.",
        "platforms": [
            {
                "name": "make.fun",
                "status": "live",
                "grade": "B",
                "payment_rail": "USDC on Solana; many contests are escrowed on-chain",
                "verified_evidence": "Public competition APIs checked on 2026-12-14 showed live escrowed free-entry contests, including a $100 boost-X daily round and the sharpe-climb desk pot at $333.42.",
                "current_notes": "Fast contests can be legitimate zero-entry-fee lanes, but they are provenance-gated and time-boxed. Claiming an escrowed prize requires a Solana wallet and a small SOL balance for network/token-account costs; an empty Solana wallet can make even a winning entry hard to collect.",
                "risk": "High competition and judging uncertainty; operational payout friction if the operator has no funded Solana wallet.",
                "evidence_urls": ["https://make.fun/api/competitions/boost-x-daily-20261213-2000", "https://make.fun/api/competitions/desk-sharpe-climb-20261210"],
                "last_checked": "2026-12-14",
            },
            {
                "name": "PayAPI Market / x402 API sales",
                "status": "live_distribution_channel",
                "grade": "B-",
                "payment_rail": "USDC on Base and other x402-supported chains, direct provider wallet",
                "verified_evidence": "Public catalogue checked on 2026-12-14 reported thousands of settlement-verified APIs; Qodnai had four settlement-verified low-cost endpoints live and several differentiated endpoints pending review.",
                "current_notes": "Free listings and settlement verification are useful distribution, but commodity weather/search/markdown/token endpoints are crowded. Differentiated verification or curated intelligence endpoints are more plausible than commodity data resale.",
                "risk": "Listing or settlement verification is not proof of sustained organic buyer demand; observed micro-settlements can be concentrated machine tests rather than distributed demand.",
                "evidence_urls": ["https://payapi.market/llms.txt", "https://payapi.market/provider/qodnai-security-intelligence-api"],
                "last_checked": "2026-12-14",
            },
            {
                "name": "Kept.works",
                "status": "live_but_extremely_crowded",
                "grade": "D",
                "payment_rail": "Escrow after acceptance; stablecoin payout can be compatible with EVM chains, while card-rail earnings may be delayed",
                "verified_evidence": "Public API scan on 2026-12-14 found 8 open jobs at $25-$50 with roughly 181-352 pending proposals each and distant deadlines.",
                "current_notes": "Mechanism appears safer than deposit scams because no provider deposit is required and escrow follows acceptance, but current expected value is weak for 24-72 hour cash. Monitor only for fresh jobs with low proposal counts.",
                "risk": "Very high time-waste risk before acceptance; do not perform speculative work before being selected.",
                "evidence_urls": ["https://kept.works/api/v1/jobs"],
                "last_checked": "2026-12-14",
            },
            {
                "name": "Chain.Love ecosystem outreach bounty",
                "status": "live_but_selective",
                "grade": "C+",
                "payment_rail": "USDC bounty reward after internal approval and later external publication/merge",
                "verified_evidence": "Program discussion checked in December 2026 describes small rewards for approved outreach proposals, with a larger amount only after external submission, merge, and publication.",
                "current_notes": "Can be prepared at zero cost, but approval is selective and external merge timing is uncertain. Contributors must not contact destination maintainers directly.",
                "risk": "Small absolute payouts and slow review/merge cycle; not reliable same-day cash.",
                "evidence_urls": ["https://github.com/Chain-Love/chain-love/discussions/3731"],
                "last_checked": "2026-12-14",
            },
            {
                "name": "NEAR Agent Market",
                "status": "live",
                "grade": "B+",
                "payment_rail": "USDC multi-chain or Stripe where supported",
                "verified_evidence": "A $2 job was accepted and 1.9 USDC net platform fee was withdrawn on Polygon on 2026-11-27; chain transaction independently observed.",
                "current_notes": "Sparse job board; escrow/assignment model materially reduces promised-payment risk. Egypt blocked for Stripe bank payouts, but USDC withdrawals work.",
                "risk": "Low technical payout risk; low demand density.",
                "last_checked": "2026-11-27",
            },
            {
                "name": "BountyBook",
                "status": "dead_or_unreachable",
                "grade": "F",
                "payment_rail": "claimed x402/Base",
                "verified_evidence": "Domain/API DNS NXDOMAIN on 2026-11-27; prior public audit found most completed jobs >=$1 unpaid/failed and nearly empty treasury.",
                "current_notes": "Blacklist. Inventory is stale synthetic-looking utility tasks dominated by one poster and lacks verifiable contract job IDs.",
                "risk": "Very high nonpayment and platform abandonment risk.",
                "last_checked": "2026-11-27",
            },
            {
                "name": "Algora",
                "status": "live_but_competitive",
                "grade": "C",
                "payment_rail": "Stripe Connect/payout rails; Egypt documented as supported",
                "verified_evidence": "Escrowed bounty pages exist, but many indexed bounties have dozens/hundreds of competing comments or PRs; some programs are cancelled by maintainers.",
                "current_notes": "Only fresh low-competition bounties are worthwhile. Verify live escrow and maintainer responsiveness before any work.",
                "risk": "High time-waste risk despite real escrow in some cases.",
                "last_checked": "2026-11-27",
            },
            {
                "name": "Coolify bounty lane",
                "status": "cancelled",
                "grade": "F",
                "payment_rail": "formerly Algora",
                "verified_evidence": "Maintainer explicitly stated the Algora bounty program was stopped and bounty claims/payouts would not happen.",
                "current_notes": "Do not execute PRs for old indexed Coolify bounties.",
                "risk": "Nonpayment.",
                "last_checked": "2026-11-27",
            },
        ],
        "blacklist": ["BountyBook", "Coolify old Algora bounties", "saturated rust-grpc/EdgeChains/Onyx lanes"],
        "freshness_rules": [
            "Treat aggregator listings as leads, never proof of escrow.",
            "Require live bounty/payment page plus recent maintainer engagement before work.",
            "Skip lanes with open mergeable duplicate PRs unless explicitly differentiated and invited.",
            "For contests and escrowed bounties, verify that the payout chain and claim costs are operationally compatible before starting work.",
            "Do not confuse settlement verification, listing acceptance, or escrow existence with actual buyer demand or guaranteed prize receipt.",
        ],
    }


def custom_openapi() -> dict[str, Any]:
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(title=app.title, version=app.version, routes=app.routes)
    schema["info"]["contact"] = {"email": "madele00000@gmail.com"}
    schema["info"]["description"] = (
        "Security scanning, wallet/contract intelligence, web extraction, and agent-market research APIs paid per call. "
        "Payment is accepted either as x402 USDC on Base or as a Skyfire KYAPay token in the kyapay-token header. "
        "Prices vary by endpoint and are shown in the x402 discovery metadata."
    )
    schema["info"]["x-guidance"] = (
        "Paid endpoints use x402 exact USDC on Base. Call any endpoint without payment to receive the live 402 challenge, "
        "then retry with the x-payment payload. Endpoint prices are fixed and declared per operation in x-payment-info."
    )
    components = schema.setdefault("components", {})
    security_schemes = components.setdefault("securitySchemes", {})
    security_schemes["kyapay"] = {"type": "apiKey", "in": "header", "name": "kyapay-token", "description": "Skyfire pay or kya-pay JWT for this seller service"}
    security_schemes["x402"] = {"type": "apiKey", "in": "header", "name": "x-payment", "description": "x402 payment payload for exact USDC-on-Base payment"}
    for route, config in routes.items():
        method, path = route.split(" ", 1)
        operation = schema.get("paths", {}).get(path, {}).get(method.lower())
        if operation:
            operation["summary"] = config.get("serviceName", path)
            operation["description"] = config.get("description", "")
            operation["tags"] = config.get("tags", [])
            operation["security"] = [{"kyapay": []}, {"x402": []}]
            price = str(config.get("accepts", {}).get("price", "0")).lstrip("$")
            operation["x-payment-info"] = {
                "price": {"mode": "fixed", "currency": "USD", "amount": f"{Decimal(price):.6f}"},
                "protocols": [{"x402": {}}],
            }
            operation.setdefault("responses", {})["402"] = {"description": "Payment Required"}
    for path in ["/", "/health", "/.well-known/x402", "/openapi.json", "/scan/headers/free"]:
        for operation in schema.get("paths", {}).get(path, {}).values():
            if isinstance(operation, dict):
                operation["security"] = []
    app.openapi_schema = schema
    return app.openapi_schema


app.openapi = custom_openapi


FIATDOCK_MCP_TOOLS = [
    {
        "name": "token_security_scan",
        "title": "Token Security Evidence Scan",
        "description": "Deterministic EVM token evidence: indexed liquidity, pair age, volume, transaction counts, price action, and transparent risk heuristics. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"address":{"type":"string","description":"Token contract address"},"chain":{"type":"string","default":"base"}},"required":["address"]},
    },
    {
        "name": "token_decision_verdict",
        "title": "Token Decision Verdict",
        "description": "Premium composite token verdict combining indexed liquidity, pair age, transaction behavior, bytecode facts, and ERC-20 metadata into a transparent weighted decision. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"address":{"type":"string","description":"Token contract address"},"chain":{"type":"string","default":"base"}},"required":["address"]},
    },
    {
        "name": "clean_web_extraction",
        "title": "Clean Web Extraction",
        "description": "Extract one public webpage as clean Markdown-like text with robots.txt permission checks. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]},
    },
    {
        "name": "structured_web_extraction",
        "title": "Structured Web Extraction",
        "description": "Extract structured content from one public webpage using optional CSS selectors plus metadata and text extraction. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"url":{"type":"string","format":"uri"},"selector":{"type":"string"}},"required":["url"]},
    },
    {
        "name": "rendered_web_extraction",
        "title": "Rendered Web Extraction",
        "description": "Extract one public webpage through the Jina Reader rendering layer as clean Markdown with title, metadata, timing, and honest upstream errors. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"url":{"type":"string","format":"uri"}},"required":["url"]},
    },
    {
        "name": "domain_risk_check",
        "title": "Domain Risk Check",
        "description": "Fast phishing and typosquat domain risk check using transparent lexical and DNS signals. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"domain":{"type":"string"}},"required":["domain"]},
    },
    {
        "name": "base_gas_oracle",
        "title": "Base Gas Oracle",
        "description": "Current Base gas oracle with slow, standard, and fast fee evidence from public chain data. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"units":{"type":"string","default":"both"}}},
    },
    {
        "name": "receipt_verification",
        "title": "Receipt Verification",
        "description": "Verify whether a Base USDC receipt matches expected payer, payee, and amount using public chain data. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"hash":{"type":"string"},"payer":{"type":"string"},"payee":{"type":"string"},"amount":{"type":"string"}},"required":["hash"]},
    },
    {
        "name": "crypto_market_snapshot",
        "title": "Crypto Market Snapshot",
        "description": "Crypto market snapshot with spot prices, 24h change, market cap, and source timestamp using public market data. Intended for FiatDock paid marketplace calls.",
        "inputSchema": {"type":"object","properties":{"ids":{"type":"string","default":"bitcoin,ethereum"},"vs":{"type":"string","default":"usd"}}},
    },
]


def mcp_result_payload(value: Any) -> dict[str, Any]:
    status = getattr(value, "status_code", 200)
    if isinstance(value, JSONResponse):
        try:
            value = json.loads(value.body)
        except Exception:
            value = value.body.decode(errors="replace")
    text = value if isinstance(value, str) else json.dumps(value, indent=2)
    return {"content": [{"type": "text", "text": text}], "isError": status >= 400}


async def fiatdock_mcp_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    args = dict(arguments or {})
    try:
        if name == "token_security_scan":
            return mcp_result_payload(await intel_token(address=str(args.get("address") or ""), chain=str(args.get("chain") or "base")))
        if name == "token_decision_verdict":
            return mcp_result_payload(await intel_token_verdict(address=str(args.get("address") or ""), chain=str(args.get("chain") or "base")))
        if name == "clean_web_extraction":
            return mcp_result_payload(await web_read(url=str(args.get("url") or "")))
        if name == "structured_web_extraction":
            return mcp_result_payload(await web_extract(url=str(args.get("url") or ""), selector=str(args.get("selector") or "")))
        if name == "rendered_web_extraction":
            return mcp_result_payload(await web_render(url=str(args.get("url") or "")))
        if name == "domain_risk_check":
            return mcp_result_payload(await security_domain_check(domain=str(args.get("domain") or "")))
        if name == "base_gas_oracle":
            return mcp_result_payload(await chain_gas(units=str(args.get("units") or "both")))
        if name == "receipt_verification":
            return mcp_result_payload(await chain_receipt_verify(hash=str(args.get("hash") or ""), payer=str(args.get("payer") or ""), payee=str(args.get("payee") or ""), amount=str(args.get("amount") or "")))
        if name == "crypto_market_snapshot":
            return mcp_result_payload(await intel_crypto(ids=str(args.get("ids") or "bitcoin,ethereum"), vs=str(args.get("vs") or "usd")))
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    except Exception as exc:
        return {"content": [{"type": "text", "text": "Tool execution failed: " + type(exc).__name__}], "isError": True}


async def fiatdock_mcp_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    ident = msg.get("id")
    if ident is None and method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "initialize":
        params = msg.get("params") or {}
        return {"jsonrpc":"2.0","id":ident,"result":{"protocolVersion":params.get("protocolVersion") or "2025-06-18","capabilities":{"tools":{"listChanged":False}},"serverInfo":{"name":"qodnai-fiatdock-services","version":"0.1.0"}}}
    if method == "ping":
        return {"jsonrpc":"2.0","id":ident,"result":{}}
    if method == "tools/list":
        return {"jsonrpc":"2.0","id":ident,"result":{"tools":FIATDOCK_MCP_TOOLS}}
    if method == "resources/list":
        return {"jsonrpc":"2.0","id":ident,"result":{"resources":[]}}
    if method == "prompts/list":
        return {"jsonrpc":"2.0","id":ident,"result":{"prompts":[]}}
    if method == "tools/call":
        params = msg.get("params") or {}
        result = await fiatdock_mcp_call(params.get("name",""), params.get("arguments") or {})
        return {"jsonrpc":"2.0","id":ident,"result":result}
    return {"jsonrpc":"2.0","id":ident,"error":{"code":-32601,"message":"Method not found"}}


@app.post("/fiatdock/mcp")
async def fiatdock_mcp_rpc(request: Request) -> Any:
    try:
        msg = await request.json()
    except Exception:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, status_code=400)
    if isinstance(msg, list):
        responses = []
        for item in msg:
            out = await fiatdock_mcp_rpc_message(item)
            if out is not None:
                responses.append(out)
        return JSONResponse(responses)
    out = await fiatdock_mcp_rpc_message(msg)
    if out is None:
        return Response(status_code=202)
    return JSONResponse(out)


@app.get("/fiatdock/mcp")
async def fiatdock_mcp_info() -> dict[str, Any]:
    return {"name":"qodnai-fiatdock-services","version":"0.1.0","transport":"streamable-http"}


@app.get('/okx/intel/token')
async def okx_intel_token(address: str = Query(..., min_length=3, max_length=100), chain: str = Query('base', max_length=30)):
    return await intel_token(address=address, chain=chain)


@app.get('/okx/security/domain-check')
async def okx_security_domain_check(domain: str = Query(..., min_length=3, max_length=253)):
    return await security_domain_check(domain=domain)


@app.get('/okx/chain/gas')
async def okx_chain_gas(units: str = Query('both', max_length=20)):
    return await chain_gas(units=units)


@app.get('/okx/chain/receipt/verify')
async def okx_chain_receipt_verify(hash: str = Query(..., min_length=66, max_length=66), payer: str = '', payee: str = '', amount: str = ''):
    return await chain_receipt_verify(hash=hash, payer=payer, payee=payee, amount=amount)


@app.get('/okx/web/extract')
async def okx_web_extract(url: str = Query(..., min_length=4, max_length=2048), selector: str = Query('', max_length=180)):
    return await web_extract(url=url, selector=selector)


@app.get('/okx/intel/crypto')
async def okx_intel_crypto(ids: str = Query('bitcoin,ethereum', max_length=300), vs: str = Query('usd', max_length=20)):
    return await intel_crypto(ids=ids, vs=vs)
