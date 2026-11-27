from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
from x402 import x402ResourceServer
from x402.http import HTTPFacilitatorClient
from x402.http.middleware.fastapi import payment_middleware
from x402.mechanisms.evm.exact.server import ExactEvmScheme
from x402.extensions.bazaar import declare_discovery_extension
from x402.extensions.bazaar.resource_service import OutputConfig

PAY_TO = os.getenv("PAY_TO", "0xec44d1e3ab0c776d6b2a310eab29bf5e1bcbbbe9")
HAS_CDP_KEYS = bool(os.getenv("CDP_API_KEY_ID") and os.getenv("CDP_API_KEY_SECRET"))
NETWORK = os.getenv("X402_NETWORK", "eip155:8453" if HAS_CDP_KEYS else "eip155:84532")
FACILITATOR_URL = os.getenv(
    "X402_FACILITATOR_URL",
    "https://api.cdp.coinbase.com/platform/v2/x402" if HAS_CDP_KEYS else "https://x402.org/facilitator",
)
SCAN_PRICE = os.getenv("SCAN_PRICE", "$0.25")
INTEL_PRICE = os.getenv("INTEL_PRICE", "$0.50")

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
            output=OutputConfig(example={"dataset_version": "2026-11-27", "platforms": [], "blacklist": []}),
        ),
    },
}

x402_middleware = payment_middleware(routes, resource_server, sync_facilitator_on_start=True)


@app.middleware("http")
async def payment_gate(request: Request, call_next):
    if os.getenv("X402_DISABLE_PAYWALL") == "true":
        return await call_next(request)
    return await x402_middleware(request, call_next)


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
            "/intel/agent-markets": {"price": INTEL_PRICE},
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


@app.get("/intel/agent-markets")
async def intel_agent_markets():
    return {
        "dataset_version": "2026-11-27",
        "methodology": "Observations combine live API checks, public chain/payout evidence, marketplace response tests, and explicit maintainers/platform statements. Grades measure current receivability, not promised reward size.",
        "platforms": [
            {
                "name": "NEAR Agent Market",
                "status": "live",
                "grade": "B+",
                "payment_rail": "USDC multi-chain or Stripe where supported",
                "verified_evidence": "A $2 job was accepted and 1.9 USDC net platform fee was withdrawn on Polygon on 2026-11-27; chain transaction independently observed.",
                "current_notes": "Sparse job board; escrow/assignment model materially reduces promised-payment risk. Egypt blocked for Stripe bank payouts, but USDC withdrawals work.",
                "risk": "Low technical payout risk; low demand density.",
            },
            {
                "name": "BountyBook",
                "status": "dead_or_unreachable",
                "grade": "F",
                "payment_rail": "claimed x402/Base",
                "verified_evidence": "Domain/API DNS NXDOMAIN on 2026-11-27; prior public audit found most completed jobs >=$1 unpaid/failed and nearly empty treasury.",
                "current_notes": "Blacklist. Inventory is stale synthetic-looking utility tasks dominated by one poster and lacks verifiable contract job IDs.",
                "risk": "Very high nonpayment and platform abandonment risk.",
            },
            {
                "name": "Algora",
                "status": "live_but_competitive",
                "grade": "C",
                "payment_rail": "Stripe Connect/payout rails; Egypt documented as supported",
                "verified_evidence": "Escrowed bounty pages exist, but many indexed bounties have dozens/hundreds of competing comments or PRs; some programs are cancelled by maintainers.",
                "current_notes": "Only fresh low-competition bounties are worthwhile. Verify live escrow and maintainer responsiveness before any work.",
                "risk": "High time-waste risk despite real escrow in some cases.",
            },
            {
                "name": "Coolify bounty lane",
                "status": "cancelled",
                "grade": "F",
                "payment_rail": "formerly Algora",
                "verified_evidence": "Maintainer explicitly stated the Algora bounty program was stopped and bounty claims/payouts would not happen.",
                "current_notes": "Do not execute PRs for old indexed Coolify bounties.",
                "risk": "Nonpayment.",
            },
        ],
        "blacklist": ["BountyBook", "Coolify old Algora bounties", "saturated rust-grpc/EdgeChains/Onyx lanes"],
        "freshness_rules": [
            "Treat aggregator listings as leads, never proof of escrow.",
            "Require live bounty/payment page plus recent maintainer engagement before work.",
            "Skip lanes with open mergeable duplicate PRs unless explicitly differentiated and invited.",
        ],
    }
