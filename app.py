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
DOMAIN_PRICE = os.getenv("DOMAIN_PRICE", "$0.35")
REPUTATION_PRICE = os.getenv("REPUTATION_PRICE", "$0.20")
CONTRACT_PRICE = os.getenv("CONTRACT_PRICE", "$0.35")
BLACKLIST_PRICE = os.getenv("BLACKLIST_PRICE", "$0.10")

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
            input={},
            input_schema={"type": "object", "properties": {}},
            output=OutputConfig(example={"dataset_version": "2026-11-27", "entries": []}),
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
            "/scan/domain": {"price": DOMAIN_PRICE, "query": "url=https://example.com"},
            "/scan/url-reputation": {"price": REPUTATION_PRICE, "query": "url=https://example.com"},
            "/scan/contract": {"price": CONTRACT_PRICE, "query": "address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
            "/scan/headers/free": {"price": "free shallow discovery scan", "query": "url=https://example.com"},
            "/intel/agent-markets": {"price": INTEL_PRICE},
            "/intel/dead-platforms": {"price": BLACKLIST_PRICE},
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
async def intel_dead_platforms():
    return {"dataset_version": "2026-11-27", "entries": DEAD_PLATFORM_ENTRIES, "methodology": "Entries require direct platform/API evidence or explicit maintainer/funder statements; aggregator listings alone are never sufficient."}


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
