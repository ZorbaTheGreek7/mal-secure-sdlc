"""Abuse and cost controls for the public demo.

Every run can trigger up to four paid LLM calls, so three independent limits
sit in front of the pipeline:

  * per client:  RATE_LIMIT runs per RATE_WINDOW seconds for each client IP
  * global:      GLOBAL_RATE_LIMIT runs per RATE_WINDOW across all clients
  * daily cap:   DAILY_RUN_CAP runs per rolling 24 hours across all clients

The global limits bound spend even when per-client attribution is wrong, which
is the failure we hit first (see the "client IP" section of the README).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import threading
import time
from collections import defaultdict, deque

from fastapi import Request

RATE_LIMIT = int(os.getenv("MAL_RATE_LIMIT", "8"))
RATE_WINDOW = 60.0
GLOBAL_RATE_LIMIT = int(os.getenv("MAL_GLOBAL_RATE_LIMIT", "30"))
DAILY_RUN_CAP = int(os.getenv("MAL_DAILY_RUN_CAP", "300"))
DAY = 86400.0
MAX_TRACKED_CLIENTS = 10_000

# Number of reverse proxies in front of the app that APPEND to X-Forwarded-For
# (Render's edge = 1). The client IP is the entry that many hops from the right;
# everything to its left was written by the client and is ignored.
TRUSTED_PROXY_HOPS = int(os.getenv("MAL_TRUSTED_PROXY_HOPS", "1"))

# Optional header that a trusted edge sets and overwrites, e.g. Cloudflare's
# "cf-connecting-ip" on Render. It wins over X-Forwarded-For when it holds a
# valid IP. Only enable it when that edge is the sole way in, otherwise clients
# could set it themselves.
CLIENT_IP_HEADER = os.getenv("MAL_CLIENT_IP_HEADER", "").strip().lower()

# Per-process random salt so /api/health can show stable IDs that cannot be
# reversed into an address ("which instance answered", "which client key").
_SALT = os.urandom(16)
INSTANCE_ID = hashlib.sha256(_SALT + b"instance").hexdigest()[:8]

_hits: dict[str, deque] = defaultdict(deque)
_global_hits: deque = deque()   # timestamps of every accepted run, last 24h
_lock = threading.Lock()        # sync endpoints run in a threadpool


# ------------------------------------------------------------------ client IP
def _valid_ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return None


def _ip_class(value: str) -> str:
    """'public' / 'private' / 'invalid' only, never the address itself."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return "invalid"
    return "private" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "public"


def _forwarded_chain(request: Request) -> list[str]:
    raw = request.headers.get("x-forwarded-for") or ""
    return [p.strip() for p in raw.split(",") if p.strip()]


def client_ip_from(xff: str | None, peer: str | None, hops: int = TRUSTED_PROXY_HOPS,
                   edge_ip: str | None = None) -> str:
    """Resolve the real client IP without trusting client-supplied headers.

    1. A trusted edge header (MAL_CLIENT_IP_HEADER), if configured and valid.
    2. Otherwise X-Forwarded-For. Each proxy appends the address it received
       the connection from, so only the rightmost `hops` entries can be
       trusted. The leftmost entry (what the first version used) is whatever
       the client chose to send, so anyone could rotate fake IPs to dodge the
       per-client limit.
    3. Otherwise the TCP peer address.
    """
    edge = _valid_ip(edge_ip)
    if edge:
        return edge
    parts = [p.strip() for p in (xff or "").split(",") if p.strip()]
    if hops > 0 and parts:
        return parts[-hops] if len(parts) >= hops else parts[0]
    return peer or "unknown"


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else None
    edge = request.headers.get(CLIENT_IP_HEADER) if CLIENT_IP_HEADER else None
    return client_ip_from(request.headers.get("x-forwarded-for"), peer, edge_ip=edge)


# ---------------------------------------------------------------- rate limits
def _prune(q: deque, now: float, window: float) -> None:
    while q and now - q[0] > window:
        q.popleft()


def check_rate(ip: str, now: float | None = None) -> str | None:
    """Return a rejection reason, or None (and record the run) if allowed.

    Rejected requests are not recorded, so an abuser cannot use up the global
    budget with calls that never ran.
    """
    now = time.monotonic() if now is None else now
    with _lock:
        q = _hits[ip]
        _prune(q, now, RATE_WINDOW)
        _prune(_global_hits, now, DAY)
        if len(q) >= RATE_LIMIT:
            return f"Rate limit: {RATE_LIMIT} runs per minute per client"
        if sum(1 for t in _global_hits if now - t <= RATE_WINDOW) >= GLOBAL_RATE_LIMIT:
            return "Demo is busy: global rate limit reached, try again in a minute"
        if len(_global_hits) >= DAILY_RUN_CAP:
            return "Daily demo budget reached, try again later"
        q.append(now)
        _global_hits.append(now)
        if len(_hits) > MAX_TRACKED_CLIENTS:  # bound memory: drop idle clients
            for k in [k for k, v in _hits.items() if not v or now - v[-1] > RATE_WINDOW]:
                del _hits[k]
        return None


# ---------------------------------------------------------------- diagnostics
def describe(request: Request) -> dict:
    """Settings plus proxy-chain shape for /api/health. Never includes an IP."""
    chain = _forwarded_chain(request)
    cf = _valid_ip(request.headers.get("cf-connecting-ip"))
    configured_header_ok = bool(CLIENT_IP_HEADER and _valid_ip(request.headers.get(CLIENT_IP_HEADER)))
    source = "header" if configured_header_ok else "x-forwarded-for" if chain else "peer"
    # Where (counted from the right, -1 = last) cf-connecting-ip appears in the chain.
    cf_position = next((i - len(chain) for i, p in enumerate(chain) if cf and _valid_ip(p) == cf), None)
    return {
        "per_client_per_min": RATE_LIMIT,
        "global_per_min": GLOBAL_RATE_LIMIT,
        "daily_cap": DAILY_RUN_CAP,
        "trusted_proxy_hops": TRUSTED_PROXY_HOPS,
        "instance_id": INSTANCE_ID,
        "client_key_id": hashlib.sha256(_SALT + client_ip(request).encode()).hexdigest()[:12],
        "client_ip_header": CLIENT_IP_HEADER or None,
        "client_ip_source": source,
        "forwarded_chain": [_ip_class(p) for p in chain],
        "edge_headers": [h for h in ("cf-connecting-ip", "true-client-ip", "x-real-ip") if h in request.headers],
        "cf_ip_class": _ip_class(cf) if cf else None,
        "cf_ip_xff_position": cf_position,
    }
