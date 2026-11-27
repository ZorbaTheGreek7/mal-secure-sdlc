"""Mal Agentic SDLC Security Pipeline - API + dashboard host.

The pipeline runs server-side as one authoritative unit. The browser can only
submit a prompt/code and observe progress; it never supplies findings or
decisions to the gate (which would let a client forge a "pass").
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import threading
import time
import traceback
import uuid
from collections import OrderedDict, defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import audit
from .codegen import generate_code
from .llm import MODEL, llm_enabled
from .policy import POLICY_VERSION, evaluate
from .production import production_signal
from .prompt_classifier import classify_prompt
from .remediation import build_brief
from .scanners import scan_code, scanner_inventory
from .schemas import Finding, RunRequest
from .triage import triage

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("mal")

STATIC = Path(__file__).resolve().parent.parent / "static"
STAGES = ["intake", "generation", "scan", "triage", "gate", "production"]
MAX_RUNS = 200

# Abuse / cost controls. Every run can trigger up to 4 paid LLM calls, so the
# public demo is protected by three independent limits:
#   * per-client:   RATE_LIMIT runs per RATE_WINDOW seconds per client IP
#   * global:       GLOBAL_RATE_LIMIT runs per RATE_WINDOW across all clients
#   * daily budget: DAILY_RUN_CAP runs per rolling 24h across all clients
# The global limits bound spend even if client-IP attribution is imperfect.
RATE_LIMIT = int(os.getenv("MAL_RATE_LIMIT", "8"))
RATE_WINDOW = 60.0
GLOBAL_RATE_LIMIT = int(os.getenv("MAL_GLOBAL_RATE_LIMIT", "30"))
DAILY_RUN_CAP = int(os.getenv("MAL_DAILY_RUN_CAP", "300"))
DAY = 86400.0
# Number of reverse proxies in front of the app that APPEND to X-Forwarded-For
# (Render's edge = 1). The client IP is the entry that many hops from the right;
# everything to its left is client-controlled and is ignored (anti-spoofing).
TRUSTED_PROXY_HOPS = int(os.getenv("MAL_TRUSTED_PROXY_HOPS", "1"))
# Optional header set (and overwritten) by a trusted edge, e.g. Cloudflare's
# "cf-connecting-ip" on Render. Takes precedence over X-Forwarded-For when it
# holds a valid IP. Only enable it when that edge is the sole way in, otherwise
# clients could set it themselves.
CLIENT_IP_HEADER = os.getenv("MAL_CLIENT_IP_HEADER", "").strip().lower()
MAX_TRACKED_CLIENTS = 10_000
# Per-process random salt: lets /api/health show stable, non-reversible IDs for
# "which client key did you resolve to" and "which instance answered".
_SALT = os.urandom(16)
INSTANCE_ID = hashlib.sha256(_SALT + b"instance").hexdigest()[:8]

app = FastAPI(title="Mal Agentic SDLC Security Pipeline", version="1.0.0", docs_url="/api/docs", redoc_url=None)

_runs: "OrderedDict[str, dict]" = OrderedDict()
_runs_lock = threading.Lock()
_hits: dict[str, deque] = defaultdict(deque)
_global_hits: deque = deque()          # timestamps of all accepted runs, last 24h
_rate_lock = threading.Lock()          # sync endpoints run in a threadpool
_scan_sem = threading.Semaphore(2)  # bound concurrent scanner subprocesses


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    if request.url.path.startswith("/api/docs"):
        del resp.headers["Content-Security-Policy"]  # swagger UI loads from a CDN
    return resp


def _valid_ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return None


def client_ip_from(xff: str | None, peer: str | None, hops: int = TRUSTED_PROXY_HOPS,
                   edge_ip: str | None = None) -> str:
    """Resolve the real client IP without trusting client-supplied headers.

    1. A trusted edge header (MAL_CLIENT_IP_HEADER), if configured and valid.
    2. Otherwise X-Forwarded-For: proxies append the address they received the
       connection from, so only the rightmost `hops` entries are trustworthy.
       The leftmost entry (the old behaviour) is whatever the client chose to
       send, which let anyone rotate fake IPs to bypass the per-client limit.
    3. Otherwise the TCP peer address.
    """
    edge = _valid_ip(edge_ip)
    if edge:
        return edge
    parts = [p.strip() for p in (xff or "").split(",") if p.strip()]
    if hops > 0 and parts:
        return parts[-hops] if len(parts) >= hops else parts[0]
    return peer or "unknown"


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else None
    edge = request.headers.get(CLIENT_IP_HEADER) if CLIENT_IP_HEADER else None
    return client_ip_from(request.headers.get("x-forwarded-for"), peer, edge_ip=edge)


def _prune(q: deque, now: float, window: float) -> None:
    while q and now - q[0] > window:
        q.popleft()


def check_rate(ip: str, now: float | None = None) -> str | None:
    """Return a rejection reason, or None and record the run if allowed."""
    now = time.monotonic() if now is None else now
    with _rate_lock:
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


def _set(run: dict, stage: str, status: str, result=None, error: str | None = None):
    s = run["stages"][stage]
    s["status"] = status
    if status == "running":
        s["started"] = time.time()
    else:
        s["duration_ms"] = int((time.time() - (s.get("started") or time.time())) * 1000)
    if result is not None:
        s["result"] = result
    if error:
        s["error"] = error


def _execute(run: dict, req: RunRequest):
    rid = run["id"]
    try:
        # 1 - Prompt intake
        _set(run, "intake", "running")
        intake = classify_prompt(req.prompt)
        _set(run, "intake", "done", intake)
        audit.record(rid, "intake", {"risk": intake["risk_level"], "verdict": intake["verdict"], "engine": intake["engine"]})

        if intake["verdict"] == "block" and req.enforce_intake_block and not req.code:
            for st in ("generation", "scan", "triage"):
                _set(run, st, "skipped")
            gate = {"decision": "block", "policy_version": POLICY_VERSION, "blocking_findings": [],
                    "reasons": ["R3: prompt blocked at intake (enforce mode). No code was generated."],
                    "effective_severities": {}, "requires_human_approval": True}
            _set(run, "gate", "done", {"gate": gate, "remediation": None})
            audit.record(rid, "gate", {"decision": "block", "reason": "intake"})
            _set(run, "production", "done", production_signal(rid, gate, [], intake))
            return

        # 2 - Code generation (or developer/agent-supplied code)
        _set(run, "generation", "running")
        if req.code and req.code.strip():
            gen = {"engine": "supplied", "model": None, "source": "uploaded", "language": req.language,
                   "filename": req.filename or "submission", "code": req.code,
                   "agent_notes": "Code supplied directly (simulating a PR opened by an external coding agent)."}
        else:
            gen = generate_code(req.prompt, req.language)
        _set(run, "generation", "done", gen)
        code_hash = hashlib.sha256(gen["code"].encode()).hexdigest()
        audit.record(rid, "generation", {"source": gen["source"], "engine": gen["engine"], "sha256": code_hash})

        # 3 - Automated scan
        _set(run, "scan", "running")
        with _scan_sem:
            scan = scan_code(gen["code"], gen.get("language") or req.language, gen.get("filename"))
        _set(run, "scan", "done", scan)
        audit.record(rid, "scan", {"counts": scan["counts"], "scanners": {s["tool"]: s["status"] for s in scan["scanners"]}})

        # 4 - AI triage
        _set(run, "triage", "running")
        findings = [Finding(**f) for f in scan["findings"]]
        tri = triage(findings, gen["code"], req.language, req.prompt)
        _set(run, "triage", "done", tri)
        audit.record(rid, "triage", {"overall": tri["overall_risk"], "rec": tri["merge_recommendation"], "engine": tri["engine"]})

        # 5 - Gate (+ remediation brief on block)
        _set(run, "gate", "running")
        gate = evaluate(scan["findings"], tri, scan["scanners"], intake).model_dump()
        brief = None
        if gate["decision"] == "block":
            blocking = [f for f in scan["findings"] if f["id"] in gate["blocking_findings"]]
            if blocking:
                brief = build_brief(blocking, tri, gen["code"], req.language)
        _set(run, "gate", "done", {"gate": gate, "remediation": brief})
        audit.record(rid, "gate", {"decision": gate["decision"], "blocking": gate["blocking_findings"],
                                   "policy": gate["policy_version"]})

        # 6 - Production signal
        _set(run, "production", "running")
        prod = production_signal(rid, gate, scan["findings"], intake)
        _set(run, "production", "done", prod)
        audit.record(rid, "production", {"deployment": prod["deployment"]["status"]})
    except Exception as e:  # fail closed
        log.error("run %s failed: %s\n%s", rid, e, traceback.format_exc())
        for st in STAGES:
            if run["stages"][st]["status"] in ("pending", "running"):
                _set(run, st, "error", error="pipeline error - failing closed")
        run["stages"]["gate"]["result"] = {
            "gate": {"decision": "block", "policy_version": POLICY_VERSION, "blocking_findings": [],
                     "reasons": ["Pipeline error - failing closed (merge blocked)."],
                     "effective_severities": {}, "requires_human_approval": True},
            "remediation": None,
        }
        audit.record(rid, "error", {"error": type(e).__name__})
    finally:
        run["status"] = "complete"
        run["finished"] = time.time()


@app.post("/api/runs")
def create_run(req: RunRequest, request: Request):
    reason = check_rate(_client_ip(request))
    if reason:
        raise HTTPException(status_code=429, detail=reason, headers={"Retry-After": "60"})
    rid = uuid.uuid4().hex[:12]
    run = {"id": rid, "status": "running", "created": time.time(), "language": req.language,
           "prompt": req.prompt, "stages": {s: {"status": "pending"} for s in STAGES}}
    with _runs_lock:
        _runs[rid] = run
        while len(_runs) > MAX_RUNS:
            _runs.popitem(last=False)
    threading.Thread(target=_execute, args=(run, req), daemon=True).start()
    return {"id": rid}


@app.get("/api/runs/{rid}")
def get_run(rid: str):
    run = _runs.get(rid)
    if not run:
        raise HTTPException(status_code=404, detail="run not found")
    return run


@app.get("/api/runs/{rid}/audit")
def get_audit(rid: str):
    return {"events": audit.events(rid), "chain": audit.verify()}


@app.get("/api/health")
def health(request: Request):
    inv = scanner_inventory()
    xff = request.headers.get("x-forwarded-for") or ""
    chain = [p.strip() for p in xff.split(",") if p.strip()]
    cf = _valid_ip(request.headers.get("cf-connecting-ip"))
    return {
        "status": "ok",
        "llm": {"enabled": llm_enabled(), "model": MODEL if llm_enabled() else None,
                "mode": "claude" if llm_enabled() else "offline-heuristic"},
        "scanners": {k: bool(v) for k, v in inv.items()},
        "policy_version": POLICY_VERSION,
        # Operational transparency (no IPs disclosed): lets operators confirm
        # MAL_TRUSTED_PROXY_HOPS matches the proxy chain actually in front.
        "rate_limits": {"per_client_per_min": RATE_LIMIT, "global_per_min": GLOBAL_RATE_LIMIT,
                        "daily_cap": DAILY_RUN_CAP, "trusted_proxy_hops": TRUSTED_PROXY_HOPS,
                        "instance_id": INSTANCE_ID,
                        "client_key_id": hashlib.sha256(_SALT + _client_ip(request).encode()).hexdigest()[:12],
                        "client_ip_header": CLIENT_IP_HEADER or None,
                        "client_ip_source": ("header" if CLIENT_IP_HEADER and _valid_ip(request.headers.get(CLIENT_IP_HEADER))
                                             else "x-forwarded-for" if chain else "peer"),
                        "forwarded_chain": [_ip_class(p) for p in chain],
                        "edge_headers": [h for h in ("cf-connecting-ip", "true-client-ip", "x-real-ip")
                                         if h in request.headers],
                        "cf_ip_class": _ip_class(cf) if cf else None,
                        # Position (from the right, -1 = last) where cf-connecting-ip appears in XFF.
                        "cf_ip_xff_position": next((i - len(chain) for i, p in enumerate(chain)
                                                    if cf and _valid_ip(p) == cf), None)},
    }


def _ip_class(value: str) -> str:
    """'public' / 'private' / 'invalid' only - never the address itself."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return "invalid"
    return "private" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "public"


@app.exception_handler(HTTPException)
async def http_exc(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
