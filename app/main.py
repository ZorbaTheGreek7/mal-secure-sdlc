"""Mal Agentic SDLC Security Pipeline - API + dashboard host.

The pipeline runs server-side as one authoritative unit. The browser can only
submit a prompt/code and observe progress; it never supplies findings or
decisions to the gate (which would let a client forge a "pass").
"""
from __future__ import annotations

import hashlib
import logging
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
RATE_LIMIT = 8          # runs
RATE_WINDOW = 60.0      # per seconds, per client IP

app = FastAPI(title="Mal Agentic SDLC Security Pipeline", version="1.0.0", docs_url="/api/docs", redoc_url=None)

_runs: "OrderedDict[str, dict]" = OrderedDict()
_runs_lock = threading.Lock()
_hits: dict[str, deque] = defaultdict(deque)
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


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")


def _rate_limited(ip: str) -> bool:
    now = time.monotonic()
    q = _hits[ip]
    while q and now - q[0] > RATE_WINDOW:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        return True
    q.append(now)
    return False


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
    if _rate_limited(_client_ip(request)):
        raise HTTPException(status_code=429, detail=f"Rate limit: {RATE_LIMIT} runs per minute")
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
def health():
    inv = scanner_inventory()
    return {
        "status": "ok",
        "llm": {"enabled": llm_enabled(), "model": MODEL if llm_enabled() else None,
                "mode": "claude" if llm_enabled() else "offline-heuristic"},
        "scanners": {k: bool(v) for k, v in inv.items()},
        "policy_version": POLICY_VERSION,
    }


@app.exception_handler(HTTPException)
async def http_exc(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
