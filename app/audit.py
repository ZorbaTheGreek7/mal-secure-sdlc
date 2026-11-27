"""Tamper-evident audit trail (hash chain).

Every stage outcome is appended as an event whose hash covers the previous
event's hash. Altering any historic event breaks the chain, which gives
evidence-grade records of who/what generated code and why it was merged or
blocked (what auditors, the regulator and the Sharia audit function ask for).
In production this would be shipped to WORM storage / the SIEM.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import deque

_lock = threading.Lock()
_events: deque = deque(maxlen=2000)
_last_hash = "0" * 64


def record(run_id: str, stage: str, summary: dict) -> dict:
    global _last_hash
    with _lock:
        body = {"ts": round(time.time(), 3), "run_id": run_id, "stage": stage, "summary": summary, "prev": _last_hash}
        h = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
        evt = {**body, "hash": h}
        _events.append(evt)
        _last_hash = h
        return evt


def events(run_id: str | None = None, limit: int = 200) -> list[dict]:
    with _lock:
        items = [e for e in _events if run_id is None or e["run_id"] == run_id]
    return items[-limit:]


def verify() -> dict:
    with _lock:
        items = list(_events)
    for i, e in enumerate(items):
        body = {k: e[k] for k in ("ts", "run_id", "stage", "summary", "prev")}
        if hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest() != e["hash"]:
            return {"valid": False, "broken_at": i}
        if i and e["prev"] != items[i - 1]["hash"]:
            return {"valid": False, "broken_at": i}
    return {"valid": True, "events": len(items), "head": items[-1]["hash"] if items else None}
