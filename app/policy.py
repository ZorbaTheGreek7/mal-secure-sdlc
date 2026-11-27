"""Stage 5 - Gated Merge Decision.

Policy-as-code. Deterministic, and deliberately NOT an LLM: the gate must be
explainable to an auditor or regulator, reproducible, and immune to prompt
injection. The AI informs the decision but cannot override it downward.

Rules (POLICY_VERSION):
  R1  Any finding whose effective severity is Critical or High  -> BLOCK
      effective severity = max(scanner severity, AI triage severity)
  R2  A required scanner errored (fail closed)                   -> BLOCK
  R3  Prompt intake classified the request Critical              -> BLOCK
  R4  AI triage recommends block (escalation only)               -> BLOCK
  R5  Any Medium finding / High-risk prompt / scanner missing    -> WARN (human approval)
  R6  Otherwise                                                  -> PASS
"""
from __future__ import annotations

import os

from .schemas import GateDecision, max_severity

POLICY_VERSION = "mal-merge-policy/1.0"
REQUIRED_SCANNERS = {"semgrep", "gitleaks"}
STRICT = os.getenv("MAL_STRICT_SCANNERS", "0") == "1"


def evaluate(findings: list[dict], triage: dict, scanners: list[dict], intake: dict) -> GateDecision:
    ai = {t["finding_id"]: t for t in triage.get("findings", [])}
    effective: dict[str, str] = {}
    reasons: list[str] = []
    blocking: list[str] = []
    escalated: list[str] = []

    for f in findings:
        ai_sev = ai.get(f["id"], {}).get("severity")
        eff = max_severity(f["severity"], ai_sev)
        effective[f["id"]] = eff
        if ai_sev and eff != f["severity"]:
            escalated.append(f"{f['id']} ({f['severity']}->{eff})")
        if eff in ("Critical", "High"):
            blocking.append(f["id"])

    decision = "pass"
    if blocking:
        decision = "block"
        reasons.append(f"R1: {len(blocking)} finding(s) rated Critical/High: {', '.join(blocking)}.")
    if escalated:
        reasons.append(f"AI triage escalated severity: {', '.join(escalated)}.")

    errored = [s["tool"] for s in scanners if s["status"] == "error"]
    missing = [s["tool"] for s in scanners if s["status"] == "unavailable" and s["tool"] in REQUIRED_SCANNERS]
    if errored:
        decision = "block"
        reasons.append(f"R2: scanner(s) failed - failing closed: {', '.join(errored)}.")
    if missing:
        if STRICT:
            decision = "block"
            reasons.append(f"R2: required scanner(s) unavailable (strict mode): {', '.join(missing)}.")
        else:
            reasons.append(f"R5: required scanner(s) unavailable: {', '.join(missing)} - human review required.")

    if intake.get("risk_level") == "Critical":
        decision = "block"
        reasons.append("R3: originating prompt classified Critical at intake (insecure intent).")

    if triage.get("merge_recommendation") == "block" and decision != "block":
        decision = "block"
        reasons.append("R4: AI triage agent recommends block (escalation honoured).")

    has_medium = any(s == "Medium" for s in effective.values())
    if decision != "block":
        if has_medium:
            decision = "warn"
            reasons.append("R5: Medium-severity finding(s) present - merge allowed only with reviewer approval.")
        if intake.get("risk_level") == "High":
            decision = "warn"
            reasons.append("R5: originating prompt classified High risk - reviewer approval required.")
        if missing:
            decision = "warn"

    if decision == "pass":
        reasons.append("R6: no blocking or warning conditions. Auto-merge permitted.")

    return GateDecision(
        decision=decision,
        policy_version=POLICY_VERSION,
        reasons=reasons,
        blocking_findings=blocking,
        effective_severities=effective,
        requires_human_approval=decision != "pass",
    )
