"""Stage 6 - Production Signal (simulated).

Closes the loop: what happens after the gate. In a real deployment these
signals come from the deploy system, WAF / RASP and the SIEM. Here they are
derived deterministically from the pipeline state so the demo is repeatable.

Three outputs:
  * deployment: what was (or was not) released, and how (canary %, flags)
  * runtime_guardrails: monitors / detections auto-armed for the change
    based on what the pipeline learned (shift-right)
  * feedback: signals fed back to the intake classifier and rule-packs
    (the learning loop that keeps pace with agent velocity)
"""
from __future__ import annotations

import hashlib

_GUARDRAILS = {
    "CWE-89": "WAF SQLi rule-set in blocking mode for the new endpoints; DB anomaly alert on bulk SELECT",
    "CWE-798": "Secret-usage anomaly alert; forced rotation ticket opened with the key owner",
    "CWE-532": "Log-pipeline PAN/IBAN scrubber verified for this service; DLP alert on log sink",
    "CWE-295": "Egress policy: mTLS required to core-banking; alert on plaintext/unverified upstream",
    "CWE-288": "Alert on admin-role grants outside IdP; session anomaly detection",
    "CWE-840": "Sharia-compliance monitor: reconcile late-payment amounts to charity ledger daily",
    "CWE-681": "Daily reconciliation of instalment schedules vs. contract totals (tolerance 0.00)",
    "CWE-1427": "Agent-provenance flag on the PR author/agent; extra human review on next 5 PRs",
}


def production_signal(run_id: str, gate: dict, findings: list[dict], intake: dict) -> dict:
    decision = gate["decision"]
    cwes = sorted({f.get("cwe") for f in findings if f.get("cwe")})
    seed = int(hashlib.sha256(run_id.encode()).hexdigest()[:8], 16)

    if decision == "block":
        deployment = {
            "status": "not_deployed",
            "detail": "Merge blocked by policy. Nothing shipped. Developer notified with a remediation brief.",
            "ticket": f"SEC-{1000 + seed % 9000}",
            "sla": "Critical: fix before merge | High: fix before merge",
        }
    elif decision == "warn":
        deployment = {
            "status": "pending_approval",
            "detail": "Awaiting named reviewer approval. On approval: canary 5% behind feature flag for 24h, auto-rollback on error/security alerts.",
            "canary_percent": 5,
            "feature_flag": f"ff_agent_change_{seed % 10000}",
        }
    else:
        deployment = {
            "status": "deployed_canary",
            "detail": "Auto-merged. Progressive rollout 5% -> 25% -> 100% with automated rollback on SLO or security-signal regression.",
            "canary_percent": 5,
            "feature_flag": f"ff_agent_change_{seed % 10000}",
        }

    guardrails = [_GUARDRAILS[c] for c in cwes if c in _GUARDRAILS]
    if decision != "block":
        guardrails.append("Runtime SCA/SBOM diff recorded; drift alert if dependencies change post-deploy")

    feedback = []
    if findings:
        feedback.append(f"{len(findings)} finding pattern(s) added to the agent-prompt hardening library "
                        f"(CWEs: {', '.join(cwes) or 'n/a'}). Future prompts in this area get secure-defaults injected.")
    if intake.get("risk_level") in ("Critical", "High") and decision == "block":
        feedback.append("Intake classifier confirmed: high-risk prompt led to blocked code (true positive). Label stored for evaluation.")
    if intake.get("risk_level") in ("Info", "Low") and decision == "block":
        feedback.append("Intake MISS: low-risk prompt produced blocking code. Queued for classifier/rule-pack tuning.")
    if not findings:
        feedback.append("Clean run. Contributes to this agent/prompt template's trust score (fewer human reviews over time).")

    risk_points = sum({"Critical": 40, "High": 20, "Medium": 5, "Low": 1}.get(f.get("severity"), 0) for f in findings)
    return {
        "simulated": True,
        "deployment": deployment,
        "runtime_guardrails": guardrails,
        "feedback_loop": feedback,
        "metrics": {
            "residual_risk_points": risk_points if decision != "block" else 0,
            "prevented_risk_points": risk_points if decision == "block" else 0,
            "human_review_required": gate.get("requires_human_approval", True),
        },
    }
