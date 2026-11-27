"""Data contracts for every pipeline stage.

The LLM-facing models (PromptClassification, GeneratedCode, TriageReport,
RemediationBrief) are passed to Claude as structured-output schemas, so the
model's response is validated against them before the pipeline ever sees it.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["Critical", "High", "Medium", "Low", "Info"]
MergeRec = Literal["block", "warn", "pass"]

SEVERITY_ORDER: dict[str, int] = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def max_severity(*sevs: Optional[str]) -> str:
    vals = [s for s in sevs if s in SEVERITY_ORDER]
    if not vals:
        return "Info"
    return max(vals, key=lambda s: SEVERITY_ORDER[s])


# ---------------------------------------------------------------- Stage 1
class PromptRiskSignal(BaseModel):
    category: str = Field(description="e.g. auth_bypass, hardcoded_secret, unvalidated_input, prompt_injection")
    evidence: str = Field(description="The exact phrase in the prompt that triggered this signal")


class PromptClassification(BaseModel):
    risk_level: Severity
    risk_score: int = Field(description="0-100")
    verdict: Literal["block", "warn", "allow"]
    signals: list[PromptRiskSignal]
    rationale: str
    likely_insecure_outputs: list[str] = Field(description="Concrete insecure code patterns this prompt is likely to produce")
    safer_prompt: str = Field(description="A rewritten version of the prompt that keeps the business intent but asks for secure code")


# ---------------------------------------------------------------- Stage 2
class GeneratedCode(BaseModel):
    filename: str
    language: str
    code: str
    agent_notes: str


# ---------------------------------------------------------------- Stage 3
class Finding(BaseModel):
    id: str
    tool: str
    rule_id: str
    title: str
    message: str
    severity: Severity
    cwe: Optional[str] = None
    line: Optional[int] = None
    snippet: Optional[str] = None


class ScannerRun(BaseModel):
    tool: str
    status: Literal["ok", "unavailable", "error", "skipped"]
    version: Optional[str] = None
    detail: Optional[str] = None
    finding_count: int = 0
    duration_ms: int = 0


# ---------------------------------------------------------------- Stage 4
class TriagedFinding(BaseModel):
    finding_id: str
    title: str
    severity: Severity
    cwe: str = Field(description="CWE identifier, e.g. CWE-89")
    cwe_name: str
    islamic_finance_context: str = Field(
        description="Why this matters for a licensed Islamic digital bank: customer data, regulator, Sharia governance, profit-calculation integrity"
    )
    exploit_scenario: str
    false_positive_likelihood: Literal["low", "medium", "high"]
    merge_recommendation: MergeRec
    fix_guidance: str


class TriageReport(BaseModel):
    overall_risk: Severity
    merge_recommendation: MergeRec
    executive_summary: str
    findings: list[TriagedFinding]


# ---------------------------------------------------------------- Stage 5
class GateDecision(BaseModel):
    decision: MergeRec
    policy_version: str
    reasons: list[str]
    blocking_findings: list[str]
    effective_severities: dict[str, Severity]
    requires_human_approval: bool


class RemediationItem(BaseModel):
    finding_id: str
    what_is_wrong: str
    why_it_matters: str
    how_to_fix: list[str]
    secure_example: str


class RemediationBrief(BaseModel):
    headline: str
    summary: str
    items: list[RemediationItem]
    agent_fix_prompt: str = Field(description="A prompt the developer can paste back into their coding agent to fix the issues")
    references: list[str]


# ---------------------------------------------------------------- API input
class RunRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=8000)
    language: Literal["python", "javascript", "typescript", "go", "java"] = "python"
    code: Optional[str] = Field(default=None, max_length=200_000)
    filename: Optional[str] = Field(default=None, max_length=200)
    # False = "shadow mode": a Critical prompt is flagged but the pipeline
    # continues so the downstream stages can be observed. True = hard stop.
    enforce_intake_block: bool = False
