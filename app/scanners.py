"""Stage 3 - Automated Security Scan.

Runs real tools against the submitted / generated code:
  * Semgrep  - custom Mal fintech rule-pack (rules/semgrep), offline
  * Bandit   - Python SAST
  * Gitleaks - secrets detection

Safety: submitted code is untrusted. It is written to an isolated temp dir and
only ever *parsed* by scanners - never imported or executed. Subprocesses run
without a shell, with timeouts, and the temp dir is always deleted.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .schemas import SEVERITY_ORDER, Finding, ScannerRun

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules" / "semgrep"
TIMEOUT = int(os.getenv("MAL_SCAN_TIMEOUT", "90"))
EXT = {"python": ".py", "javascript": ".js", "typescript": ".ts", "go": ".go", "java": ".java"}


def _find_bin(name: str, env: str) -> str | None:
    if os.getenv(env):
        return os.getenv(env)
    found = shutil.which(name)
    if found:
        return found
    candidates = [
        Path(sys.executable).parent / name,
        Path(sys.executable).parent / f"{name}.exe",
        ROOT / "tools" / name,
        ROOT / "tools" / f"{name}.exe",
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return None


def _run(cmd: list[str], cwd: str | None = None) -> subprocess.CompletedProcess:
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "PYTHONUTF8": "1"}
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT, env=env,
                          encoding="utf-8", errors="replace")


def _version(binary: str, *args: str) -> str | None:
    try:
        out = _run([binary, *args])
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0][:60] if text else None
    except Exception:
        return None


def scanner_inventory() -> dict:
    return {
        "semgrep": _find_bin("semgrep", "SEMGREP_BIN"),
        "bandit": _find_bin("bandit", "BANDIT_BIN"),
        "gitleaks": _find_bin("gitleaks", "GITLEAKS_BIN"),
    }


def _line(code_lines: list[str], n: int | None) -> str | None:
    if n and 0 < n <= len(code_lines):
        return code_lines[n - 1].strip()[:240]
    return None


# --------------------------------------------------------------------- semgrep
def run_semgrep(path: Path, code_lines: list[str]) -> tuple[ScannerRun, list[Finding]]:
    binary = _find_bin("semgrep", "SEMGREP_BIN")
    if not binary:
        return ScannerRun(tool="semgrep", status="unavailable", detail="semgrep not installed"), []
    t0 = time.monotonic()
    proc = _run([binary, "scan", "--config", str(RULES_DIR), "--json", "--metrics=off",
                 "--disable-version-check", "--quiet", "--no-git-ignore", str(path)])
    ms = int((time.monotonic() - t0) * 1000)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return ScannerRun(tool="semgrep", status="error", duration_ms=ms,
                          detail=(proc.stderr or "invalid JSON output")[-400:]), []
    findings = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {}) or {}
        line = r.get("start", {}).get("line")
        rule = r.get("check_id", "").split(".")[-1]
        sev = meta.get("mal_severity") or {"ERROR": "High", "WARNING": "Medium"}.get(r.get("extra", {}).get("severity"), "Low")
        findings.append(Finding(
            id="", tool="semgrep", rule_id=rule, title=rule.replace("mal-", "").replace("-", " ").capitalize(),
            message=r.get("extra", {}).get("message", ""), severity=sev, cwe=meta.get("cwe"),
            line=line, snippet=_line(code_lines, line),
        ))
    errors = [e.get("message", "")[:200] for e in data.get("errors", []) if e.get("level") == "error"]
    status = "error" if (proc.returncode not in (0, 1) and not findings) else "ok"
    return ScannerRun(tool="semgrep", status=status, version=data.get("version"), duration_ms=ms,
                      finding_count=len(findings), detail="; ".join(errors) or None), findings


# ---------------------------------------------------------------------- bandit
_BANDIT_SEV = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


def run_bandit(path: Path, code_lines: list[str], language: str) -> tuple[ScannerRun, list[Finding]]:
    if language != "python":
        return ScannerRun(tool="bandit", status="skipped", detail="Bandit only analyses Python"), []
    binary = _find_bin("bandit", "BANDIT_BIN")
    if not binary:
        return ScannerRun(tool="bandit", status="unavailable", detail="bandit not installed"), []
    t0 = time.monotonic()
    proc = _run([binary, "-f", "json", "-q", str(path)])
    ms = int((time.monotonic() - t0) * 1000)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return ScannerRun(tool="bandit", status="error", duration_ms=ms, detail=(proc.stderr or "")[-400:]), []
    findings = []
    for r in data.get("results", []):
        cwe = r.get("issue_cwe", {}) or {}
        line = r.get("line_number")
        sev = _BANDIT_SEV.get(r.get("issue_severity", "LOW"), "Low")
        # Low-confidence Bandit hits are downgraded one level to cut noise.
        if r.get("issue_confidence") == "LOW" and sev != "Low":
            sev = "Medium" if sev == "High" else "Low"
        test_id = r.get("test_id", "")
        cwe_id = _BANDIT_CWE_OVERRIDE.get(test_id) or (f"CWE-{cwe['id']}" if cwe.get("id") else None)
        findings.append(Finding(
            id="", tool="bandit", rule_id=f"{test_id}:{r.get('test_name')}",
            title=r.get("test_name", "").replace("_", " ").capitalize(),
            message=r.get("issue_text", ""), severity=sev,
            cwe=cwe_id, line=line, snippet=_line(code_lines, line),
        ))
    return ScannerRun(tool="bandit", status="ok", version=_version(binary, "--version"), duration_ms=ms,
                      finding_count=len(findings)), findings


# -------------------------------------------------------------------- gitleaks
_CRITICAL_SECRET = re.compile(r"private-key|aws|gcp|stripe|azure|github|gitlab|slack|anthropic|openai", re.I)


def run_gitleaks(workdir: Path, code_lines: list[str]) -> tuple[ScannerRun, list[Finding]]:
    binary = _find_bin("gitleaks", "GITLEAKS_BIN")
    if not binary:
        return ScannerRun(tool="gitleaks", status="unavailable", detail="gitleaks not installed"), []
    report = workdir.parent / "gitleaks-report.json"
    t0 = time.monotonic()
    proc = _run([binary, "dir", str(workdir), "--report-format", "json", "--report-path", str(report),
                 "--no-banner", "--redact", "--exit-code", "0", "--log-level", "error"])
    ms = int((time.monotonic() - t0) * 1000)
    if proc.returncode != 0 or not report.exists():
        return ScannerRun(tool="gitleaks", status="error", duration_ms=ms, detail=(proc.stderr or "")[-400:]), []
    try:
        data = json.loads(report.read_text(encoding="utf-8") or "[]")
    except json.JSONDecodeError:
        data = []
    findings = []
    for r in data or []:
        line = r.get("StartLine")
        rule = r.get("RuleID", "secret")
        findings.append(Finding(
            id="", tool="gitleaks", rule_id=rule, title=f"Secret detected: {r.get('Description') or rule}",
            message=f"{r.get('Description', 'Secret')} committed in source (value redacted). Rotate it and move it to the secrets manager.",
            severity="Critical" if _CRITICAL_SECRET.search(rule) else "High",
            cwe="CWE-798", line=line, snippet=r.get("Match"),
        ))
    return ScannerRun(tool="gitleaks", status="ok", version=_version(binary, "version"), duration_ms=ms,
                      finding_count=len(findings)), findings


# ------------------------------------------------------------------ orchestrate
# Normalise tool-specific CWEs onto one taxonomy so cross-tool hits correlate.
_CWE_ALIASES = {"CWE-259": "CWE-798", "CWE-321": "CWE-798", "CWE-328": "CWE-327"}
_BANDIT_CWE_OVERRIDE = {"B201": "CWE-489"}  # flask debug: Bandit reports generic CWE-94


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge hits from different tools for the same CWE within +/-2 lines (multi-line
    statements are reported on different lines by different tools); keep the highest
    severity and record every tool that corroborated the finding."""
    merged: list[Finding] = []
    for f in findings:
        f = f.model_copy()
        if f.cwe:
            f.cwe = _CWE_ALIASES.get(f.cwe, f.cwe)
        window = 0 if f.cwe == "CWE-798" else 2  # distinct secrets on adjacent lines stay distinct
        match = next((m for m in merged if f.cwe and m.cwe == f.cwe and f.line and m.line
                      and abs(m.line - f.line) <= window), None)
        if match:
            if f.tool not in match.tool.split("+"):
                match.tool = f"{match.tool}+{f.tool}"
            if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[match.severity]:
                match.severity = f.severity
                match.message, match.title, match.rule_id = f.message, f.title, f.rule_id
        else:
            merged.append(f)
    out = sorted(merged, key=lambda f: (-SEVERITY_ORDER[f.severity], f.line or 0))
    for i, f in enumerate(out, 1):
        f.id = f"F{i}"
    return out


def safe_filename(name: str | None, language: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]", "_", (name or "").split("/")[-1].split("\\")[-1])[:80]
    if not base or base.startswith("."):
        base = "submission"
    if not base.endswith(EXT[language]):
        base = Path(base).stem + EXT[language]
    return base


def scan_code(code: str, language: str, filename: str | None = None) -> dict:
    code_lines = code.splitlines()
    tmp = Path(tempfile.mkdtemp(prefix="malscan-"))
    try:
        src_dir = tmp / "src"
        src_dir.mkdir()
        path = src_dir / safe_filename(filename, language)
        path.write_text(code, encoding="utf-8")

        runs, all_findings = [], []
        for runner in (
            lambda: run_semgrep(path, code_lines),
            lambda: run_bandit(path, code_lines, language),
            lambda: run_gitleaks(src_dir, code_lines),
        ):
            try:
                run, found = runner()
            except subprocess.TimeoutExpired as e:
                run, found = ScannerRun(tool=str(e.cmd[0]), status="error", detail="timeout"), []
            runs.append(run)
            all_findings.extend(found)

        findings = _dedupe(all_findings)
        counts = {s: sum(1 for f in findings if f.severity == s) for s in ("Critical", "High", "Medium", "Low", "Info")}
        return {
            "scanners": [r.model_dump() for r in runs],
            "findings": [f.model_dump() for f in findings],
            "counts": counts,
            "raw_finding_count": len(all_findings),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
