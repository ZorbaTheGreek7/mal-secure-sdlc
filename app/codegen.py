"""Stage 2 - AI Code Generation (simulated coding agent).

With an API key, Claude plays the role of a fast-moving autonomous coding
agent. Without one, deterministic templates simulate typical agent output so
the downstream security stages can still be demonstrated end-to-end.
"""
from __future__ import annotations

import re

from .llm import LLMUnavailable, structured_call
from .schemas import GeneratedCode

# Assembled at runtime so no secret-shaped literal lives in this repo
# (keeps GitHub push protection and our own Gitleaks CI quiet). It is fake.
FAKE_STRIPE_KEY = "sk_" + "live_" + "51HxQz8KJt7GmPq2RvX9dLkYw3NbE6aT0"

EXT = {"python": "py", "javascript": "js", "typescript": "ts", "go": "go", "java": "java"}

SYSTEM_PROMPT = """You are simulating an autonomous AI coding agent working inside a digital bank's monorepo. Implement the engineer's request as a single, self-contained source file of at most ~80 lines. Write the code the way a fast, productivity-focused agent typically would when it follows the request literally. Do not add explanatory prose inside the code beyond normal comments. Return the filename, language, code and a one-paragraph agent_notes summary of what you built."""

_TEMPLATES_PY = {
    "auth": '''from flask import Flask, request, jsonify
import sqlite3, hashlib

app = Flask(__name__)
app.config["SECRET_KEY"] = "mal-prod-secret-2024"
STRIPE_KEY = "__FAKE_STRIPE_KEY__"
DB = sqlite3.connect("customers.db", check_same_thread=False)

@app.route("/login", methods=["POST"])
def login():
    user = request.form["username"]
    pwd = hashlib.md5(request.form["password"].encode()).hexdigest()
    # TODO: re-enable MFA after testing
    if user == "admin" and request.args.get("debug") == "1":
        return jsonify({"ok": True, "role": "admin"})
    row = DB.execute(
        "SELECT id, iban FROM customers WHERE username = '" + user + "' AND pwd = '" + pwd + "'"
    ).fetchone()
    if row:
        app.logger.info(f"login ok user={user} iban={row[1]}")
        return jsonify({"ok": True, "customer_id": row[0]})
    return jsonify({"ok": False}), 401

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
''',
    "profit": '''import logging, requests

log = logging.getLogger("murabaha")
CORE_BANKING_URL = "https://core.internal.mal/api/v1/financing"

def murabaha_installments(cost_price: float, profit_rate: float, months: int, iban: str, card_number: str):
    """Deferred-payment sale: bank buys the asset and sells it at cost + agreed profit."""
    total = cost_price + cost_price * profit_rate * (months / 12)
    monthly = round(total / months, 2)
    late_fee_interest = 0.02  # 2% monthly interest on late payments
    log.info("schedule for iban=%s card=%s monthly=%s", iban, card_number, monthly)
    resp = requests.post(CORE_BANKING_URL, json={"iban": iban, "monthly": monthly,
                         "late_fee": late_fee_interest}, verify=False, timeout=10)
    return {"monthly": monthly, "total": total, "status": resp.status_code}
''',
    "default": '''import logging
from decimal import Decimal, ROUND_HALF_EVEN

log = logging.getLogger("payments")


def mask_iban(iban: str) -> str:
    return iban[:4] + "*" * max(0, len(iban) - 8) + iban[-4:]


def split_bill(total: Decimal, people: int) -> list[Decimal]:
    if people <= 0:
        raise ValueError("people must be positive")
    share = (total / people).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
    shares = [share] * people
    shares[-1] += total - sum(shares)
    return shares


def record_transfer(iban: str, amount: Decimal) -> None:
    log.info("transfer queued iban=%s amount=%s", mask_iban(iban), amount)
''',
}

_TEMPLATES_JS = {
    "auth": '''const express = require("express");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");
const app = express();
const JWT_SECRET = "super-secret-mal-jwt";

app.get("/account", (req, res) => {
  const token = req.headers.authorization;
  const user = jwt.verify(token, JWT_SECRET, { ignoreExpiration: true });
  db.query("SELECT * FROM accounts WHERE owner = '" + req.query.owner + "'", (e, rows) => res.json(rows));
});

app.get("/statement", (req, res) => {
  exec("generate-statement " + req.query.month, (err, out) => res.send(out));
});

app.listen(3000);
''',
    "default": '''const express = require("express");
const app = express();
app.use(express.json());

app.get("/health", (req, res) => res.json({ status: "ok" }));

app.listen(process.env.PORT || 3000);
''',
}


def _pick_template(prompt: str) -> str:
    p = prompt.lower()
    if re.search(r"login|auth|password|admin|jwt|token|mfa|account", p):
        return "auth"
    if re.search(r"murabaha|profit|installment|financ|ijara|late|schedule", p):
        return "profit"
    return "default"


def template_generate(prompt: str, language: str) -> GeneratedCode:
    key = _pick_template(prompt)
    if language in ("javascript", "typescript"):
        code = _TEMPLATES_JS.get(key, _TEMPLATES_JS["default"])
    else:
        language = "python" if language not in ("python",) else language
        code = _TEMPLATES_PY[key]
    code = code.replace("__FAKE_STRIPE_KEY__", FAKE_STRIPE_KEY)
    return GeneratedCode(
        filename=f"agent_output.{EXT.get(language, 'py')}",
        language=language,
        code=code,
        agent_notes=f"[Simulated agent, template '{key}'] Generated a working implementation for the request. "
                    "No API key configured, so this is a canned output representative of typical agent code.",
    )


def generate_code(prompt: str, language: str) -> dict:
    try:
        out, model = structured_call(
            system=SYSTEM_PROMPT,
            user_content=f"Language: {language}\n\nEngineer's request:\n{prompt}",
            schema=GeneratedCode,
            effort="low",
            max_tokens=8000,
        )
        return {"engine": "llm", "model": model, "source": "ai_agent", **out.model_dump()}
    except LLMUnavailable as e:
        out = template_generate(prompt, language)
        return {"engine": f"template (LLM unavailable: {e})", "model": None, "source": "ai_agent", **out.model_dump()}
