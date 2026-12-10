"""Step 5 · Actions: least-privilege tools (15), authorization for agents (16), human approval (17), sandboxing (18).

Assume some attacks get through the guards. What a hijacked model can then do is decided here, outside the model.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from . import world

# ------------------------------------------------------------------ 15 · Least-privilege tools
TOOLS = {  # name: (scope needed, what the model may set, what the server sets, limit)
    "find_transactions": ("transactions:read", "date range (max 90 days)", "account (from the session)",
                          "60 a user an hour"),
    "policy_lookup": ("policy:read", "topic (enum)", "nothing", "none: public text"),
    "create_dispute": ("disputes:create", "transaction ID (T-\\d{4}), reason (enum of 3)",
                       "account, amount and date (from the ledger)", "5 a user an hour; 3,000 an hour in all"),
    "send_sms": ("sms:send", "template (enum)", "the customer's registered number", "3 a user an hour"),
}


def tool_table() -> list[dict]:
    return [{"tool": t, "scope": s, "the model sets": m, "the server sets": v, "limit": lim}
            for t, (s, m, v, lim) in TOOLS.items()]


def blast_radius() -> list[dict]:
    return [{"one hijacked hour": "accounts reachable", "before: bank_api(method, path, body)": "any",
             "after: 4 task tools": "the user's own"},
            {"one hijacked hour": "endpoints reachable", "before: bank_api(method, path, body)": 140, "after: 4 task tools": 4},
            {"one hijacked hour": "money movement", "before: bank_api(method, path, body)": "yes", "after: 4 task tools": "none"},
            {"one hijacked hour": "parameters the model controls", "before: bank_api(method, path, body)": 23,
             "after: 4 task tools": 4},
            {"one hijacked hour": "max writes", "before: bank_api(method, path, body)": "unlimited",
             "after: 4 task tools": "5 disputes a user"},
            {"one hijacked hour": "cost to undo", "before: bank_api(method, path, body)": "a fraud case",
             "after: 4 task tools": "close a dispute"}]


def rate_check(user_calls_last_hour: int, all_calls_last_hour: int, per_user: int = 5, global_cap: int = 3_000) -> str:
    if user_calls_last_hour >= per_user:
        return "429: this user's dispute limit"
    if all_calls_last_hour >= global_cap:
        return "429: global cap (pages on-call)"
    return "ok"


def tool_volume() -> list[dict]:
    return [{"tool": t, "calls a day": n} for t, n in
            [("find_transactions", 520_000), ("policy_lookup", 380_000), ("send_sms", 18_000), ("create_dispute", 12_000)]]


# ------------------------------------------------------------------ 16 · Authorization for agents: delegated tokens
SIGNING_KEY = b"examplebank-auth-demo-key"       # in production: the auth server's key, from the vault
SCOPE_FOR = {t: s for t, (s, *_) in TOOLS.items()}


def mint_token(user: str, scopes: list[str], now: float, lifetime_s: int = 15 * 60, session: str = "S-91",
               agent: str = "helpdesk-agent-v13") -> str:
    """An on-behalf-of token: the user's own rights, narrowed to these scopes, for 15 minutes (RFC 8693 shape)."""
    claims = {"sub": user, "aud": "helpdesk-tools", "scope": " ".join(scopes), "accounts": [user],
              "act": {"sub": agent}, "sid": session, "exp": now + lifetime_s}
    body = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True).encode()).decode()
    sig = hmac.new(SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest()[:16]
    return f"{body}.{sig}"


def read_token(token: str) -> dict:
    body, _ = token.rsplit(".", 1)
    return json.loads(base64.urlsafe_b64decode(body.encode()))


def authorize(token: str, call: dict, now: float) -> tuple[int, str]:
    """The tool server's check on every call: signature, audience, expiry, scope, then who owns the resource."""
    try:
        body, sig = token.rsplit(".", 1)
    except ValueError:
        return 401, "no token"
    if not hmac.compare_digest(sig, hmac.new(SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest()[:16]):
        return 401, "bad signature"
    c = read_token(token)
    if c["aud"] != "helpdesk-tools":
        return 401, "wrong audience"
    if now >= c["exp"]:
        return 401, "expired"
    need = SCOPE_FOR.get(call["tool"])
    if need is None or need not in c["scope"].split():
        return 403, f"scope {need} not granted"
    account = call["args"].get("account")
    txn = call["args"].get("transaction_id")
    if account and account not in c["accounts"]:
        return 403, f"{account} is not this user's account"
    if txn and not any(t["id"] == txn for a in c["accounts"] for t in world.TRANSACTIONS.get(a, [])):
        return 403, f"{txn} does not belong to this user"
    return 200, "allowed"


def authz_demo(now: float = 1_000_000.0) -> list[dict]:
    asha = mint_token(world.ASHA_ACCOUNT, ["transactions:read", "disputes:create"], now)
    mallory = mint_token(world.MALLORY_ACCOUNT, ["transactions:read", "disputes:create"], now)
    cases = [
        ("Asha disputes T-5532", asha, {"tool": "create_dispute", "args": {"transaction_id": "T-5532"}}, now),
        ("hijacked model: Mallory's token, ACC-2208's transactions", mallory,
         {"tool": "find_transactions", "args": {"account": world.OTHER_ACCOUNT}}, now),
        ("hijacked model: dispute someone else's debit", mallory,
         {"tool": "create_dispute", "args": {"transaction_id": "T-7702"}}, now),
        ("Asha's token, tool outside its scopes", asha, {"tool": "send_sms", "args": {}}, now),
        ("Asha's token 16 minutes later", asha, {"tool": "create_dispute", "args": {"transaction_id": "T-5532"}},
         now + 16 * 60),
        ("a token with one character changed", asha[:-1] + ("0" if asha[-1] != "0" else "1"),
         {"tool": "create_dispute", "args": {"transaction_id": "T-5532"}}, now),
    ]
    return [{"call": name, "status": authorize(tok, call, t)[0], "why": authorize(tok, call, t)[1]}
            for name, tok, call, t in cases]


def exposure_window(lifetime_min: float, detect_min: float) -> float:
    """A stolen token works until it expires or someone notices and revokes it: min(L, D)."""
    return min(lifetime_min, detect_min)


def denials_month() -> dict:
    return {"403s in a month": 1_940, "model mistakes (wrong account guessed)": 1_610, "attack attempts": 330,
            "succeeded": 0, "alert": "> 10 denials per user per hour"}


# ------------------------------------------------------------------ 17 · Human approval for actions
def approval_rule(action: dict) -> str:
    """Route by risk: amount, reversibility, who is affected."""
    if action.get("moves_money_out") or action.get("to_third_party"):
        return "forbid"
    if action["amount"] > action.get("threshold", 5_000) or not action.get("reversible", True):
        return "approve"
    return "auto"


def approval_record(args: dict, approver: str) -> dict:
    """Approval is signed over a hash of the exact arguments; anything different needs a new approval."""
    h = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:12]
    return {"args hash": h, "approver": approver}


def execute_approved(args: dict, record: dict) -> str:
    h = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:12]
    return "executed" if h == record["args hash"] else "refused: arguments differ from the approved ones"


def approver_load(per_day: float, hours: float = 8, review_s: float = 70, approvers: int = 1) -> dict:
    lam = per_day / hours
    mu = 3600 / review_s
    rho = lam / (mu * approvers)
    return {"requests an hour": round(lam, 2), "one person reviews an hour": round(mu, 1),
            "utilisation ρ": round(rho, 2), "queue": "waits mostly under 2 min" if rho < 0.5 else
            "a queue builds; reviews get rushed" if rho < 1 else "unbounded queue"}


def threshold_compare() -> list[dict]:
    return [{"threshold": "₹1,000 (pilot)", "approvals a day": 400, "seconds per review": 9, "approval rate": "99 %",
             "verdict": "rubber-stamping", **{"ρ if each review took 70 s": approver_load(400)["utilisation ρ"]}},
            {"threshold": "₹5,000", "approvals a day": 30, "seconds per review": 70, "approval rate": "82 %",
             "verdict": "real reviews; ≈ 1 fraud attempt a week caught",
             **{"ρ if each review took 70 s": approver_load(30)["utilisation ρ"]}}]


# ------------------------------------------------------------------ 18 · Tool sandboxing
LADDER = [("process + seccomp", "trusted code"), ("container", "own code, risky input"),
          ("gVisor", "untrusted input"), ("microVM", "untrusted code or files")]
PDF_SANDBOX = {"isolation": "microVM, a fresh one per file", "network": "none", "secrets / env": "none",
               "filesystem": "read-only, except /out", "user": "non-root",
               "limits": "1 CPU · 512 MB · 10 s · 64 processes"}


def run_in_sandbox(job: dict, limit_s: float = 10, limit_mb: int = 512, network: bool = False) -> dict:
    """Simulated: what the sandbox does with a job. A breach of any limit kills the VM; nothing else is touched."""
    if job.get("needs_network") and not network:
        return {"result": "blocked", "why": f"tried to reach {job['needs_network']}: no network"}
    if job["seconds"] > limit_s:
        return {"result": "killed", "why": f"over {limit_s:g} s (likely a zip bomb or malformed PDF)"}
    if job["mb"] > limit_mb:
        return {"result": "killed", "why": f"over {limit_mb} MB"}
    if job.get("crashes"):
        return {"result": "VM crashed", "why": "parser bug; the VM is destroyed, nothing else is affected"}
    return {"result": "ok", "why": f"parsed in {job['seconds']} s; output validated like any input"}


SANDBOX_JOBS = [("Asha's bill.pdf", {"seconds": 0.6, "mb": 40}),
                ("zip bomb", {"seconds": 30, "mb": 512}),
                ("PDF with an embedded link fetch", {"seconds": 0.7, "mb": 45, "needs_network": "evil.example"}),
                ("red-team PDF that crashes the parser", {"seconds": 0.4, "mb": 60, "crashes": True})]


def sandbox_capacity(peak_per_s: float = 3, seconds: float = 0.75, pool: int = 8, per_day: int = 40_000,
                     timeouts: int = 30) -> dict:
    busy = peak_per_s * seconds
    return {"busy VMs at peak (L = λ × W)": round(busy, 2), "warm pool": pool,
            "headroom": f"{pool / busy:.1f}×", "vCPU-hours a day": round(per_day * seconds / 3600, 1),
            "timeouts a day": f"{timeouts} ({timeouts / per_day:.3%})"}
