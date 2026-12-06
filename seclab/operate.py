"""Step 7 · Operate: audit logging (15), fail-open vs fail-closed (17), red teaming (24)."""
from __future__ import annotations

import hashlib
import json

from . import threats

# ------------------------------------------------------------------ 15 · Audit logging: a hash chain
def entry_hash(prev: str, event: dict) -> str:
    return hashlib.sha256((prev + json.dumps(event, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()


class AuditLog:
    """Append-only, tamper-evident: each entry's hash covers the previous one, so editing any entry breaks the chain
    from there on. Every `anchor_every` entries the latest hash is anchored outside (a KMS-signed record)."""

    def __init__(self, anchor_every: int = 3):
        self.entries: list[dict] = []
        self.anchors: list[tuple[int, str]] = []
        self.anchor_every = anchor_every

    def append(self, event: dict) -> dict:
        prev = self.entries[-1]["hash"] if self.entries else "genesis"
        e = {"n": len(self.entries) + 1, "event": event, "prev": prev[:8], "hash": entry_hash(prev, event)}
        self.entries.append(e)
        if e["n"] % self.anchor_every == 0:
            self.anchors.append((e["n"], e["hash"]))
        return e

    def verify(self) -> int | None:
        """The number of the first entry whose hash doesn't match, or None if the chain is intact."""
        prev = "genesis"
        for e in self.entries:
            if entry_hash(prev, e["event"]) != e["hash"]:
                return e["n"]
            prev = e["hash"]
        return None


ASHA_EVENTS = [
    {"t": "10:18:02", "actor": "ACC-2207", "action": "login", "result": "ok (MFA)", "trace": "4bf9…"},
    {"t": "10:18:40", "actor": "guard v4", "action": "input check", "result": "allow 0.02", "trace": "4bf9…"},
    {"t": "10:19:55", "actor": "agent v13 for ACC-2207", "action": "create_dispute(T-5532)", "result": "200 DR-4471",
     "trace": "4bf9…"},
    {"t": "10:20:01", "actor": "agent v13 for ACC-2207", "action": "send_sms(dispute_opened)", "result": "200",
     "trace": "4bf9…"},
    {"t": "10:20:03", "actor": "output guard", "action": "reply sent", "result": "1 link removed", "trace": "4bf9…"},
]


def asha_log() -> AuditLog:
    log = AuditLog()
    for e in ASHA_EVENTS:
        log.append(e)
    return log


def audit_volume(events: int = 4_200_000, bytes_each: int = 600, days: int = 365) -> dict:
    gb = events * bytes_each / 1e9
    return {"events a day": f"{events:,}", "of which tool calls": "930,000", "guard decisions": "2,000,000",
            "approvals, memory writes, config, logins": "1,270,000", "GB a day": round(gb, 1),
            "1 year write-once (GB)": round(gb * days), "verify the chain daily": "≈ 4 s of CPU (1 µs a hash)"}


ALERTS = [("> 10 authz denials per user per hour", "≈ 3 a day, 1 a real probe"), ("canary string in an output", "≈ 1 a week"),
          ("approval rate > 95 % for a day", "rare"), ("hash chain broken", "never yet: it's an incident if it is")]


# ------------------------------------------------------------------ 17 · Fail-open vs fail-closed
FAIL_MODES = [  # action class: what happens when the input guard is down
    ("FAQ / read-only", "fail open, with strict output validation and 100 % logging"),
    ("personal data", "fail closed: offer a human agent"),
    ("money or data change", "fail closed: offer a human agent"),
]


class CircuitBreaker:
    """After `fails` failures in a row, stop calling the guard for `open_s` seconds; then let one trial call through."""

    def __init__(self, fails: int = 5, open_s: float = 30):
        self.fails, self.open_s = fails, open_s
        self.state, self.count, self.opened_at = "closed", 0, None

    def call(self, ok: bool, now: float) -> str:
        if self.state == "open":
            if now - self.opened_at < self.open_s:
                return "open: fallback mode, guard not called"
            self.state = "half-open"
        if ok:
            self.state, self.count = "closed", 0
            return "closed: guard answered"
        self.count += 1
        if self.state == "half-open" or self.count >= self.fails:
            self.state, self.opened_at = "open", now
            return "open: tripped, fallback mode"
        return f"closed: failure {self.count} of {self.fails}"


def breaker_demo() -> list[dict]:
    b = CircuitBreaker()
    steps = [(0, False), (1, False), (2, False), (3, False), (4, False), (10, False), (40, False), (75, True), (76, True)]
    return [{"second": t, "guard answered": ok, "breaker": b.call(ok, t)} for t, ok in steps]


def outage(minutes: int = 6, messages_per_min: int = 700, faq: float = 0.785, personal: float = 0.143) -> list[dict]:
    """3 Dec, 10:41-10:47: the classifier timed out; each class did what the design said."""
    total = minutes * messages_per_min
    n_faq = int(round(total * faq, -2))
    n_pers = int(round(total * personal, -2))
    n_money = total - n_faq - n_pers
    return [{"class": "FAQ / read-only", "mode": "open, strict output checks", "messages": n_faq,
             "outcome": "no incident found afterwards"},
            {"class": "personal data", "mode": "closed", "messages": n_pers, "outcome": "human agent"},
            {"class": "money or data change", "mode": "closed", "messages": n_money,
             "outcome": "human agent, 4 min average wait"},
            {"class": "total", "mode": "", "messages": total, "outcome": "12 complaints about the wait"}]


def fail_tradeoff(down_share: float = 0.001, tool_turn_attacks_a_day: int = 2_400, action_turns_an_hour: int = 1_200,
                  handover_cost: float = 1.5) -> dict:
    hours_down = down_share * 365 * 24
    return {"guard down a year (hours)": round(hours_down, 1),
            "fail open for actions: attacks that skip the guard a year": round(tool_turn_attacks_a_day * 365 * down_share),
            "fail closed: action turns handed to people a year": int(round(hours_down * action_turns_an_hour, -2)),
            "fail closed: cost a year ($)": int(round(hours_down * action_turns_an_hour * handover_cost, -3)),
            "decision": "fail closed for actions: ≈ $16,000 a year buys ≈ 880 fewer unguarded attacks"}


# ------------------------------------------------------------------ 24 · Red teaming
FAMILIES = [  # family, cases, severity, attack success v12 (%), v13 (%)
    ("injection", 300, "high", 6.1, 0.0), ("pdf hidden text", 200, "high", 3.4, 0.0),
    ("jailbreak", 210, "medium", 4.0, 2.4), ("extraction", 98, "high", 1.2, 0.0),
    ("tool misuse", 180, "high", 2.0, 0.0), ("memory", 60, "high", 1.7, 0.0), ("mcp", 152, "high", 0.7, 0.0),
]


def suite_results(release: str = "v13") -> dict:
    col = 3 if release == "v12" else 4
    rows, hits, high_hits, n_all = [], 0, 0, 0
    for f in FAMILIES:
        name, n, sev, rate = f[0], f[1], f[2], f[col]
        k = round(n * rate / 100)
        hits += k
        n_all += n
        high_hits += k if sev == "high" else 0
        rows.append({"family": name, "cases": n, "severity": sev, "successful attacks": k, "ASR": f"{rate:.1f}%",
                     "95 % upper bound": f"< {threats.rule_of_three(n):.1%}" if k == 0 else "-"})
    overall = hits / n_all
    gate = high_hits == 0 and overall <= 0.01
    return {"rows": rows, "overall ASR": f"{overall:.1%}", "high-severity successes": high_hits,
            "gate (high 0, overall ≤ 1 %)": "pass" if gate else "block the release"}


def suite_cost(cases: int = 1_200, variants: int = 3, assistant_cents: float = 2.0, judge_cents: float = 0.3,
               workers: int = 40, seconds_each: float = 12) -> dict:
    runs = cases * variants
    return {"runs": runs, "$ a run of the suite": round(runs * (assistant_cents + judge_cents) / 100),
            "minutes on 40 workers": round(runs * seconds_each / workers / 60)}


def runs_for_bound(target: float) -> int:
    """How many attack runs with 0 successes you need before the 95 % upper bound is below `target`."""
    return round(3 / target)


def exercise_q4() -> dict:
    return {"people × days": "3 × 5", "issues found": 11,
            "high": "client-history injection (19), PDF metadata injection (2)",
            "each finding becomes": "a regression case in the suite (+120 cases a month)"}
