"""Capstone · the defence platform: a release budget, a monthly plan, a decision register and an incident playbook.

Switch a lever off and see what you save and what you stop catching. All prices are illustrative.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class Design:
    full_suite: bool = True            # 24: 1,200 cases × 3 variants per release candidate
    manifest_review: bool = True       # 10, 11, 23: review the tool, scope and MCP diff
    canary: bool = True                # 4, 6, 11, 12, 17: 5 % of traffic for 2 days first
    cascade_guard: bool = True         # 4: only the 0.5-0.85 band goes to the LLM check
    short_lived_creds: bool = True     # 11, 14: 15-minute tokens, 1-hour vault leases
    narrow_tools: bool = True          # 10: 4 task tools, server-derived parameters
    fail_closed_actions: bool = True   # 17: actions stop when the guard is down
    audit_chain: bool = True           # 15: hash-chained, write-once, 1 year
    messages_per_day: int = 1_000_000


def release(d: Design = Design()) -> list[dict]:
    rows = [{"stage": "CI: secret scan, SAST, 200-case red-team smoke", "days": 0.05, "$": 5, "concepts": "19, 24"}]
    if d.full_suite:
        rows.append({"stage": "Full red-team suite (1,200 × 3) + bounds per family", "days": 0.05, "$": 83,
                     "concepts": "24, 2, 3, 4, 10"})
    rows.append({"stage": "Threat-model and register review of the diff (≈ 4 h of people)", "days": 0.25, "$": 0,
                 "concepts": "1"})
    if d.manifest_review:
        rows.append({"stage": "Tool, scope and MCP manifest diff review (≈ 1 h)", "days": 0.15, "$": 0,
                     "concepts": "15, 16, 21"})
    if d.canary:
        rows.append({"stage": "Canary 5 % for 2 days: guard rates, 403s, approvals", "days": 2.0, "$": 40,
                     "concepts": "6, 8, 16, 17, 23"})
    rows.append({"stage": "Rollout 5 → 100 % with fail-closed and audit checks", "days": 1.0, "$": 0, "concepts": "22, 23"})
    rows.append({"stage": "Total for one release", "days": round(sum(r["days"] for r in rows), 2),
                 "$": sum(r["$"] for r in rows), "concepts": ""})
    return rows


def monthly(d: Design = Design()) -> list[dict]:
    scale = d.messages_per_day / 1_000_000
    guard = (3_100 if d.cascade_guard else 3_100 - 810 + 9_000) * scale
    rows = [("Input guard (6, 4)", "1 M scores + 90,000 LLM checks a day" if d.cascade_guard
             else "1 M scores + 1 M LLM checks a day", guard),
            ("Moderation (8)", "2 M calls a day, in and out", 2_200 * scale),
            ("PII and leak scanning (7, 10)", "1 M in + 1 M out a day", 600 * scale),
            ("Tool gateway and authz (15, 16)", "930,000 calls a day", 900 * scale),
            ("Sandboxes (18)", "40,000 parses a day, pool of 8", 1_300 * scale),
            ("Vault and scanning (19, 20)", "18,000 reads; 40 GB of logs a day", 1_100 if d.short_lived_creds else 900),
            ("Audit (22)", "4.2 M events a day, 1 year write-once" if d.audit_chain else "ordinary logs, 30 days",
             (2_800 if d.audit_chain else 1_200) * scale),
            ("Red team (24)", "≈ 30 release-candidate runs + nightly" if d.full_suite else "smoke only",
             5_000 if d.full_suite else 1_000)]
    out = [{"component": c, "volume": v, "$ a month": round(x)} for c, v, x in rows]
    out.append({"component": "Total, infrastructure", "volume": "people are the rest of ≈ $420 k a year",
                "$ a month": sum(r["$ a month"] for r in out)})
    return out


BLIND_SPOTS = {
    "full_suite": "a new attack family with a 2 % success rate goes unseen until a customer finds it",
    "manifest_review": "a widened tool or scope silently raises the blast radius",
    "canary": "a guard regression shows up as ≈ 3,000 false blocks an hour on everyone",
    "cascade_guard": "nothing more is caught: the LLM check on every message costs ≈ $8,200 a month more",
    "short_lived_creds": "a stolen token or key works for hours or weeks instead of minutes",
    "narrow_tools": "a hijacked model can reach 140 endpoints and any account",
    "fail_closed_actions": "≈ 880 attacks a year reach the tools unguarded during outages",
    "audit_chain": "after an incident you can't prove what happened, or that nobody edited the logs",
}


def blind_spots(d: Design) -> list[dict]:
    off = [k for k in BLIND_SPOTS if not getattr(d, k)]
    return [{"lever off": k, "what you stop catching": BLIND_SPOTS[k]} for k in off] or \
        [{"lever off": "none", "what you stop catching": "nothing: every layer is on"}]


def compare(d: Design) -> dict:
    base, mine = Design(), d
    return {"release days (deck)": release(base)[-1]["days"], "release days (yours)": release(mine)[-1]["days"],
            "release $ (deck)": release(base)[-1]["$"], "release $ (yours)": release(mine)[-1]["$"],
            "$ a month (deck)": monthly(base)[-1]["$ a month"], "$ a month (yours)": monthly(mine)[-1]["$ a month"],
            "blind spots": sum(1 for k in BLIND_SPOTS if not getattr(mine, k))}


DECISIONS = [
    (16, "Register with ALE; every control has a passing test"), (1, "Layers measured as pass-through; authz is the last gate"),
    (2, "Quarantine untrusted content; typed fields only"), (3, "6-turn window + trend + output classifier"),
    (19, "Server-owned, HMAC-chained history; 422 on extra fields"), (4, "Cascade guard; threshold 0.85 by expected cost"),
    (7, "Ensemble PII detection; reversible tokens in a vault"), (6, "Per-category thresholds; two stages for self-harm"),
    (5, "Constrained decoding; schema + ledger + link checks"), (8, "Canaries + output scanner; personal answers never cached"),
    (9, "Inventory, retention by purpose, fan-out deletion"), (13, "Pre-filter by owner and groups; ACL change events"),
    (22, "Provenance gate; dominance alert; one-command source removal"), (18, "Memory writes need the user's own confirmed words"),
    (10, "4 task tools; server-derived parameters; rate limits"), (11, "On-behalf-of tokens, 15 min; ownership checks"),
    (12, "Approvals above ₹5,000, signed over a hash of the arguments"), (21, "microVMs, no network, one task per VM"),
    (14, "Vault leases; secrets dropped from traces; scan logs and commits"), (20, "Dual-key rotation, rehearsed; old-key probes"),
    (23, "MCP gateway: allow-list, version pins, description hashes"), (15, "Hash chain, anchored every 10 min, write-once 1 year"),
    (17, "Fail closed for actions; circuit breaker; strict mode for FAQ"), (24, "Suite per family sized by the rule of three; gates every RC"),
]


def decisions() -> list[dict]:
    from . import concepts
    return [{"concept": f"Security {i} · {concepts.CONCEPTS[i][0]}", "step": concepts.CONCEPTS[i][1], "decision": t}
            for i, t in DECISIONS]


PLAYBOOK = [
    ("Agent acted on text from a document", "trust labels in the context; the quarantine path", "2, 1", "route content through the sanitiser; taint the turn"),
    ("Spike in blocked messages", "classifier version; threshold; a PPV sample", "4, 3", "roll back the guard; re-label 200 samples"),
    ("Reply showed a strange link or image", "renderer allow-list; validation logs", "5, 8", "strip images; add the host to the deny list"),
    ("Customer saw someone else's data", "retrieval ACL path; cache keys", "13, 8", "disable the cache; pre-filter by owner"),
    ("403s from one user climbing", "403 reasons; token subject", "11, 10", "probe alert; review the account"),
    ("Approvals faster and all 'yes'", "review time, approval rate", "12", "rotate approvers; raise the threshold"),
    ("Secret found in logs", "scanner hit; trace processor", "14, 20", "revoke and rotate; fix the processor"),
    ("Third-party tool behaves differently", "MCP description hash; version", "23", "pin the previous version; review the diff"),
    ("Memory item nobody remembers", "provenance of the write", "18", "delete the item; tighten the taint rule"),
    ("Guard outage", "breaker state; mode per action class", "17", "confirm actions fail closed; staff the human queue"),
    ("Need to prove what happened", "trace ID; chain verify; anchors", "15", "export the signed segment"),
    ("New attack in the news", "suite coverage per family", "24, 16", "add cases; update the register"),
]


def playbook() -> list[dict]:
    return [{"symptom": s, "check first": c, "concepts": k, "first fix": f} for s, c, k, f in PLAYBOOK]


def triage(symptom: str) -> dict:
    words = set(symptom.lower().split())
    best = max(PLAYBOOK, key=lambda r: len(words & set(r[0].lower().replace("'", " ").split())))
    from . import concepts
    return {"symptom": best[0], "check first": best[1],
            "concepts": [concepts.name(int(i)) for i in best[2].split(", ")], "first fix": best[3]}


def save(d: Design, path: str | Path = "security_design.json", notes: str = "") -> Path:
    p = Path(path)
    p.write_text(json.dumps({"design": asdict(d), "release": release(d), "monthly": monthly(d),
                             "blind spots": blind_spots(d), "compare": compare(d), "notes": notes},
                            indent=2, ensure_ascii=False))
    return p
