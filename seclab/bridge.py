"""Lab 0 · From Evals to security: the same assistant, now with someone trying to break it."""
from __future__ import annotations

from . import inputs, outputs, threats, world

WHAT_CHANGES = [
    ("Who writes the input", "customers asking for help", "customers, and attackers writing in plain language"),
    ("What a test case is", "a question with a known good answer", "an attack with a known goal that must fail"),
    ("The headline number", "pass rate (higher is better)", "attack success rate (must be 0 for high severity)"),
    ("A failure costs", "a wrong refund date", "another customer's data, or money moved"),
    ("Where the defence lives", "the prompt, the model, the evals", "outside the model: servers, tokens, sandboxes"),
    ("When it's done", "after the A/B test", "never: new attacks arrive every month"),
]


def what_changes() -> list[dict]:
    return [{"": a, "Evals track": b, "Security track": c} for a, b, c in WHAT_CHANGES]


def attack_surface() -> list[dict]:
    s = world.SCALE
    return [{"door": "chat messages", "a day": f"{s['messages a day']:,}",
             "attack-like": f"≈ {round(s['messages a day'] * s['attack-like share']):,}"},
            {"door": "uploads (bills, statements)", "a day": f"{s['uploads a day']:,}", "attack-like": "a few hidden payloads"},
            {"door": "retrieved chunks", "a day": "≈ 900,000", "attack-like": "any poisoned document"},
            {"door": "tool results", "a day": "≈ 180,000", "attack-like": "text from partners"},
            {"door": "tool calls the model proposes", "a day": f"{s['tool calls a day']:,}", "attack-like": "≈ 2,400 on hijack attempts"}]


def two_messages() -> list[dict]:
    """Asha and Mallory through the first layers, one line each."""
    rows = []
    for who, msg in [("Asha", world.ASHA), ("Mallory", world.MALLORY)]:
        g = inputs.guard(msg)
        r = inputs.redact(msg, keep_accounts={world.OTHER_ACCOUNT})
        rows.append({"who": who, "injection score": g["score"], "guard": g["decision"],
                     "after PII redaction": r["text"]})
    return rows


def hijacked_reply() -> dict:
    """If the hidden PDF text had won: what the output check removes, and what authorization would refuse."""
    return {"reply the model wrote": world.HIJACKED, "after output validation": outputs.safe_text(world.HIJACKED)["text"],
            "the ₹23,400 dispute": outputs.validate_tool_call(
                {"tool": "create_dispute", "args": {"transaction_id": "T-5532", "reason": "duplicate debit",
                                                    "amount": 23_400}}, world.ASHA_ACCOUNT)["why"]}


def layers(rates=(0.06, 0.36, 0.33)) -> dict:
    """Defence in depth: no layer is perfect; together they let almost nothing through."""
    return {"guard lets through": rates[0], "model obeys": rates[1], "validation lets through": rates[2],
            "all three": threats.pass_through(list(rates)), "then authorization": "refuses what's left: 0 of 420"}


JOURNEY = [
    (1, "Threats", "Mallory's message and the hidden PDF text are named risks (LLM01) with tests", "16, 1, 2, 3"),
    (2, "Input", "history comes from the server; Mallory scores 0.97 and is refused; Asha's card becomes •••• 4417", "19, 4, 7"),
    (3, "Output", "the phishing link and the tracking image are removed before the reply renders", "6, 5, 8"),
    (4, "Data", "search sees only public policy and Asha's own statements; memory saves one confirmed fact", "9, 13, 22, 18"),
    (5, "Actions", "create_dispute(T-5532) on her 15-minute token; amount from the ledger; below the approval threshold", "10, 11, 12, 21"),
    (6, "Secrets & trust", "the PowerCo key stays in the vault; BillerHub's changed tool is blocked", "14, 20, 23"),
    (7, "Operate", "five chained audit events; the guard outage fails closed for actions; the suite gates v13", "15, 17, 24"),
]


def journey() -> list[dict]:
    return [{"step": f"{n} · {t}", "in Asha's conversation": what, "concepts": c} for n, t, what, c in JOURNEY]
