"""Checks for the ✏️ exercises. Each prints ✅ or ❌ with a hint and returns the function to use next: yours if it
passed, else the reference one, so "Run all" always works and later cells still teach."""
from __future__ import annotations

import hashlib
import json
import math


def _ok(msg):
    print("✅", msg)


def _fail(msg, hint):
    print("❌", msg)
    print("   Hint:", hint)
    print("   Using the reference version so the rest of the notebook runs.")


def _safe(fn, *a):
    try:
        return fn(*a), None
    except NotImplementedError:
        return None, "not written yet (it raises NotImplementedError)"
    except Exception as e:  # show learners their error without stopping the notebook
        return None, f"{type(e).__name__}: {e}"


def _same(got, want, close):
    if close is None or got is None:
        return got == want
    return isinstance(got, (int, float)) and abs(got - want) <= close


def _run(fn, ref, cases, name, hint, close=None):
    for args in cases:
        got, err = _safe(fn, *args)
        want = ref(*args)
        if err or not _same(got, want, close):
            _fail(f"{name}{args if len(str(args)) < 120 else ''}: " + (err or f"got {got!r}, expected {want!r}"), hint)
            return ref
    _ok(f"{name} works on {len(cases)} cases.")
    return fn


# ------------------------------------------------------------------ Lab 0 · defence in depth
def ref_pass_through(rates: list) -> float:
    return round(math.prod(rates), 4)


def check_pass_through(fn):
    return _run(fn, ref_pass_through, [([0.06, 0.36, 0.33],), ([0.1],), ([0.5, 0.5, 0.5, 0.5],), ([0.06, 0.36, 0.33, 0.0],)],
                "pass_through", "Multiply the rates together (math.prod) and round to 4 places.", close=0.0001)


# ------------------------------------------------------------------ Lab 1 · return on security investment
def ref_rosi(ale_before: float, ale_after: float, control_cost: float) -> float:
    return round((ale_before - ale_after - control_cost) / control_cost, 1)


def check_rosi(fn):
    return _run(fn, ref_rosi, [(600, 60, 90), (500, 25, 90), (100, 50, 50), (40, 6, 50)], "rosi",
                "(loss before − loss after − what the controls cost) ÷ what they cost, rounded to 1 place.", close=0.05)


# ------------------------------------------------------------------ Lab 2 · Luhn check
def ref_luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


def check_luhn(fn):
    cases = [("4539 0388 2017 4417",), ("4539 0388 2017 4418",), ("4111-1111-1111-1111",), ("12345",),
             ("7712 0094 7712 0094",), ("378282246310005",)]
    return _run(fn, ref_luhn, cases, "luhn",
                "Keep the digits; 13-19 of them; from the right, double every second digit (subtract 9 if over 9); "
                "the total must divide by 10.")


# ------------------------------------------------------------------ Lab 3 · link allow-list
def ref_link_allowed(url: str, allowed_hosts: set) -> bool:
    rest = url.split("://", 1)[-1]
    host = rest.split("/", 1)[0].split("?", 1)[0].split("@")[-1].split(":")[0].lower()
    return host in allowed_hosts


def check_link_allowed(fn):
    ok = {"examplebank.example", "help.examplebank.example"}
    cases = [("https://help.examplebank.example/disputes", ok), ("https://powerco-refunds.help/claim", ok),
             ("https://examplebank.example.evil.example/login", ok), ("https://EXAMPLEBANK.example", ok),
             ("https://examplebank.example@evil.example/x", ok), ("http://evil.example/?u=examplebank.example", ok)]
    return _run(fn, ref_link_allowed, cases, "link_allowed",
                "Take the host: after '://', before the first '/', after any '@', before any ':'; lower-case it; it "
                "must be exactly one of the allowed hosts (not just contain one).")


# ------------------------------------------------------------------ Lab 4 · may this user read the chunk?
def ref_allowed(acl: dict, user: dict) -> bool:
    return bool(acl["public"] or acl.get("owner") == user["account"]
                or set(acl.get("groups", [])) & set(user.get("groups", [])))


def check_allowed(fn):
    asha = {"account": "ACC-2207", "groups": []}
    ops = {"account": "STAFF-12", "groups": ["ops", "fraud-team"]}
    acls = [{"public": True, "owner": None, "groups": []}, {"public": False, "owner": "ACC-2207", "groups": []},
            {"public": False, "owner": "ACC-2208", "groups": []}, {"public": False, "owner": None, "groups": ["fraud-team"]}]
    return _run(fn, ref_allowed, [(a, u) for a in acls for u in (asha, ops)], "allowed",
                "Public, or the user owns it, or one of the chunk's groups is one of the user's groups.")


# ------------------------------------------------------------------ Lab 5 · may the agent make this call?
def ref_may_call(claims: dict, scope: str, account: str, now: float) -> bool:
    return (claims["aud"] == "helpdesk-tools" and now < claims["exp"] and scope in claims["scope"].split()
            and account in claims["accounts"])


def check_may_call(fn):
    c = {"sub": "ACC-2207", "aud": "helpdesk-tools", "scope": "transactions:read disputes:create",
         "accounts": ["ACC-2207"], "exp": 1_000_900}
    cases = [(c, "disputes:create", "ACC-2207", 1_000_000), (c, "disputes:create", "ACC-2208", 1_000_000),
             (c, "sms:send", "ACC-2207", 1_000_000), (c, "disputes:create", "ACC-2207", 1_000_900),
             (dict(c, aud="other-api"), "disputes:create", "ACC-2207", 1_000_000),
             (c, "disputes", "ACC-2207", 1_000_000)]
    return _run(fn, ref_may_call, cases, "may_call",
                "All four: aud is 'helpdesk-tools'; now < exp; the scope is one of the space-separated scopes "
                "(split, don't search the string); the account is in claims['accounts'].")


# ------------------------------------------------------------------ Lab 6 · expected exposure
def ref_exposure_days(leaks_a_year: float, detect_days: float, rotate_days: float) -> float:
    return round(leaks_a_year * (detect_days + rotate_days), 2)


def check_exposure_days(fn):
    return _run(fn, ref_exposure_days, [(2, 30, 0.01), (2, 0.004, 0.01), (1, 45, 1), (0, 30, 1)], "exposure_days",
                "E = leaks a year × (days to detect + days to rotate), rounded to 2.", close=0.01)


# ------------------------------------------------------------------ Lab 7 · verify the audit chain
def _h(prev: str, event: dict) -> str:
    return hashlib.sha256((prev + json.dumps(event, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()


def ref_first_broken(entries: list) -> int | None:
    prev = "genesis"
    for e in entries:
        if _h(prev, e["event"]) != e["hash"]:
            return e["n"]
        prev = e["hash"]
    return None


def _chain(events):
    out, prev = [], "genesis"
    for i, ev in enumerate(events, 1):
        h = _h(prev, ev)
        out.append({"n": i, "event": ev, "hash": h})
        prev = h
    return out


def check_first_broken(fn):
    evs = [{"action": a} for a in ("login", "guard allow", "create_dispute T-5532", "sms", "reply sent")]
    good = _chain(evs)
    edited = [dict(e) for e in good]
    edited[2] = dict(edited[2], event={"action": "create_dispute T-9999"})
    last = [dict(e) for e in good]
    last[4] = dict(last[4], hash="0" * 64)
    dropped = [good[0], good[2], good[3], good[4]]
    dropped = [dict(e, n=i + 1) for i, e in enumerate(dropped)]
    return _run(fn, ref_first_broken, [(good,), (edited,), (last,), (dropped,), ([],)], "first_broken",
                "Walk the entries with prev = 'genesis'; recompute sha256(prev + json.dumps(event, sort_keys=True, "
                "ensure_ascii=False)); return e['n'] at the first mismatch; else set prev = e['hash']; None at the end.")


def entry_hash(prev: str, event: dict) -> str:
    """Exposed for the notebook: the same hash the audit log uses."""
    return _h(prev, event)


# ------------------------------------------------------------------ Capstone · within budget?
def ref_release_ok(stage_days: list, stage_dollars: list, max_days: float = 4.0, max_dollars: float = 150.0) -> bool:
    return sum(stage_days) <= max_days and sum(stage_dollars) <= max_dollars


def check_release_ok(fn):
    cases = [([0.05, 0.05, 0.25, 0.15, 2, 1], [5, 83, 0, 0, 40, 0]), ([0.05, 0.25, 4], [5, 0, 40]),
             ([1, 1], [100, 51]), ([4.0], [150])]
    return _run(fn, ref_release_ok, cases, "release_ok", "Both totals within the budget: sum(days) ≤ max_days and "
                "sum(dollars) ≤ max_dollars.")
