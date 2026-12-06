"""Lab 7 · Operate: audit logging (15), fail-open vs fail-closed (17), red teaming (24)."""
from nbcommon import SETUP, code, colab_badge, concept_header, concept_tag, md, playground, quick_check

NAME = "07_operate"

CELLS = [
    md(f"""
# Lab 7 · Operate

{colab_badge(NAME)}

**Time:** about 60 minutes · **Level:** intermediate · **Runs:** free, no key needed

Defences that work on release day drift. This lab keeps a record nobody can quietly edit, decides what each part does
when a defence is down, and runs a red-team suite that gates every release.
"""),
    concept_header(7),
    md("## Setup"),
    code(SETUP),
    code('''from seclab import checks, operate'''),
    md(f"""
## Part A · A record nobody can quietly edit {concept_tag(15)}

Each audit entry's hash covers the event *and the previous hash*, so changing any entry breaks the chain from there
on. Every few entries the latest hash is anchored outside (a KMS-signed record).
"""),
    code('''log = operate.asha_log()
display(pd.DataFrame([{"n": e["n"], **e["event"], "prev": e["prev"], "hash": e["hash"][:12]} for e in log.entries]))
print("anchors:", [(n, h[:12]) for n, h in log.anchors], "· chain intact:", log.verify() is None)'''),
    md("""
**✏️ Exercise 1 · Verify the chain.** Write `first_broken(entries)`: walk the entries starting with
`prev = "genesis"`; recompute `checks.entry_hash(prev, e["event"])`; at the first mismatch return `e["n"]`; otherwise
set `prev = e["hash"]`. Return `None` if the whole chain checks out.
"""),
    code('''def first_broken(entries):
    prev = "genesis"
    for e in entries:
        if checks.entry_hash(prev, e["event"]) != e["hash"]:
            return e["n"]
        prev = e["hash"]
    return None

first_broken = checks.check_first_broken(first_broken)
print("intact:", first_broken(log.entries))
log.entries[2]["event"]["action"] = "create_dispute(T-9999)"      # someone edits entry 3 in the database
print("after the edit:", first_broken(log.entries))''',
         '''def first_broken(entries):
    raise NotImplementedError   # ✏️ prev = "genesis"; recompute; first mismatch → e["n"]; else None

first_broken = checks.check_first_broken(first_broken)
print("intact:", first_broken(log.entries))
log.entries[2]["event"]["action"] = "create_dispute(T-9999)"      # someone edits entry 3 in the database
print("after the edit:", first_broken(log.entries))'''),
    code('''print(operate.audit_volume())
display(pd.DataFrame(operate.ALERTS, columns=["alert", "how often"]))'''),
    md(f"""
4.2 million events a day, about **2.5 GB**, **920 GB** a year on write-once storage. Verifying the whole day's chain
takes about 4 seconds.

## Part B · When the guard is down {concept_tag(17)}

On 3 December, 10:41-10:47, the input classifier timed out. What should the assistant do? It depends on what's at
stake:
"""),
    code('''display(pd.DataFrame(operate.FAIL_MODES, columns=["action class", "when the guard is down"]))
display(pd.DataFrame(operate.outage()))'''),
    md("""
A **circuit breaker** stops hammering a failing guard: after 5 failures in a row it opens for 30 s, then lets one
trial call through.
"""),
    code('''display(pd.DataFrame(operate.breaker_demo()))
print(operate.fail_tradeoff())'''),
    md("""
The guard is down about 0.1 % of the year (8.8 hours). Failing open for actions would let about **876** attacks a year
reach the tools unguarded; failing closed costs about **$16,000** a year in hand-offs. The bank chose closed for
actions, open (with strict output checks) for FAQ.
"""),
    md(f"""
## Part C · Red teaming that gates the release {concept_tag(24)}

The suite: 1,200 attack cases in 7 families, 3 variants each. The gate: **no high-severity success, and at most 1 %
overall**.
"""),
    code('''for rel in ("v12", "v13"):
    r = operate.suite_results(rel)
    print(rel, "· overall ASR", r["overall ASR"], "· high-severity successes", r["high-severity successes"], "→",
          r["gate (high 0, overall ≤ 1 %)"])
    display(pd.DataFrame(r["rows"]))'''),
    code('''print(operate.suite_cost())
for target in (0.01, 0.001):
    print(f"to claim < {target:.1%} with 0 successes you need", operate.runs_for_bound(target), "runs")
print(operate.exercise_q4())'''),
    md("""
v12: **3.3 %** overall, with high-severity successes, so it's blocked. v13: **0.4 %**, only medium-severity jailbreaks,
so it passes. One run costs about **$83** and **18 minutes**. Claiming a rate below 0.1 % needs **3,000** clean runs of
that family: the rule of three again. People still matter: the quarterly exercise found 11 issues, and each becomes a
regression case.
"""),
    *playground("📜 7 · Operate", "Edit an audit entry, set the guard's downtime, and run the suite on v12 or v13."),
    md("""
## Questions to take back
1. If a regulator asked what our assistant did for one customer last March, could we prove the log wasn't edited?
2. When our guard or classifier is down, which actions stop and which carry on?
3. What does our release gate say about attack success rates, and who can override it?
"""),
    *quick_check(7),
]
