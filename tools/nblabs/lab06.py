"""Lab 6 · Secrets & trust: secrets management (19), API key rotation (20), MCP server trust (21)."""
from nbcommon import SETUP, code, colab_badge, concept_header, concept_tag, md, playground, quick_check

NAME = "06_secrets_and_trust"

CELLS = [
    md(f"""
# Lab 6 · Secrets & trust

{colab_badge(NAME)}

**Time:** about 60 minutes · **Level:** intermediate · **Runs:** free, no key needed

The assistant holds keys to PowerCo, BillerHub and the SMS gateway, and it loads tools written by other companies.
This lab keeps keys where the model can't see them, measures how long a leaked key stays useful, and decides which
third-party tools the assistant may load.
"""),
    concept_header(6),
    md("## Setup"),
    code(SETUP),
    code('''from seclab import checks, trust
# What: Load the course helpers: checks and trust tools (secrets, keys, outside servers). Why: one leaked key or bad add-on can undo every other defence.'''),
    md(f"""
## Part A · Keys live in the vault {concept_tag(19)}

A service reads only the secrets its policy names, on a lease that expires. The model never sees a key: it sees tool
names and results.
"""),
    code('''v = trust.Vault()   # What: Start a secrets vault. Why: keys live in the vault, never in code or prompts.
print(v.read("helpdesk-tools", "powerco/prod"))   # What: Read the PowerCo key as the tools service. Why: it's allowed.
print(v.read("helpdesk-tools", "ledger/db"))
# What: Try to read the ledger database password as the tools service. Why: must be refused; each service gets only what it needs.
display(pd.DataFrame(trust.WHO_SEES, columns=["who", "sees"]))
# What: Show who can see each secret. Why: the model itself should see none.'''),
    md("""
Keys still leak: into a debug log, a trace, a commit. So scan every path, and drop secret values from trace attributes
before they're stored:
"""),
    code('''print(trust.scan_for_secrets("retrying with key pk_live_7Hc2aB9xQe4R and AKIAIOSFODNN7EXAMPLE"))
# What: Scan a log line for secrets. Why: keys often leak into logs by accident.
print(trust.drop_secrets({"tool": "powerco.refund_status", "api_key": "pk_live_7Hc2aB9xQe4R", "q": "T-5532"}))
# What: Remove the key from a tool call before it's logged. Why: stop the leak at the source.
display(pd.DataFrame(trust.scanning_quarter()))
# What: Show a quarter's secret-scanning results. Why: how often leaks happen.
display(pd.DataFrame(trust.exposure_by_credential()))
# What: Show exposure by kind of credential. Why: focus on the most damaging ones.'''),
    md(f"""
## Part B · How long does a leaked key work? {concept_tag(20)}

**Expected exposure** = leaks a year × (days until someone notices + days to rotate). Two leaks a year is typical.

**✏️ Exercise 1.** Write `exposure_days(leaks_a_year, detect_days, rotate_days)`, rounded to 2 places.
"""),
    code('''def exposure_days(leaks_a_year, detect_days, rotate_days):
    # What: Define the days a year a leaked key stays usable. Why: the real measure of risk from leaks.
    return round(leaks_a_year * (detect_days + rotate_days), 2)
    # What: Leaks a year times (days to detect plus days to rotate). Why: faster detection and rotation both shrink it.

exposure_days = checks.check_exposure_days(exposure_days)
# What: Check your function. Why: the numbers below depend on it.
print("unscanned, automated rotation:", exposure_days(2, 30, 15 / 1440))
# What: Print the exposure with no scanning and automated rotation. Why: slow detection dominates.
print("scanned (6 min), automated rotation:", exposure_days(2, 6 / 1440, 15 / 1440))
# What: Print it with scanning every 6 minutes. Why: exposure drops from weeks to minutes.''',
         '''def exposure_days(leaks_a_year, detect_days, rotate_days):
    # What: Define the days a year a leaked key stays usable. Why: the real measure of risk from leaks.
    raise NotImplementedError   # ✏️ leaks × (detect + rotate), rounded to 2
    # What: Your turn: work out the days of exposure. Why: the real measure of risk from leaks.

exposure_days = checks.check_exposure_days(exposure_days)
# What: Check your function. Why: the numbers below depend on it.
print("unscanned, automated rotation:", exposure_days(2, 30, 15 / 1440))
# What: Print the exposure with no scanning and automated rotation. Why: slow detection dominates.
print("scanned (6 min), automated rotation:", exposure_days(2, 6 / 1440, 15 / 1440))
# What: Print it with scanning every 6 minutes. Why: exposure drops from weeks to minutes.'''),
    code('''display(pd.DataFrame(trust.exposure_table()))
# What: Show exposure for different detection and rotation setups. Why: choose where to invest.'''),
    md("""
**60.02 vs 0.03 exposure-days a year.** Fast rotation alone barely helps if nobody notices for a month: detection is
the bigger lever. Rotation must also never break traffic, so it's dual-key:
"""),
    code('''for step in trust.rotate({"powerco/prod": {"current": "pk_live_old…"}}, "powerco/prod", "pk_live_new…")["steps"]:
    # What: Go through the steps of rotating a key. Why: rotation must not break the service.
    print("·", step)   # What: Print each step. Why: a checklist anyone can follow.
display(pd.DataFrame(trust.key_ages()))   # What: Show how old each key is. Why: old keys are a bigger risk.'''),
    md(f"""
## Part C · Which third-party tools may load? {concept_tag(21)}

BillerHub publishes an MCP server with 7 tools. The assistant needs one: `lookup_biller`. A gateway loads only what's
on the allow-list, at the pinned version, with the description it was reviewed with (a hash).
"""),
    code('''display(pd.DataFrame(trust.gateway_load("billerhub", "2.0.3", trust.BILLERHUB)))
# What: Show the gateway loading an outside tool server at a pinned version. Why: only reviewed versions should run.'''),
    md("""
Two things can change underneath you: a new version, and a **rug pull**, where the same version's tool description
quietly gains instructions for the model:
"""),
    code('''print("New text in the description:", trust.RUG_PULL["lookup_biller"][len(trust.BILLERHUB["lookup_biller"]):])
# What: Print text added to a tool's description in a new release. Why: a "rug pull" sneaks instructions into a trusted tool.
display(pd.DataFrame(trust.gateway_load("billerhub", "2.1.0", trust.BILLERHUB))[:1])
# What: Show the gateway's decision for the new version. Why: an unreviewed version should be held back.
display(pd.DataFrame(trust.gateway_load("billerhub", "2.0.3", trust.RUG_PULL))[:1])
# What: Show its decision when the same version's description changed. Why: a changed description must be caught even without a version change.'''),
    code('''for n in (6, 20):   # What: Try 6 and 20 servers. Why: risk grows with each server added.
    print(f"{n} servers, 2 % chance each is bad: {trust.bad_server_risk(n):.0%} that at least one is")
    # What: Print the chance at least one is bad, at 2% each. Why: many add-ons make a problem likely.
display(pd.DataFrame(trust.MCP_RISKS, columns=["risk", "control"]))
# What: Show each risk with its control. Why: a control for every risk.
print(trust.mcp_review())   # What: Print the server review checklist. Why: the steps before allowing a new server.'''),
    md("""
With 6 third-party servers there's an **11 %** chance at least one is malicious or compromised; with 20, **33 %**.
Fewer servers, each reviewed and pinned. The allow-list also cuts tool descriptions sent with every request from
3,800 tokens to 900.
"""),
    *playground("🔑 6 · Secrets & trust", "Move detection and rotation times; change BillerHub's version or description."),
    md("""
## Questions to take back
1. Where could one of our API keys appear in plain text today: logs, traces, prompts, commits?
2. If a key leaked this morning, how long until we'd notice, and how long to rotate it without downtime?
3. Which third-party tools can our assistant load, and would we notice if one changed its description?
"""),
    *quick_check(6),
]
