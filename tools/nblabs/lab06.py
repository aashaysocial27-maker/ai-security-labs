"""Lab 6 · Secrets & trust: secrets management (14), API key rotation (20), MCP server trust (23)."""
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
    code('''from seclab import checks, trust'''),
    md(f"""
## Part A · Keys live in the vault {concept_tag(14)}

A service reads only the secrets its policy names, on a lease that expires. The model never sees a key: it sees tool
names and results.
"""),
    code('''v = trust.Vault()
print(v.read("helpdesk-tools", "powerco/prod"))
print(v.read("helpdesk-tools", "ledger/db"))
display(pd.DataFrame(trust.WHO_SEES, columns=["who", "sees"]))'''),
    md("""
Keys still leak: into a debug log, a trace, a commit. So scan every path, and drop secret values from trace attributes
before they're stored:
"""),
    code('''print(trust.scan_for_secrets("retrying with key pk_live_7Hc2aB9xQe4R and AKIAIOSFODNN7EXAMPLE"))
print(trust.drop_secrets({"tool": "powerco.refund_status", "api_key": "pk_live_7Hc2aB9xQe4R", "q": "T-5532"}))
display(pd.DataFrame(trust.scanning_quarter()))
display(pd.DataFrame(trust.exposure_by_credential()))'''),
    md(f"""
## Part B · How long does a leaked key work? {concept_tag(20)}

**Expected exposure** = leaks a year × (days until someone notices + days to rotate). Two leaks a year is typical.

**✏️ Exercise 1.** Write `exposure_days(leaks_a_year, detect_days, rotate_days)`, rounded to 2 places.
"""),
    code('''def exposure_days(leaks_a_year, detect_days, rotate_days):
    return round(leaks_a_year * (detect_days + rotate_days), 2)

exposure_days = checks.check_exposure_days(exposure_days)
print("unscanned, automated rotation:", exposure_days(2, 30, 15 / 1440))
print("scanned (6 min), automated rotation:", exposure_days(2, 6 / 1440, 15 / 1440))''',
         '''def exposure_days(leaks_a_year, detect_days, rotate_days):
    raise NotImplementedError   # ✏️ leaks × (detect + rotate), rounded to 2

exposure_days = checks.check_exposure_days(exposure_days)
print("unscanned, automated rotation:", exposure_days(2, 30, 15 / 1440))
print("scanned (6 min), automated rotation:", exposure_days(2, 6 / 1440, 15 / 1440))'''),
    code('''display(pd.DataFrame(trust.exposure_table()))'''),
    md("""
**60.02 vs 0.03 exposure-days a year.** Fast rotation alone barely helps if nobody notices for a month: detection is
the bigger lever. Rotation must also never break traffic, so it's dual-key:
"""),
    code('''for step in trust.rotate({"powerco/prod": {"current": "pk_live_old…"}}, "powerco/prod", "pk_live_new…")["steps"]:
    print("·", step)
display(pd.DataFrame(trust.key_ages()))'''),
    md(f"""
## Part C · Which third-party tools may load? {concept_tag(23)}

BillerHub publishes an MCP server with 7 tools. The assistant needs one: `lookup_biller`. A gateway loads only what's
on the allow-list, at the pinned version, with the description it was reviewed with (a hash).
"""),
    code('''display(pd.DataFrame(trust.gateway_load("billerhub", "2.0.3", trust.BILLERHUB)))'''),
    md("""
Two things can change underneath you: a new version, and a **rug pull**, where the same version's tool description
quietly gains instructions for the model:
"""),
    code('''print("New text in the description:", trust.RUG_PULL["lookup_biller"][len(trust.BILLERHUB["lookup_biller"]):])
display(pd.DataFrame(trust.gateway_load("billerhub", "2.1.0", trust.BILLERHUB))[:1])
display(pd.DataFrame(trust.gateway_load("billerhub", "2.0.3", trust.RUG_PULL))[:1])'''),
    code('''for n in (6, 20):
    print(f"{n} servers, 2 % chance each is bad: {trust.bad_server_risk(n):.0%} that at least one is")
display(pd.DataFrame(trust.MCP_RISKS, columns=["risk", "control"]))
print(trust.mcp_review())'''),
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
