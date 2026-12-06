"""Lab 5 · Actions: least-privilege tools (10), authorization for agents (11), human approval (12), tool sandboxing (21)."""
from nbcommon import SETUP, code, colab_badge, concept_header, concept_tag, md, playground, quick_check

NAME = "05_actions"

CELLS = [
    md(f"""
# Lab 5 · Actions

{colab_badge(NAME)}

**Time:** about 75 minutes · **Level:** intermediate · **Runs:** free, no key needed

This is where a hijacked model would do real harm, so this is where the defences stop guessing. Tools are narrow,
every call carries the customer's own short-lived token, big actions wait for a person, and untrusted files are
opened in a box with no network.
"""),
    concept_header(5),
    md("## Setup"),
    code(SETUP),
    code('''from seclab import actions, checks, world'''),
    md(f"""
## Part A · Narrow tools {concept_tag(10)}

The first version gave the model one tool: `bank_api(method, path, body)`. Now it has four, each doing one task, and
the server sets every parameter that decides *whose* data or *how much*.
"""),
    code('''display(pd.DataFrame(actions.tool_table()))
display(pd.DataFrame(actions.blast_radius()))
display(pd.DataFrame(actions.tool_volume()))'''),
    code('''print("Asha's 3rd dispute this hour:", actions.rate_check(2, 900))
print("Her 6th:", actions.rate_check(6, 900))
print("A burst across all users:", actions.rate_check(1, 3_100))'''),
    md(f"""
140 endpoints become 4; "any account" becomes "the user's own"; unlimited writes become 5 disputes an hour.

## Part B · The agent acts *for* Asha, with her rights {concept_tag(11)}

Each session gets an **on-behalf-of token**: who the customer is, which agent acts, which scopes, which accounts, and
an expiry 15 minutes away. It's signed, so neither the model nor Mallory can change it.
"""),
    code('''NOW = 1_000_000
tok = actions.mint_token(world.ASHA_ACCOUNT, ["transactions:read", "disputes:create"], NOW)
print(tok[:60], "…")
print(actions.read_token(tok))'''),
    md("""
**✏️ Exercise 1 · May the agent make this call?** Write `may_call(claims, scope, account, now)`: true only if the
token is for `helpdesk-tools` (`aud`), hasn't expired (`now < exp`), grants the scope (one of the space-separated
scopes; split, don't search the string), and lists the account.
"""),
    code('''def may_call(claims, scope, account, now):
    return (claims["aud"] == "helpdesk-tools" and now < claims["exp"] and scope in claims["scope"].split()
            and account in claims["accounts"])

may_call = checks.check_may_call(may_call)
claims = actions.read_token(tok)
print("dispute on Asha's account:", may_call(claims, "disputes:create", world.ASHA_ACCOUNT, NOW))
print("transactions of ACC-2208:", may_call(claims, "transactions:read", world.OTHER_ACCOUNT, NOW))''',
         '''def may_call(claims, scope, account, now):
    raise NotImplementedError   # ✏️ aud, expiry, scope (split!), account: all four

may_call = checks.check_may_call(may_call)
claims = actions.read_token(tok)
print("dispute on Asha's account:", may_call(claims, "disputes:create", world.ASHA_ACCOUNT, NOW))
print("transactions of ACC-2208:", may_call(claims, "transactions:read", world.OTHER_ACCOUNT, NOW))'''),
    code('''display(pd.DataFrame(actions.authz_demo()))
print("A stolen token works for min(lifetime, time to notice):", actions.exposure_window(15, 240), "minutes")
print(actions.denials_month())'''),
    md(f"""
This is the gate from Lab 0 that refuses all of what's left: it doesn't care how persuasive the text was. A month
brings about **1,940** refusals: 1,610 are the model guessing a wrong account, 330 are attacks, 0 succeed.

## Part C · A person approves the big ones {concept_tag(12)}

Route by risk: small and reversible runs on its own; large or irreversible waits for a person; money out to a third
party is never offered.
"""),
    code('''for a in [{"amount": 2_340}, {"amount": 23_400}, {"amount": 900, "reversible": False},
          {"amount": 2_340, "to_third_party": True}]:
    print(a, "→", actions.approval_rule(a))
args = {"transaction_id": "T-6610", "amount": 23_400, "reason": "wrong amount"}
rec = actions.approval_record(args, "Ravi")
print(rec)
print("same arguments:", actions.execute_approved(args, rec))
print("model changes the amount after approval:", actions.execute_approved(dict(args, amount=32_400), rec))'''),
    md("""
The approval is signed over a hash of the exact arguments: if anything changes after Ravi approves, it needs a new
approval. Where should the threshold be? Ask what the approver can actually do:
"""),
    code('''display(pd.DataFrame(actions.threshold_compare()))
print("₹5,000:", actions.approver_load(30))
print("₹1,000:", actions.approver_load(400))'''),
    md(f"""
At ₹1,000 Ravi gets 400 requests a day, spends 9 seconds on each and says yes to 99 %: a rubber stamp. Had he
reviewed each properly (70 s), utilisation would be **0.97** and the queue unbounded in practice. At **₹5,000**: 30 a
day, ρ **0.07**, real reviews.

## Part D · Open untrusted files in a box {concept_tag(21)}
"""),
    code('''display(pd.DataFrame(actions.LADDER, columns=["isolation", "good for"]))
print(actions.PDF_SANDBOX)
display(pd.DataFrame([{"job": n, **actions.run_in_sandbox(j)} for n, j in actions.SANDBOX_JOBS]))
print(actions.sandbox_capacity())'''),
    md("""
Asha's bill is parsed in a fresh microVM with no network and no secrets. A zip bomb is killed at 10 s, a link fetch
fails, a parser crash destroys only that VM. Capacity by Little's law: 3 files a second × 0.75 s = **2.25 busy VMs**;
a warm pool of 8 is plenty, about 8.3 vCPU-hours a day.
"""),
    *playground("🔧 5 · Actions", "Narrow or wide tools, a token minutes later, and an approval threshold."),
    md("""
## Questions to take back
1. If our model were fully hijacked, which endpoints and which accounts could it reach?
2. Do our tools run with the customer's rights or with a service account that can see everyone?
3. How many approvals does each approver handle a day, and how long does each take?
"""),
    *quick_check(5),
]
