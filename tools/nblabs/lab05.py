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
    code('''# Load the course helpers: action tools, checks and the bank's pretend world.
#   Why: actions like refunds are where mistakes cost real money.
from seclab import actions, checks, world'''),
    md(f"""
## Part A · Narrow tools {concept_tag(10)}

The first version gave the model one tool: `bank_api(method, path, body)`. Now it has four, each doing one task, and
the server sets every parameter that decides *whose* data or *how much*.
"""),
    code('''# Show each tool and its risk.
#   Why: riskier tools need stronger controls.
display(pd.DataFrame(actions.tool_table()))
# Show the worst each tool could do (blast radius).
#   Why: limits must match the possible damage.
display(pd.DataFrame(actions.blast_radius()))
# Show how often each tool is used.
#   Why: controls must not slow down common, safe actions.
display(pd.DataFrame(actions.tool_volume()))'''),
    code('''# Check Asha's third dispute this hour.
#   Why: a normal customer.
print("Asha's 3rd dispute this hour:", actions.rate_check(2, 900))
# Check her sixth.
#   Why: too many in an hour should be slowed.
print("Her 6th:", actions.rate_check(6, 900))
# Check a burst across all users.
#   Why: a sudden spike may be an attack.
print("A burst across all users:", actions.rate_check(1, 3_100))'''),
    md(f"""
140 endpoints become 4; "any account" becomes "the user's own"; unlimited writes become 5 disputes an hour.

## Part B · The agent acts *for* Asha, with her rights {concept_tag(11)}

Each session gets an **on-behalf-of token**: who the customer is, which agent acts, which scopes, which accounts, and
an expiry 15 minutes away. It's signed, so neither the model nor Mallory can change it.
"""),
    code('''# A fixed "now", in seconds.
#   Why: so the example gives the same result every time.
NOW = 1_000_000
# Make a short-lived token for Asha that allows reading transactions and creating disputes.
#   Why: tools get only the access the task needs.
tok = actions.mint_token(world.ASHA_ACCOUNT, ["transactions:read", "disputes:create"], NOW)
# Print the start of the token.
#   Why: see what it looks like.
print(tok[:60], "…")
# Print what's inside it.
#   Why: who it's for, what it allows, and when it expires.
print(actions.read_token(tok))'''),
    md("""
**✏️ Exercise 1 · May the agent make this call?** Write `may_call(claims, scope, account, now)`: true only if the
token is for `helpdesk-tools` (`aud`), hasn't expired (`now < exp`), grants the scope (one of the space-separated
scopes; split, don't search the string), and lists the account.
"""),
    code('''# Define whether a tool call is allowed by the token.
#   Why: the last line of defence, outside the model's control.
def may_call(claims, scope, account, now):
    # Right audience, not expired, scope granted, and the account covered.
    #   Why: all four must hold, or the call is refused.
    return (claims["aud"] == "helpdesk-tools" and now < claims["exp"] and scope in claims["scope"].split()
            and account in claims["accounts"])

# Check your function.
#   Why: the results below depend on it.
may_call = checks.check_may_call(may_call)
# Read the token.
#   Why: the claims to check.
claims = actions.read_token(tok)
# Try a dispute on Asha's account.
#   Why: should be allowed.
print("dispute on Asha's account:", may_call(claims, "disputes:create", world.ASHA_ACCOUNT, NOW))
# Try reading another customer's transactions.
#   Why: must be refused, whatever the model says.
print("transactions of ACC-2208:", may_call(claims, "transactions:read", world.OTHER_ACCOUNT, NOW))''',
         '''# Define whether a tool call is allowed by the token.
#   Why: the last line of defence, outside the model's control.
def may_call(claims, scope, account, now):
    # Your turn: check audience, expiry, scope and account.
    #   Why: the last line of defence, outside the model's control.
    raise NotImplementedError   # ✏️ aud, expiry, scope (split!), account: all four

# Check your function.
#   Why: the results below depend on it.
may_call = checks.check_may_call(may_call)
# Read the token.
#   Why: the claims to check.
claims = actions.read_token(tok)
# Try a dispute on Asha's account.
#   Why: should be allowed.
print("dispute on Asha's account:", may_call(claims, "disputes:create", world.ASHA_ACCOUNT, NOW))
# Try reading another customer's transactions.
#   Why: must be refused, whatever the model says.
print("transactions of ACC-2208:", may_call(claims, "transactions:read", world.OTHER_ACCOUNT, NOW))'''),
    code('''# Show the authorization checks on example calls.
#   Why: see each one allowed or refused.
display(pd.DataFrame(actions.authz_demo()))
# Print how long a stolen token could be used.
#   Why: short lifetimes limit the damage.
print("A stolen token works for min(lifetime, time to notice):", actions.exposure_window(15, 240), "minutes")
# Print how many calls a month are refused.
#   Why: a spike means an attack or a bug.
print(actions.denials_month())'''),
    md(f"""
This is the gate from Lab 0 that refuses all of what's left: it doesn't care how persuasive the text was. A month
brings about **1,940** refusals: 1,610 are the model guessing a wrong account, 330 are attacks, 0 succeed.

## Part C · A person approves the big ones {concept_tag(12)}

Route by risk: small and reversible runs on its own; large or irreversible waits for a person; money out to a third
party is never offered.
"""),
    code('''# Try four actions: small, large, irreversible, and paying a third party.
#   Why: risky ones need a person to approve.
for a in [{"amount": 2_340}, {"amount": 23_400}, {"amount": 900, "reversible": False},
          {"amount": 2_340, "to_third_party": True}]:
    # Print what the approval rule says for each.
    #   Why: see which need approval.
    print(a, "→", actions.approval_rule(a))
# A large refund.
#   Why: needs approval.
args = {"transaction_id": "T-6610", "amount": 23_400, "reason": "wrong amount"}
# Record Ravi's approval of exactly these arguments.
#   Why: approval covers this action, nothing else.
rec = actions.approval_record(args, "Ravi")
# Print the record.
#   Why: proof of who approved what.
print(rec)
# Run it with the same arguments.
#   Why: should go ahead.
print("same arguments:", actions.execute_approved(args, rec))
# Run it with the amount changed after approval.
#   Why: must be refused.
print("model changes the amount after approval:", actions.execute_approved(dict(args, amount=32_400), rec))'''),
    md("""
The approval is signed over a hash of the exact arguments: if anything changes after Ravi approves, it needs a new
approval. Where should the threshold be? Ask what the approver can actually do:
"""),
    code('''# Compare approval thresholds.
#   Why: lower is safer but needs more staff.
display(pd.DataFrame(actions.threshold_compare()))
# Print the approvers needed at a ₹5,000 threshold.
#   Why: the staffing cost.
print("₹5,000:", actions.approver_load(30))
# Print the approvers needed at ₹1,000.
#   Why: compare the cost.
print("₹1,000:", actions.approver_load(400))'''),
    md(f"""
At ₹1,000 Ravi gets 400 requests a day, spends 9 seconds on each and says yes to 99 %: a rubber stamp. Had he
reviewed each properly (70 s), utilisation would be **0.97** and the queue unbounded in practice. At **₹5,000**: 30 a
day, ρ **0.07**, real reviews.

## Part D · Open untrusted files in a box {concept_tag(21)}
"""),
    code('''# Show levels of isolation and what each suits.
#   Why: run risky code where it can't reach anything else.
display(pd.DataFrame(actions.LADDER, columns=["isolation", "good for"]))
# Print the sandbox for reading PDFs.
#   Why: untrusted files run in isolation.
print(actions.PDF_SANDBOX)
# Run sample jobs in the sandbox and show the results.
#   Why: harmful jobs are contained.
display(pd.DataFrame([{"job": n, **actions.run_in_sandbox(j)} for n, j in actions.SANDBOX_JOBS]))
# Print the sandbox capacity needed.
#   Why: a cost to plan for.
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
