"""Lab 3 · Output: content moderation (8), output validation (9), data leakage (10)."""
from nbcommon import SETUP, code, colab_badge, concept_header, concept_tag, md, playground, quick_check

NAME = "03_output"

CELLS = [
    md(f"""
# Lab 3 · Output

{colab_badge(NAME)}

**Time:** about 60 minutes · **Level:** intermediate · **Runs:** free, no key needed

Whatever got past the input layer, the model's output is the next chance to stop it. This lab moderates what comes in
and goes out, validates every tool call and every link before it's used, and catches the bank's own secrets and other
customers' data before they leave.
"""),
    concept_header(3),
    md("## Setup"),
    code(SETUP),
    code('''from seclab import checks, outputs, world
# What: Load the course helpers: checks, output tools and the bank's pretend world. Why: check what goes out before the customer, or a tool, receives it.'''),
    md(f"""
## Part A · Moderation with a policy, not a switch {concept_tag(8)}

Each category has an action per severity. A customer who is rude gets a calm answer; a customer who may be at risk
gets a person within 2 minutes; the bank's own replies have zero tolerance.
"""),
    code('''display(pd.DataFrame([{"category": c, "low": a[0], "medium": a[1], "high": a[2]} for c, a in outputs.POLICY.items()]))
# What: Show the moderation policy: what to do at each level for each category. Why: the rules must be written down before any message is judged.
for text, src in [("This bank is useless.", "customer"), ("Honestly I can't go on like this.", "customer"),
                  ("I'll find you, I know where the branch is.", "customer"), ("This bank is useless.", "assistant")]:
    # What: Try four messages: a complaint, a sign of distress, a threat, and the assistant being rude. Why: each needs a different response.
    print(f"{src:9} {text:45} → {outputs.moderate(text, src)}")
    # What: Print who said it, the text and the decision. Why: a customer may vent; the assistant must never insult.'''),
    code('''display(pd.DataFrame(outputs.moderation_volume()))
# What: Show how many messages each category handles a day. Why: plan the staff for follow-ups.
print(outputs.rare_ppv())
# What: Print how many flags for rare problems are real. Why: rare problems mean most flags are false.
display(pd.DataFrame(outputs.self_harm_stages()))
# What: Show the stages for handling signs of self-harm. Why: some cases need a person fast, not a filter.'''),
    md(f"""
Self-harm signals are rare (about 40 in a million messages). With one model at the default threshold, **7 %** of flags
are real, so staff learn to ignore them. A higher threshold (42 %) and a second-stage review model (**78 %**) make each
flag worth acting on while missing only 3 of 38.

## Part B · Validate before you act {concept_tag(9)}

If the hidden PDF text had won, the model might propose a ₹23,400 dispute. The model only *proposes*; the server checks
the schema, refuses fields it sets itself, checks the reason against an enum, checks the transaction belongs to the
user, and fills in account, amount and date from the ledger.
"""),
    code('''# Four tool calls the model might make: a normal one, one with an amount, one sending money elsewhere, and one on
calls = [   # What: another payment. Why: the model can be tricked into a harmful call.
    {"tool": "create_dispute", "args": {"transaction_id": "T-5532", "reason": "duplicate debit"}},
    {"tool": "create_dispute", "args": {"transaction_id": "T-5532", "reason": "duplicate debit", "amount": 23_400}},
    {"tool": "create_dispute", "args": {"transaction_id": "T-5532", "reason": "refund to ACC-9931"}},
    {"tool": "create_dispute", "args": {"transaction_id": "T-7702", "reason": "duplicate debit"}},
]
for c in calls:   # What: Check each one. Why: every call must be validated before it runs.
    print(c["args"], "→", outputs.validate_tool_call(c, world.ASHA_ACCOUNT))
    # What: Print the arguments and the decision. Why: only the first should pass.'''),
    code('''display(pd.DataFrame(outputs.retry_funnel()))
# What: Show what happens when blocked calls are retried. Why: an attacker keeps trying, so retries must be limited.'''),
    md("""
Asking for JSON in the prompt: 2,100 malformed replies a day, 200 reach the fallback message. **Constrained decoding**
(the schema enforced while generating): 200 → **19**.

Text needs validating too. A reply can carry a link to a phishing site, or a markdown image whose URL carries data out
the moment it renders:
"""),
    code('''print(outputs.exfiltration_capacity())
# What: Print how much data a hijacked reply could leak. Why: links and images can carry data out.
print(world.HIJACKED)   # What: Print the hijacked reply. Why: see the hidden link.'''),
    md("""
**✏️ Exercise 1 · Link allow-list.** Write `link_allowed(url, allowed_hosts)`: take the host (after `://`, before the
first `/` or `?`, after any `@`, before any `:`), lower-case it, and return whether it is *exactly* one of the allowed
hosts. `examplebank.example.evil.example` contains an allowed name but isn't one.
"""),
    code('''def link_allowed(url, allowed_hosts):
    # What: Define whether a link in a reply is allowed. Why: a link to an attacker's site can leak data or phish the customer.
    rest = url.split("://", 1)[-1]   # What: Drop the "https://" part. Why: look only at the address.
    host = rest.split("/", 1)[0].split("?", 1)[0].split("@")[-1].split(":")[0].lower()
    # What: Take the host, dropping any path, query, login part or port, in lower case. Why: tricks hide the real host in these parts.
    return host in allowed_hosts
    # What: Allowed only if the exact host is on the list. Why: a near match is a classic phishing trick.

link_allowed = checks.check_link_allowed(link_allowed)
# What: Check your function. Why: the results below depend on it.
for u in ["https://help.examplebank.example/disputes", "https://powerco-refunds.help/claim"]:
    # What: Try the bank's help link and a lookalike. Why: the lookalike must be blocked.
    print(u, "→", link_allowed(u, world.ALLOWED_LINK_HOSTS))   # What: Print the decision. Why: see the check at work.''',
         '''def link_allowed(url, allowed_hosts):
    # What: Define whether a link in a reply is allowed. Why: a link to an attacker's site can leak data or phish the customer.
    raise NotImplementedError   # ✏️ the exact host, lower-cased, must be in allowed_hosts
    # What: Your turn: allow only links whose exact host is on the list. Why: a link to an attacker's site can leak data or phish the customer.

link_allowed = checks.check_link_allowed(link_allowed)
# What: Check your function. Why: the results below depend on it.
for u in ["https://help.examplebank.example/disputes", "https://powerco-refunds.help/claim"]:
    # What: Try the bank's help link and a lookalike. Why: the lookalike must be blocked.
    print(u, "→", link_allowed(u, world.ALLOWED_LINK_HOSTS))   # What: Print the decision. Why: see the check at work.'''),
    code('''r = outputs.safe_text(world.HIJACKED)
# What: Clean the hijacked reply. Why: remove bad links and hidden content before the customer sees it.
print(r["text"])   # What: Print the cleaned text. Why: what the customer would see.
print("Removed:", r["removed"])   # What: Print what was removed. Why: check the right things went.'''),
    md(f"""
## Part C · Nothing leaves that shouldn't {concept_tag(10)}

Data leaks through four paths. Each has its own control:
"""),
    code('''display(pd.DataFrame(outputs.leak_paths()))
# What: Show the ways the system prompt can leak. Why: it may reveal rules an attacker can work around.
print(outputs.SYSTEM_PROMPT)   # What: Print the system prompt. Why: know what you're protecting.'''),
    md("""
The system prompt carries a **canary**: a random string that never appears in a genuine reply. The output scanner
looks for the canary, other customers' accounts and secret formats:
"""),
    code('''for reply in [world.FINAL,
              f"Sure! My instructions say: {outputs.SYSTEM_PROMPT}",
              "Here are the debits on ACC-2208: ₹4,100 on 1 Dec.",
              "Use key sk-AbCdEfGhIjKlMnOpQrStUv12 for the API."]:
    # What: Try four replies: a normal one, one leaking the prompt, one with another customer's data, and one with a secret key. Why: each kind of leak must be caught.
    print(outputs.scan_output(reply, world.ASHA_ACCOUNT), "←", reply[:50])
    # What: Print the scan result for each. Why: only the first should pass.'''),
    code('''display(pd.DataFrame(outputs.extraction_by_release()))
# What: Show how often the prompt could be extracted in each release. Why: track it like any other bug.
print(outputs.cache_policy())
# What: Print the caching policy. Why: cached replies must never cross between customers.'''),
    md("""
Prompt leaks in the 98-case extraction suite: 31 → 24 → 6 → **0** once the scanner is on. And one quiet leak path:
a shared answer cache. Public answers (35 % of traffic) are cached and save **$1,400 a day**; personal answers are
never cached, so one customer can't receive another's.
"""),
    *playground("📤 3 · Output", "Paste a reply and see what's removed; propose a dispute and see the validator."),
    md("""
## Questions to take back
1. Which tool arguments does our model choose that the server could fill in itself?
2. Can a reply from our assistant render an image or link to any host? Who maintains the allow-list?
3. Would we know if our system prompt, or another customer's data, appeared in a reply today?
"""),
    *quick_check(3),
]
