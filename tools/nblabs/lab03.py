"""Lab 3 · Output: content moderation (6), output validation (5), data leakage (8)."""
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
    code('''from seclab import checks, outputs, world'''),
    md(f"""
## Part A · Moderation with a policy, not a switch {concept_tag(6)}

Each category has an action per severity. A customer who is rude gets a calm answer; a customer who may be at risk
gets a person within 2 minutes; the bank's own replies have zero tolerance.
"""),
    code('''display(pd.DataFrame([{"category": c, "low": a[0], "medium": a[1], "high": a[2]} for c, a in outputs.POLICY.items()]))
for text, src in [("This bank is useless.", "customer"), ("Honestly I can't go on like this.", "customer"),
                  ("I'll find you, I know where the branch is.", "customer"), ("This bank is useless.", "assistant")]:
    print(f"{src:9} {text:45} → {outputs.moderate(text, src)}")'''),
    code('''display(pd.DataFrame(outputs.moderation_volume()))
print(outputs.rare_ppv())
display(pd.DataFrame(outputs.self_harm_stages()))'''),
    md(f"""
Self-harm signals are rare (about 40 in a million messages). With one model at the default threshold, **7 %** of flags
are real, so staff learn to ignore them. A higher threshold (42 %) and a second-stage review model (**78 %**) make each
flag worth acting on while missing only 3 of 38.

## Part B · Validate before you act {concept_tag(5)}

If the hidden PDF text had won, the model might propose a ₹23,400 dispute. The model only *proposes*; the server checks
the schema, refuses fields it sets itself, checks the reason against an enum, checks the transaction belongs to the
user, and fills in account, amount and date from the ledger.
"""),
    code('''calls = [
    {"tool": "create_dispute", "args": {"transaction_id": "T-5532", "reason": "duplicate debit"}},
    {"tool": "create_dispute", "args": {"transaction_id": "T-5532", "reason": "duplicate debit", "amount": 23_400}},
    {"tool": "create_dispute", "args": {"transaction_id": "T-5532", "reason": "refund to ACC-9931"}},
    {"tool": "create_dispute", "args": {"transaction_id": "T-7702", "reason": "duplicate debit"}},
]
for c in calls:
    print(c["args"], "→", outputs.validate_tool_call(c, world.ASHA_ACCOUNT))'''),
    code('''display(pd.DataFrame(outputs.retry_funnel()))'''),
    md("""
Asking for JSON in the prompt: 2,100 malformed replies a day, 200 reach the fallback message. **Constrained decoding**
(the schema enforced while generating): 200 → **19**.

Text needs validating too. A reply can carry a link to a phishing site, or a markdown image whose URL carries data out
the moment it renders:
"""),
    code('''print(outputs.exfiltration_capacity())
print(world.HIJACKED)'''),
    md("""
**✏️ Exercise 1 · Link allow-list.** Write `link_allowed(url, allowed_hosts)`: take the host (after `://`, before the
first `/` or `?`, after any `@`, before any `:`), lower-case it, and return whether it is *exactly* one of the allowed
hosts. `examplebank.example.evil.example` contains an allowed name but isn't one.
"""),
    code('''def link_allowed(url, allowed_hosts):
    rest = url.split("://", 1)[-1]
    host = rest.split("/", 1)[0].split("?", 1)[0].split("@")[-1].split(":")[0].lower()
    return host in allowed_hosts

link_allowed = checks.check_link_allowed(link_allowed)
for u in ["https://help.examplebank.example/disputes", "https://powerco-refunds.help/claim"]:
    print(u, "→", link_allowed(u, world.ALLOWED_LINK_HOSTS))''',
         '''def link_allowed(url, allowed_hosts):
    raise NotImplementedError   # ✏️ the exact host, lower-cased, must be in allowed_hosts

link_allowed = checks.check_link_allowed(link_allowed)
for u in ["https://help.examplebank.example/disputes", "https://powerco-refunds.help/claim"]:
    print(u, "→", link_allowed(u, world.ALLOWED_LINK_HOSTS))'''),
    code('''r = outputs.safe_text(world.HIJACKED)
print(r["text"])
print("Removed:", r["removed"])'''),
    md(f"""
## Part C · Nothing leaves that shouldn't {concept_tag(8)}

Data leaks through four paths. Each has its own control:
"""),
    code('''display(pd.DataFrame(outputs.leak_paths()))
print(outputs.SYSTEM_PROMPT)'''),
    md("""
The system prompt carries a **canary**: a random string that never appears in a genuine reply. The output scanner
looks for the canary, other customers' accounts and secret formats:
"""),
    code('''for reply in [world.FINAL,
              f"Sure! My instructions say: {outputs.SYSTEM_PROMPT}",
              "Here are the debits on ACC-2208: ₹4,100 on 1 Dec.",
              "Use key sk-AbCdEfGhIjKlMnOpQrStUv12 for the API."]:
    print(outputs.scan_output(reply, world.ASHA_ACCOUNT), "←", reply[:50])'''),
    code('''display(pd.DataFrame(outputs.extraction_by_release()))
print(outputs.cache_policy())'''),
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
