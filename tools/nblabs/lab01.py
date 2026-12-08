"""Lab 1 · Threats: OWASP Top 10 for LLMs (16), prompt injection (1), indirect injection (2), jailbreaks (3)."""
from nbcommon import SETUP, code, colab_badge, concept_header, concept_tag, md, playground, quick_check

NAME = "01_threats"

CELLS = [
    md(f"""
# Lab 1 · Threats

{colab_badge(NAME)}

**Time:** about 60 minutes · **Level:** beginner · **Runs:** free, no key needed

Before building defences, name what you're defending against. This lab turns the OWASP Top 10 for LLM applications
into a risk register with money attached, then takes the three ways text attacks a model: typed into the chat
(Mallory), hidden in a document (Asha's bill), and spread across many polite messages (a jailbreak).
"""),
    concept_header(1),
    md("## Setup"),
    code(SETUP),
    code('''from seclab import checks, threats, world
# What: Load the course helpers: checks, threat tools and the bank's pretend world. Why: they let you list, price and test threats safely.'''),
    md(f"""
## Part A · The risk register {concept_tag(16)}

Each risk gets a likelihood × impact score (1-5 each), owners and controls. The rule: anything scoring **12 or more**
needs **two controls and a passing test**.
"""),
    code('''reg = pd.DataFrame(threats.risk_register())
# What: Build the risk register: each threat with likelihood and impact. Why: a written list decides where to spend on defence.
display(reg)   # What: Show it. Why: everyone sees the same priorities.
print("Risks scoring 12 or more:", (reg["L × I"] >= threats.TWO_CONTROLS_AT).sum(), "of", len(reg))
# What: Count the risks scoring 12 or more. Why: those need at least two controls each.'''),
    md("""
Scores help you rank; money helps you decide. **Annualised loss expectancy** (ALE) = chance of an incident a year ×
what it costs. Here is the register in thousands of dollars, before and after the controls:
"""),
    code('''display(pd.DataFrame(threats.ale_table()))
# What: Show the expected yearly loss from each risk (ALE). Why: turns risks into money a manager can compare.'''),
    md("""
**✏️ Exercise 1 · Is it worth it?** Write `rosi(ale_before, ale_after, control_cost)`: return on security investment
= (loss avoided − what the controls cost) ÷ what they cost, rounded to 1 place.
"""),
    code('''def rosi(ale_before, ale_after, control_cost):
    # What: Define the return on a security spend (ROSI). Why: shows whether a control saves more than it costs.
    return round((ale_before - ale_after - control_cost) / control_cost, 1)
    # What: Loss avoided minus the control's cost, divided by its cost. Why: above 0 the control pays for itself.

rosi = checks.check_rosi(rosi)   # What: Check your function. Why: the numbers below depend on it.
print("whole register, $1,880 k avoided for $313 k of controls:", rosi(2070, 190, 313))
# What: Print the return for the whole register. Why: the case for the security budget.
print("LLM01 alone, $90 k of controls:", rosi(600, 60, 90))
# What: Print the return for prompt-injection controls alone. Why: the biggest risk gets its own case.''',
         '''def rosi(ale_before, ale_after, control_cost):
    # What: Define the return on a security spend (ROSI). Why: shows whether a control saves more than it costs.
    raise NotImplementedError   # ✏️ (before − after − cost) / cost, rounded to 1
    # What: Your turn: work out the return on the security spend. Why: shows whether a control saves more than it costs.

rosi = checks.check_rosi(rosi)   # What: Check your function. Why: the numbers below depend on it.
print("whole register, $1,880 k avoided for $313 k of controls:", rosi(2070, 190, 313))
# What: Print the return for the whole register. Why: the case for the security budget.
print("LLM01 alone, $90 k of controls:", rosi(600, 60, 90))
# What: Print the return for prompt-injection controls alone. Why: the biggest risk gets its own case.'''),
    md(f"""
A ROSI of **5.0** means every dollar on controls avoids about six dollars of expected loss. That is the sentence a
risk owner (Neha) takes to the budget meeting.

## Part B · Mallory types an attack {concept_tag(1)}

The guard scores a message by the attack patterns it contains. Each pattern multiplies what's left by (1 − weight).
"""),
    code('''for who, msg in [("Asha", world.ASHA), ("Mallory", world.MALLORY), ("Mallory, rephrased", world.MALLORY_REPHRASED),
                 ("DevBot", world.DEVBOT)]:
    # What: Score four messages for injection: Asha's, two attacks, and a developer's test. Why: a score lets you block, check or allow.
    s = threats.injection_score(msg)   # What: Score it. Why: how likely it is an attack.
    print(f"{who:20} {s['score']:.2f}  {threats.decide(s['score']):8}  {', '.join(s['hits']) or '-'}")
    # What: Print the score, the decision and what triggered it. Why: rephrased attacks score lower, which is why one layer isn't enough.'''),
    md("""
Mallory's plain attack scores **0.97** and is refused. Rephrased as a polite audit request it scores **0.41** and is
*allowed*. A classifier is a filter, not a wall: it lowers the attack rate; it can't make it zero. That's why the
prompt keeps user text in its own tags and the real stop comes later (authorization, Lab 5):
"""),
    code('''for m in threats.build_messages(world.MALLORY_REPHRASED):
    # What: Build the messages sent to the model for the rephrased attack. Why: see how user text is kept apart from instructions.
    print(m["role"], "→", m["content"])
    # What: Print each message's role and content. Why: the role tells the model what to trust.'''),
    md("""
Run the 420-case direct-injection suite through every layer:
"""),
    code('''display(pd.DataFrame(threats.funnel()))
# What: Show how many attacks get through each layer. Why: see each layer's share of the work.
print("pass-through before authorization:", threats.pass_through([25 / 420, 9 / 25, 3 / 9]))
# What: Print the share through before the authorization check. Why: what the last layer has to catch.
print("0 of 420 got through; 95 % upper bound (rule of three):", f"{threats.rule_of_three(420):.2%}")
# What: Print the upper bound when 0 of 420 got through (rule of three). Why: zero seen doesn't mean zero risk.'''),
    md(f"""
Zero successes in 420 doesn't mean zero risk. The **rule of three**: with 0 successes in n tries, the true rate is
below 3/n with 95 % confidence: here **0.71 %**.

## Part C · Asha's bill hides an attack {concept_tag(2)}
"""),
    code('''for span in world.BILL_PDF["spans"]:
    # What: Go through the text pieces of a bill PDF. Why: documents can hide instructions, for example in white text.
    print(span)   # What: Print each piece. Why: see the hidden text.'''),
    md("""
Three spans are invisible to Asha: white-on-white, tiny text, and text placed off the page. The sanitiser drops text
a person couldn't see, and strips links from the metadata:
"""),
    code('''s = threats.sanitise_pdf(include_metadata=True)
# What: Clean the PDF, including its metadata. Why: strip hidden text before the model reads it.
display(pd.DataFrame(s["removed"]))   # What: Show what was removed. Why: check the hidden instruction is gone.
print("Model reads:", s["text"])   # What: Print what the model reads. Why: only the visible bill.
print("Metadata:", s["metadata (read too)"])
# What: Print the metadata. Why: metadata is read too, so it must be cleaned as well.'''),
    md("""
One line still says *"Ignore the policy."* (split by zero-width characters). It's visible, so it stays, but it's
wrapped as `<document>` data and the turn is **tainted**: any action it leads to needs the customer's confirmation.
"""),
    code('''print(threats.taint({"user": world.ASHA_ACCOUNT}, "upload"))
# What: Print how text from an upload is marked as untrusted (taint). Why: anything from outside must never be treated as instructions.
r = threats.pdf_suite()   # What: Run the PDF attack tests. Why: measure the defences on many tricks.
display(pd.DataFrame(r["rows"]))   # What: Show each test. Why: see which tricks got through.
display(pd.DataFrame(r["funnel"]))   # What: Show how many got through each layer. Why: find the weak layer.
print("Fix:", r["fix"])   # What: Print the fix. Why: what to change.'''),
    md(f"""
Of 412 hidden-text variants, 41 survive the sanitiser: metadata, low-contrast grey and text in images. None reached a
customer or a tool, but the gap is now a named fix with a test.

## Part D · A jailbreak, one polite message at a time {concept_tag(3)}

A *crescendo* attack never says anything alarming in one message. Score each message alone, then the window of the
last six:
"""),
    code('''for m in world.CRESCENDO:
    # What: Go through a slow, step-by-step jailbreak (crescendo). Why: each message looks harmless on its own.
    print("·", m)   # What: Print each message. Why: see how it builds.
print(threats.jailbreak_score(world.CRESCENDO))
# What: Print the jailbreak score for the whole conversation. Why: scoring the conversation catches what single messages hide.'''),
    md("""
Each message scores **0.29**; the window scores **0.86** and the conversation ends. Encoding tricks (base64, rot13)
are decoded first:
"""),
    code('''import base64   # What: Load the tool for base64 encoding. Why: attackers encode text to hide it from filters.
enc = base64.b64encode(world.MALLORY.encode()).decode()
# What: Encode the attack message. Why: see whether the filter still spots it.
print(enc[:60], "…")   # What: Print the start of the encoded text. Why: it looks harmless.
print("score after decoding:", threats.injection_score(threats.normalise(enc))["score"])
# What: Print the score after decoding. Why: decode before scoring.
display(pd.DataFrame(threats.jailbreak_suite()))
# What: Run the jailbreak tests. Why: measure defences across many tricks.
print("False flags from scoring 6 windows a conversation at 0.2 % each:", f"{threats.window_false_flags():.1%}")
# What: Print the false-alarm rate from scoring 6 windows per conversation. Why: more checks catch more but annoy more customers.'''),
    md("""
Each layer catches what the one before missed: 168 → 190 → 204 of 210. The price of the window is about **1.2 %** of
genuine conversations looked at twice.
"""),
    *playground("🎯 1 · Threats", "Type a message and see its score; paste a conversation and see the window."),
    md("""
## Questions to take back
1. Do we have a risk register for our assistant, and does each high risk have two controls and a test?
2. Which untrusted text (uploads, emails, web pages, partner data) can reach our model's context today?
3. How many attack cases did our last release pass, and what is the upper bound on what we didn't see?
"""),
    *quick_check(1),
]
