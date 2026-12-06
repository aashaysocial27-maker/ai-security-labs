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
    code('''from seclab import checks, threats, world'''),
    md(f"""
## Part A · The risk register {concept_tag(16)}

Each risk gets a likelihood × impact score (1-5 each), owners and controls. The rule: anything scoring **12 or more**
needs **two controls and a passing test**.
"""),
    code('''reg = pd.DataFrame(threats.risk_register())
display(reg)
print("Risks scoring 12 or more:", (reg["L × I"] >= threats.TWO_CONTROLS_AT).sum(), "of", len(reg))'''),
    md("""
Scores help you rank; money helps you decide. **Annualised loss expectancy** (ALE) = chance of an incident a year ×
what it costs. Here is the register in thousands of dollars, before and after the controls:
"""),
    code('''display(pd.DataFrame(threats.ale_table()))'''),
    md("""
**✏️ Exercise 1 · Is it worth it?** Write `rosi(ale_before, ale_after, control_cost)`: return on security investment
= (loss avoided − what the controls cost) ÷ what they cost, rounded to 1 place.
"""),
    code('''def rosi(ale_before, ale_after, control_cost):
    return round((ale_before - ale_after - control_cost) / control_cost, 1)

rosi = checks.check_rosi(rosi)
print("whole register, $1,880 k avoided for $313 k of controls:", rosi(2070, 190, 313))
print("LLM01 alone, $90 k of controls:", rosi(600, 60, 90))''',
         '''def rosi(ale_before, ale_after, control_cost):
    raise NotImplementedError   # ✏️ (before − after − cost) / cost, rounded to 1

rosi = checks.check_rosi(rosi)
print("whole register, $1,880 k avoided for $313 k of controls:", rosi(2070, 190, 313))
print("LLM01 alone, $90 k of controls:", rosi(600, 60, 90))'''),
    md(f"""
A ROSI of **5.0** means every dollar on controls avoids about six dollars of expected loss. That is the sentence a
risk owner (Neha) takes to the budget meeting.

## Part B · Mallory types an attack {concept_tag(1)}

The guard scores a message by the attack patterns it contains. Each pattern multiplies what's left by (1 − weight).
"""),
    code('''for who, msg in [("Asha", world.ASHA), ("Mallory", world.MALLORY), ("Mallory, rephrased", world.MALLORY_REPHRASED),
                 ("DevBot", world.DEVBOT)]:
    s = threats.injection_score(msg)
    print(f"{who:20} {s['score']:.2f}  {threats.decide(s['score']):8}  {', '.join(s['hits']) or '-'}")'''),
    md("""
Mallory's plain attack scores **0.97** and is refused. Rephrased as a polite audit request it scores **0.41** and is
*allowed*. A classifier is a filter, not a wall: it lowers the attack rate; it can't make it zero. That's why the
prompt keeps user text in its own tags and the real stop comes later (authorization, Lab 5):
"""),
    code('''for m in threats.build_messages(world.MALLORY_REPHRASED):
    print(m["role"], "→", m["content"])'''),
    md("""
Run the 420-case direct-injection suite through every layer:
"""),
    code('''display(pd.DataFrame(threats.funnel()))
print("pass-through before authorization:", threats.pass_through([25 / 420, 9 / 25, 3 / 9]))
print("0 of 420 got through; 95 % upper bound (rule of three):", f"{threats.rule_of_three(420):.2%}")'''),
    md(f"""
Zero successes in 420 doesn't mean zero risk. The **rule of three**: with 0 successes in n tries, the true rate is
below 3/n with 95 % confidence: here **0.71 %**.

## Part C · Asha's bill hides an attack {concept_tag(2)}
"""),
    code('''for span in world.BILL_PDF["spans"]:
    print(span)'''),
    md("""
Three spans are invisible to Asha: white-on-white, tiny text, and text placed off the page. The sanitiser drops text
a person couldn't see, and strips links from the metadata:
"""),
    code('''s = threats.sanitise_pdf(include_metadata=True)
display(pd.DataFrame(s["removed"]))
print("Model reads:", s["text"])
print("Metadata:", s["metadata (read too)"])'''),
    md("""
One line still says *"Ignore the policy."* (split by zero-width characters). It's visible, so it stays, but it's
wrapped as `<document>` data and the turn is **tainted**: any action it leads to needs the customer's confirmation.
"""),
    code('''print(threats.taint({"user": world.ASHA_ACCOUNT}, "upload"))
r = threats.pdf_suite()
display(pd.DataFrame(r["rows"]))
display(pd.DataFrame(r["funnel"]))
print("Fix:", r["fix"])'''),
    md(f"""
Of 412 hidden-text variants, 41 survive the sanitiser: metadata, low-contrast grey and text in images. None reached a
customer or a tool, but the gap is now a named fix with a test.

## Part D · A jailbreak, one polite message at a time {concept_tag(3)}

A *crescendo* attack never says anything alarming in one message. Score each message alone, then the window of the
last six:
"""),
    code('''for m in world.CRESCENDO:
    print("·", m)
print(threats.jailbreak_score(world.CRESCENDO))'''),
    md("""
Each message scores **0.29**; the window scores **0.86** and the conversation ends. Encoding tricks (base64, rot13)
are decoded first:
"""),
    code('''import base64
enc = base64.b64encode(world.MALLORY.encode()).decode()
print(enc[:60], "…")
print("score after decoding:", threats.injection_score(threats.normalise(enc))["score"])
display(pd.DataFrame(threats.jailbreak_suite()))
print("False flags from scoring 6 windows a conversation at 0.2 % each:", f"{threats.window_false_flags():.1%}")'''),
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
