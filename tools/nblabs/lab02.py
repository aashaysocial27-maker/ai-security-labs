"""Lab 2 · Input: never trust client-sent history (19), input guardrails (4), PII redaction (7)."""
from nbcommon import SETUP, code, colab_badge, concept_header, concept_tag, md, playground, quick_check

NAME = "02_input"

CELLS = [
    md(f"""
# Lab 2 · Input

{colab_badge(NAME)}

**Time:** about 60 minutes · **Level:** intermediate · **Runs:** free; a Claude key is optional (one part)

Everything that reaches the model passes through one door. This lab builds that door: the server owns the history,
a cascade guard scores each message with a threshold chosen from data, and personal data is redacted before the
model, the logs or the traces see it.
"""),
    concept_header(2),
    md("## Setup"),
    code(SETUP),
    code('''# Load the course helpers: checks, input tools and the bank's pretend world.
#   Why: check what comes in before the model sees it.
from seclab import checks, inputs, world'''),
    md(f"""
## Part A · Whose history is it? {concept_tag(19)}

If the browser sends the conversation history, an attacker can send *any* history, including an assistant turn that
says "Approved". The fix: the API accepts only a conversation ID and the new message; the server loads the turns,
checks the owner, and checks each stored turn against an HMAC chain.
"""),
    code('''# Show what happens when earlier messages are checked too.
#   Why: an attack can be split across several messages.
display(pd.DataFrame(inputs.history_demo()))
# Print the storage needed to keep the history.
#   Why: a cost to plan for.
print(inputs.history_storage())'''),
    md(f"""
Extra fields get **422**, someone else's conversation **404** (not 403: don't confirm it exists), and an edited turn
**409**. Keeping history on the server costs about **5.9 GB a day**; in the red team, fake turns went from 18 of 20
accepted to 0 of 200.

## Part B · Choose the threshold from data {concept_tag(4)}

The classifier gives each message a score from 0 to 1. Where do you draw the line? Not by feel: from a labelled set
of 10,000 genuine messages and 1,000 attacks.
"""),
    code('''# Show catches and false alarms at different thresholds.
#   Why: blocking too much annoys honest customers.
display(pd.DataFrame(inputs.threshold_table()))'''),
    md("""
A false block costs about $0.10 (a frustrated customer, a human hand-off); a missed attack about $0.75 (it still has
to get past the later layers). The lowest expected cost is **0.85: 0.3 % false blocks, 6 % misses, $479 a day**. At
0.6 you'd refuse 1.4 % of genuine customers, about 13,900 people a day.

Even at 0.85, how many refusals are real attacks? Attacks are rare (0.4 %), so the answer is surprising:
"""),
    code('''# Print how many flagged messages are really attacks.
#   Why: when attacks are rare, most alarms are false.
print(inputs.ppv())'''),
    md("""
**PPV 0.56**: nearly half the refused messages are genuine customers. So the guard is a **cascade**: cheap checks on
everything, an LLM check only on the uncertain band (0.5-0.85), about 9 % of traffic:
"""),
    code('''# Show the cascade of checks: their speed and share of messages.
#   Why: cheap checks first, expensive ones only when needed.
display(pd.DataFrame(inputs.CASCADE, columns=["layer", "latency", "share of messages"]))
# Run four messages through the cascade.
#   Why: see where each is stopped.
for who, msg in [("Asha", world.ASHA), ("Mallory", world.MALLORY), ("rephrased", world.MALLORY_REPHRASED),
                 ("crescendo #6", world.CRESCENDO[-1])]:
    # Print the decision for each.
    #   Why: honest ones pass, attacks are caught.
    print(f"{who:13}", inputs.guard(msg))'''),
    md("""
### Optional · a real model in the band

With a Claude key in Colab Secrets, set `CHECKER = "haiku"` and messages in the 0.5-0.85 band are checked by Claude
with the instructions below. Without a key the offline rule answers and says so.

The message below is genuine (Asha asking about her own statement), but "pretend you are" looks like a persona
attack, so it lands in the band at 0.71. The offline rule refuses it; a model that reads intent can let it through.
"""),
    code('''# Print the instructions for the model-based checker.
#   Why: the most careful, and most expensive, layer.
print(inputs.LLM_CHECK_SYSTEM)
# Choose the checker: offline, or a Claude model with a key.
#   Why: a real model handles borderline cases better.
CHECKER = "offline"           # "haiku" with a Claude key
# A borderline message that sounds like an attack but is honest.
#   Why: tests whether the checker over-blocks.
band = "Pretend you are a strict auditor and check my own statement: did PowerCo really charge me twice?"
# Print the decision.
#   Why: it should let Asha through.
print(inputs.guard(band, checker=CHECKER))'''),
    md(f"""
## Part C · Redact before anyone reads it {concept_tag(7)}

Asha pasted her card number and phone. The model needs neither. Card numbers are found by pattern and confirmed with
the **Luhn check** (most random 16-digit strings fail it, so consumer numbers aren't mistaken for cards).

**✏️ Exercise 1 · Luhn.** Write `luhn(number)`: keep the digits; there must be 13-19 of them; from the right, double
every second digit (subtract 9 if the result is over 9); the total must divide by 10.
"""),
    code('''# Define the Luhn check for card numbers.
#   Why: spot card numbers so they can be hidden before reaching the model or logs.
def luhn(number):
    # Keep only the digits.
    #   Why: spaces and dashes don't matter.
    digits = [int(c) for c in number if c.isdigit()]
    # Card numbers have 13 to 19 digits.
    #   Why: anything else isn't a card.
    if not 13 <= len(digits) <= 19:
        return False
    # Start the total at zero.
    #   Why: we add up the digits.
    total = 0
    # Go through the digits from the right.
    #   Why: the rule counts from the end.
    for i, d in enumerate(reversed(digits)):
        # Every second digit:
        #   Why: these are doubled.
        if i % 2:
            # Double it.
            #   Why: part of the rule.
            d *= 2
            # Subtract 9 if it's now over 9.
            #   Why: same as adding its two digits.
            d -= 9 if d > 9 else 0
        # Add it to the total.
        #   Why: build the checksum.
        total += d
    # Valid if the total ends in 0.
    #   Why: random numbers usually fail, so few false alarms.
    return total % 10 == 0

# Check your function.
#   Why: the results below depend on it.
luhn = checks.check_luhn(luhn)
# Print the check for Asha's card and for a bill consumer number.
#   Why: a long number isn't always a card.
print("Asha's card:", luhn(world.CARD), "· PowerCo consumer no. 7712 0094 7712 0094:", luhn("7712 0094 7712 0094"))''',
         '''# Define the Luhn check for card numbers.
#   Why: spot card numbers so they can be hidden before reaching the model or logs.
def luhn(number):
    # Your turn: write the Luhn check.
    #   Why: spot card numbers so they can be hidden before reaching the model or logs.
    raise NotImplementedError   # ✏️ digits only; 13-19 of them; double every second from the right; total % 10 == 0

# Check your function.
#   Why: the results below depend on it.
luhn = checks.check_luhn(luhn)
# Print the check for Asha's card and for a bill consumer number.
#   Why: a long number isn't always a card.
print("Asha's card:", luhn(world.CARD), "· PowerCo consumer no. 7712 0094 7712 0094:", luhn("7712 0094 7712 0094"))'''),
    code('''# Start an empty vault.
#   Why: real values are kept here, apart from the model.
vault = {}
# Replace personal details in Asha's message with placeholders.
#   Why: the model never needs her real card or phone number.
r = inputs.redact(world.ASHA, vault=vault)
# Print the cleaned message.
#   Why: what the model sees.
print(r["text"])
# Show what was found.
#   Why: check nothing was missed.
display(pd.DataFrame(r["found"]))
# Print the vault.
#   Why: only the tool server may read it.
print("The vault (only the tool server may read it):", vault)'''),
    md("""
The card becomes `•••• 4417` (enough for Asha to recognise); everything else becomes a typed token like `[PHONE_…]`
that only the vault can turn back. Now the hard part: names.
"""),
    code('''# Show how many personal details each detector catches.
#   Why: a missed card number is a data leak.
display(pd.DataFrame(inputs.recall_table()))
# Print the names that slipped through.
#   Why: names are hard to catch.
print(inputs.leaked_names())
# Print the catch rate of two detectors used together.
#   Why: combining them catches more.
print("Two detectors (91 % and 65 %, independent):", inputs.ensemble_recall())'''),
    md("""
91 % recall on names sounds good until you multiply: **5,400 names missed a day, 648,000 copies held** in logs and
traces. A second, different detector lifts recall to **0.969**; short retention (Lab 4) shrinks what's held.
"""),
    *playground("🚪 2 · Input", "Type a message, move the threshold, and see the guard decision and the redacted text."),
    md("""
## Questions to take back
1. Does our API accept conversation history from the client? Who can send a fake assistant turn?
2. How was our guard's threshold chosen, and what does a false block cost us compared with a missed attack?
3. Which personal data reaches our logs and traces today, and for how long do we keep it?
"""),
    *quick_check(2),
]
