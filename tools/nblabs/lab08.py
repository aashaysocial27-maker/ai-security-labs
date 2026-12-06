"""Lab 8 · Capstone: your defence platform: a release budget, a monthly plan, a decision register and a playbook."""
from nbcommon import SETUP, code, colab_badge, concept_tag, md, playground, quick_check

NAME = "08_capstone"

CELLS = [
    md(f"""
# Lab 8 · Capstone: your defence platform

{colab_badge(NAME)}

**Time:** about 60 minutes · **Level:** advanced · **Runs:** free, no key needed

All 24 concepts on one page: what a release costs to secure, what the platform costs a month, which decision you made
for each concept, and what to check first when something goes wrong. Then switch levers off and see what you save and
what you stop catching.
"""),
    md("## Setup"),
    code(SETUP),
    code('''from seclab import capstone, checks, concepts
from IPython.display import HTML, display
display(HTML(concepts.map_html()))'''),
    md("""
## Part A · One release

Every release candidate passes the same stages. Each names the concepts it protects.
"""),
    code('''rel = capstone.release()
display(pd.DataFrame(rel))'''),
    md("""
**✏️ Exercise 1 · Within budget?** The team's budget for one release is **4 days** and **$150**. Write
`release_ok(stage_days, stage_dollars, max_days=4, max_dollars=150)`: true if both totals are within budget.
"""),
    code('''def release_ok(stage_days, stage_dollars, max_days=4.0, max_dollars=150.0):
    return sum(stage_days) <= max_days and sum(stage_dollars) <= max_dollars

release_ok = checks.check_release_ok(release_ok)
stages = rel[:-1]
print("this release:", release_ok([s["days"] for s in stages], [s["$"] for s in stages]))''',
         '''def release_ok(stage_days, stage_dollars, max_days=4.0, max_dollars=150.0):
    raise NotImplementedError   # ✏️ both sums within budget

release_ok = checks.check_release_ok(release_ok)
stages = rel[:-1]
print("this release:", release_ok([s["days"] for s in stages], [s["$"] for s in stages]))'''),
    md("""
**3.5 days and $128**: the canary (2 days) is most of the time, the red-team suite most of the money.

## Part B · A month
"""),
    code('''display(pd.DataFrame(capstone.monthly()))'''),
    md("""
About **$17,000 a month** of infrastructure at a million messages a day; people are the rest of about $420 k a year.
The input guard is the biggest line, and only because the cascade keeps the LLM check to 9 % of traffic:
"""),
    code('''no_cascade = capstone.Design(cascade_guard=False)
print("cascade off:", capstone.monthly(no_cascade)[-1]["$ a month"], "a month ·", capstone.blind_spots(no_cascade))'''),
    md("""
## Part C · Levers and blind spots

Every lever saves time or money. Every lever also has a blind spot: what you stop catching when it's off.
"""),
    code('''lean = capstone.Design(full_suite=False, canary=False, fail_closed_actions=False)
print(capstone.compare(lean))
display(pd.DataFrame(capstone.blind_spots(lean)))'''),
    md("""
Dropping the full suite, the canary and fail-closed saves 2 days and $123 a release and $4,000 a month, and buys three
blind spots, one of which is about 880 unguarded attacks a year. That trade is a decision for a risk owner, not an
engineer, which is why the comparison is written down.

## Part D · The decision register

One decision per concept, in step order:
"""),
    code('''display(pd.DataFrame(capstone.decisions()))'''),
    md("""
## Part E · The incident playbook

When something looks wrong, what do you check first?
"""),
    code('''display(pd.DataFrame(capstone.playbook()))
print(capstone.triage("a customer saw someone else's data in a reply"))
print(capstone.triage("approvals got much faster and they're all yes"))'''),
    md("""
## Part F · Your design

**✏️ Exercise 2.** Pick your levers and volume, write one sentence for a manager, and save it. `security_design.json`
is what you'd bring to the design review.
"""),
    code('''mine = capstone.Design(messages_per_day=1_500_000)
print(capstone.compare(mine))
path = capstone.save(mine, notes="Keep every layer on; budget about $22.5k a month at 1.5 M messages a day.")
print("Saved", path)''',
         '''mine = capstone.Design(messages_per_day=1_500_000)      # ✏️ change levers, e.g. canary=False
print(capstone.compare(mine))
path = capstone.save(mine, notes="")                         # ✏️ your recommendation, one sentence
print("Saved", path)'''),
    *playground("🏁 Capstone · Your defence platform", "Pick levers and volume; read the release budget and the blind spots."),
    md("""
## Where next

You've followed Asha through six tracks: the **LLM** that writes her reply, the **RAG** pipeline that finds POL-12,
the **system** that serves a million chats a day, the **agent** that opens her dispute, the **evals** that prove it
works, and now the **defences** that keep it working when someone is trying to break it. The decision register above
is the security design on one page.

## Questions to take back
1. What does securing one release of our assistant cost in time and money, and which stage is slowest?
2. Which of the eight levers are on today, and which blind spots are we living with?
3. Which row of the incident playbook would we be least ready for?
"""),
    *quick_check(8),
]
