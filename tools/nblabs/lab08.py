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
# What: Load the course helpers: the capstone, checks and concepts. Why: the capstone puts every earlier lab together into one design.
from IPython.display import HTML, display
# What: Load tools to show web content in the notebook. Why: the concept map is drawn as a web page.
display(HTML(concepts.map_html()))   # What: Show the concept map. Why: the capstone uses them all.'''),
    md("""
## Part A · One release

Every release candidate passes the same stages. Each names the concepts it protects.
"""),
    code('''rel = capstone.release()
# What: Get the release plan: time and cost of each security stage. Why: security that slows releases too much gets skipped.
display(pd.DataFrame(rel))   # What: Show it. Why: see where the days and dollars go.'''),
    md("""
**✏️ Exercise 1 · Within budget?** The team's budget for one release is **4 days** and **$150**. Write
`release_ok(stage_days, stage_dollars, max_days=4, max_dollars=150)`: true if both totals are within budget.
"""),
    code('''def release_ok(stage_days, stage_dollars, max_days=4.0, max_dollars=150.0):
    # What: Define whether a release fits the time and cost budget. Why: the promise the security team makes to the business.
    return sum(stage_days) <= max_days and sum(stage_dollars) <= max_dollars
    # What: Total days and total dollars must both be within their limits. Why: both matter.

release_ok = checks.check_release_ok(release_ok)   # What: Check your function. Why: the result below depends on it.
stages = rel[:-1]   # What: Take every stage except the total row. Why: the stages to add up.
print("this release:", release_ok([s["days"] for s in stages], [s["$"] for s in stages]))
# What: Print whether this release fits. Why: the answer the team needs.''',
         '''def release_ok(stage_days, stage_dollars, max_days=4.0, max_dollars=150.0):
    # What: Define whether a release fits the time and cost budget. Why: the promise the security team makes to the business.
    raise NotImplementedError   # ✏️ both sums within budget
    # What: Your turn: check both totals against the budget. Why: the promise the security team makes to the business.

release_ok = checks.check_release_ok(release_ok)   # What: Check your function. Why: the result below depends on it.
stages = rel[:-1]   # What: Take every stage except the total row. Why: the stages to add up.
print("this release:", release_ok([s["days"] for s in stages], [s["$"] for s in stages]))
# What: Print whether this release fits. Why: the answer the team needs.'''),
    md("""
**3.5 days and $128**: the canary (2 days) is most of the time, the red-team suite most of the money.

## Part B · A month
"""),
    code('''display(pd.DataFrame(capstone.monthly()))
# What: Show the monthly cost of each security layer. Why: the ongoing budget to ask for.'''),
    md("""
About **$17,000 a month** of infrastructure at a million messages a day; people are the rest of about $420 k a year.
The input guard is the biggest line, and only because the cascade keeps the LLM check to 9 % of traffic:
"""),
    code('''no_cascade = capstone.Design(cascade_guard=False)
# What: The design without the input-check cascade. Why: see what this layer is worth.
print("cascade off:", capstone.monthly(no_cascade)[-1]["$ a month"], "a month ·", capstone.blind_spots(no_cascade))
# What: Print the monthly cost and what you'd stop catching. Why: the saving and the risk side by side.'''),
    md("""
## Part C · Levers and blind spots

Every lever saves time or money. Every lever also has a blind spot: what you stop catching when it's off.
"""),
    code('''lean = capstone.Design(full_suite=False, canary=False, fail_closed_actions=False)
# What: A lean design: no full attack suite, no canary, and risky actions allowed when checks are down. Why: a tempting shortcut.
print(capstone.compare(lean))   # What: Print it compared with the full design. Why: what it saves.
display(pd.DataFrame(capstone.blind_spots(lean)))
# What: Show what you'd stop catching. Why: the risk you'd be accepting.'''),
    md("""
Dropping the full suite, the canary and fail-closed saves 2 days and $123 a release and $4,000 a month, and buys three
blind spots, one of which is about 880 unguarded attacks a year. That trade is a decision for a risk owner, not an
engineer, which is why the comparison is written down.

## Part D · The decision register

One decision per concept, in step order:
"""),
    code('''display(pd.DataFrame(capstone.decisions()))
# What: Show the key decisions and the reasons for them. Why: a reviewer can follow and challenge each one.'''),
    md("""
## Part E · The incident playbook

When something looks wrong, what do you check first?
"""),
    code('''display(pd.DataFrame(capstone.playbook()))
# What: Show the incident playbook. Why: a fast, agreed response when something goes wrong.
print(capstone.triage("a customer saw someone else's data in a reply"))
# What: Print what to do if a customer sees someone else's data. Why: the most serious kind of incident.
print(capstone.triage("approvals got much faster and they're all yes"))
# What: Print what to do if approvals suddenly speed up and all say yes. Why: may mean approvers are rubber-stamping, or the system is compromised.'''),
    md("""
## Part F · Your design

**✏️ Exercise 2.** Pick your levers and volume, write one sentence for a manager, and save it. `security_design.json`
is what you'd bring to the design review.
"""),
    code('''mine = capstone.Design(messages_per_day=1_500_000)
# What: Your design, at 1.5 million messages a day. Why: plan for next year's volume, not today's.
print(capstone.compare(mine))   # What: Print it compared with the course's design. Why: see the effect of your changes.
path = capstone.save(mine, notes="Keep every layer on; budget about $22.5k a month at 1.5 M messages a day.")
# What: Save it with your recommendation. Why: the next track builds on it.
print("Saved", path)   # What: Print where it was saved. Why: so you can find it.''',
         '''mine = capstone.Design(messages_per_day=1_500_000)      # ✏️ change levers, e.g. canary=False
# What: Your design: change levers here, at 1.5 million messages a day. Why: plan for next year's volume, not today's.
print(capstone.compare(mine))   # What: Print it compared with the course's design. Why: see the effect of your changes.
path = capstone.save(mine, notes="")                         # ✏️ your recommendation, one sentence
# What: Save it with your one-sentence recommendation. Why: the next track builds on it.
print("Saved", path)   # What: Print where it was saved. Why: so you can find it.'''),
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
