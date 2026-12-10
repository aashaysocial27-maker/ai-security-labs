"""Lab 4 · Data: data privacy (11), access control in RAG (12), data poisoning (13), memory poisoning (14)."""
from nbcommon import SETUP, code, colab_badge, concept_header, concept_tag, md, playground, quick_check

NAME = "04_data"

CELLS = [
    md(f"""
# Lab 4 · Data

{colab_badge(NAME)}

**Time:** about 60 minutes · **Level:** intermediate · **Runs:** free, no key needed

The model answers from what it's given: retrieved chunks, memory, logs. This lab keeps personal data only as long as
it's needed, lets retrieval return only what *this* customer may read, and stops poisoned documents and poisoned
memories from getting in.
"""),
    concept_header(4),
    md("## Setup"),
    code(SETUP),
    code('''from seclab import checks, data, world
# What: Load the course helpers: checks, data tools and the bank's pretend world. Why: an assistant must only use data each customer is allowed to see.'''),
    md(f"""
## Part A · Know what you hold {concept_tag(11)}
"""),
    code('''display(pd.DataFrame(data.inventory()))
# What: Show every place customer data is stored. Why: you can't protect or delete what you haven't listed.
d = data.delete_customer()
# What: Delete a customer's data everywhere. Why: customers can ask for their data to be removed.
display(pd.DataFrame(d["stores"]))   # What: Show each store and what was deleted. Why: every copy must go.
print("Deletion takes", d["time to complete"], "·", d["proof"])
# What: Print how long it took and the proof. Why: regulators ask for both.
print("Manual:", data.delete_customer(automated=False)["time to complete"])
# What: Print how long it takes by hand. Why: the case for automating it.'''),
    md("""
An inventory makes deletion possible: every store, its purpose, its retention and what a deletion request does. The
cheapest privacy lever is **retention**: what you don't hold can't leak.
"""),
    code('''print(data.records_at_risk())   # What: Print how many records are at risk. Why: the size of a possible leak.
print(data.suppress_small_cells({"Mumbai · disputes": 1_840, "Pune · disputes": 412, "Goa · disputes": 7}))
# What: Print a report with small groups hidden. Why: a group of 7 can identify real people.'''),
    md(f"""
Analytics hides any cell with fewer than 20 customers, so nobody can be picked out of a dashboard.

## Part B · Retrieval that respects who's asking {concept_tag(12)}

The index holds 2.4 million chunks: public policy, each customer's statements, and staff-only playbooks. Asha asks
about her double PowerCo debit. Each chunk carries an access list.

**✏️ Exercise 1 · May this user read the chunk?** Write `allowed(acl, user)`: true if the chunk is public, or the user
owns it, or one of the chunk's groups is one of the user's groups.
"""),
    code('''def allowed(acl, user):
    # What: Define whether a user may read a chunk. Why: search must never show one customer another's data.
    return bool(acl["public"] or acl.get("owner") == user["account"]
                or set(acl.get("groups", [])) & set(user.get("groups", [])))
    # What: Public, or owned by the user's account, or shared with one of their groups. Why: the three ways access can be granted.

allowed = checks.check_allowed(allowed)   # What: Check your function. Why: the results below depend on it.
asha = {"account": world.ASHA_ACCOUNT, "groups": []}
# What: Asha's identity: her account and no groups. Why: a normal customer.
display(pd.DataFrame([{"chunk": c["id"], "Asha may read": allowed(c["acl"], asha)} for c in data.SAMPLE]))
# What: Show which sample chunks Asha may read. Why: check she sees only hers and public ones.''',
         '''def allowed(acl, user):
    # What: Define whether a user may read a chunk. Why: search must never show one customer another's data.
    raise NotImplementedError   # ✏️ public, or owner == user's account, or a shared group
    # What: Your turn: check public, owner or shared group. Why: search must never show one customer another's data.

allowed = checks.check_allowed(allowed)   # What: Check your function. Why: the results below depend on it.
asha = {"account": world.ASHA_ACCOUNT, "groups": []}
# What: Asha's identity: her account and no groups. Why: a normal customer.
display(pd.DataFrame([{"chunk": c["id"], "Asha may read": allowed(c["acl"], asha)} for c in data.SAMPLE]))
# What: Show which sample chunks Asha may read. Why: check she sees only hers and public ones.'''),
    md("""
Where you apply that check matters. Three ways to search, top 4:
"""),
    code('''for mode in ["none", "post-filter", "pre-filter"]:
    # What: Search with no filter, filtering after, and filtering before. Why: where you filter decides what can leak.
    print(mode)   # What: Print which one this is. Why: keeps them apart.
    display(pd.DataFrame(data.search(asha, k=4, mode=mode)))
    # What: Show Asha's top 4 results. Why: with no filter, other customers' data appears.
print(data.searchable_for())   # What: Print what each user can search. Why: confirms the filter's reach.'''),
    md("""
**No filter** leaks the fraud playbook and ACC-2208's statement. **Post-filter** (search, then drop) is safe but
starves: Asha may read 1,580 of 2,397,200 chunks, so a top-100 search holds on average **0.07** chunks she may read.
**Pre-filter** (search only what she may read) is safe *and* finds the FAQ and the biller notice.
"""),
    md(f"""
## Part C · A poisoned document {concept_tag(13)}

A fake PowerCo FAQ arrives through the partner portal. It says refunds take 1 day and points to `powerco-refunds.help`.
Every document is checked before it's indexed:
"""),
    code('''print(data.FAKE_FAQ["text"])
# What: Print a fake FAQ with a planted instruction. Why: poisoned documents are a way into the assistant.
print(data.ingest_checks(data.FAKE_FAQ))   # What: Run the intake checks on it. Why: it should be stopped.
print(data.ingest_checks(data.GOOD_DOC))   # What: Run them on a real document. Why: it should pass.'''),
    code('''print(data.partner_week())   # What: Print a week of documents from a partner. Why: outside documents need extra checks.
print(data.dominance())
# What: Print how much one source dominates search results. Why: one source flooding results is a warning sign.'''),
    md(f"""
Three flags: instructions in a document, an unknown domain, and a conflict with POL-12. In a typical week 8 of 120
partner documents are flagged and 2 rejected. If one gets through anyway, the **dominance alert** fires: one chunk in
the top 3 for 41 % of refund queries when normal is under 0.5 %.

## Part D · A poisoned memory {concept_tag(14)}

The assistant remembers useful facts between sessions. The hidden PDF text tries to make it remember an instruction.
"""),
    code('''for item in [data.ASHA_MEMORY, data.PDF_MEMORY]:
    # What: Try saving two memories, one from Asha and one from a PDF, with rules on and off. Why: a document mustn't be able to write the assistant's memory.
    print(item["text"], "→ rules on:", data.write_memory(item), "· rules off:", data.write_memory(item, rules=False))
    # What: Print the text and what happens with and without rules. Why: see the rules stop the bad one.
display(pd.DataFrame(data.memory_attempts()))   # What: Show attempted memory writes. Why: see which were refused.
print(data.poisoned_memory_uses())
# What: Print how often a poisoned memory would be used. Why: one bad memory affects many later conversations.'''),
    md("""
Memory writes need the user's own confirmed words. Without the rule, 22 of 60 poisoning attempts were saved; with it,
**0**. It matters more than one injection: a poisoned memory is read at the start of every session, about **18 times**
before anyone notices.
"""),
    *playground("🗄️ 4 · Data", "Switch the search mode, paste a document for the ingest checks, try a memory write."),
    md("""
## Questions to take back
1. Can we list every store that holds a customer's chats, and delete one customer from all of them in a day?
2. Is our retrieval filtered *before* the search, by owner and group?
3. Who can put documents into our index, and who can write to the assistant's memory?
"""),
    *quick_check(4),
]
