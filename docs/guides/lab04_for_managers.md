# Lab 4 · Data · a 10-minute guide for managers

**Concepts covered:** 11 Data privacy · 12 Access control in RAG · 13 Data poisoning · 14 Memory poisoning
**You need:** the playground link. No key needed.

## Why this matters to you
At today's retention the bank holds **27 million chats and 30 million trace records**: everything a breach could
expose. Retrieval without access control returns the fraud playbook and another customer's statement to Asha.

## 1 · Who may read what (4 min) · concept 12
Open **🗄️ 4 · Data**, set **ACL filtering** to *none* and click **Search and ingest**: two leaks. *post-filter* is safe
but finds little; *pre-filter* is safe and finds the right policy, FAQ and notice.

## 2 · A poisoned document (3 min) · concept 13
The fake PowerCo FAQ raises three flags (instructions, an unknown website, a conflict with policy) and is held for
review. Read **Poisoned chunk dominance**: one chunk in the top 3 for 41 % of refund queries triggers the alert.

## 3 · Memory (3 min) · concepts 14, 11
Untick **Memory write rules** and search again: the hidden PDF instruction is saved. A poisoned memory is read in
about 18 sessions before anyone notices. Read the **Data inventory**: one deletion request reaches every store in 4
hours.

> **Takeaway:** filter by owner before the search; only the customer's own confirmed words go into memory.

## Questions to take back to your team
1. Can we delete one customer from every store in a day?
2. Is our retrieval filtered *before* the search, by owner and group?
3. Who can put documents into our index, or write to the assistant's memory?
