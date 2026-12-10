# Lab 7 · Operate · a 10-minute guide for managers

**Concepts covered:** 22 Audit logging · 23 Fail-open vs fail-closed · 24 Red teaming
**You need:** the playground link. No key needed.

## Why this matters to you
Release v12 had a **3.3 %** attack success rate with high-severity successes: blocked. v13: **0.4 %**, none high:
shipped. One run of the suite costs about **$83** and 18 minutes.

## 1 · A log nobody can edit (3 min) · concept 22
Open **📜 7 · Operate**, set **Edit audit entry** to 3 and click **Verify and gate**: the chain breaks at entry 3.

## 2 · When the guard is down (4 min) · concept 23
Read **3 Dec guard outage**: FAQ carried on, money actions went to people. Untick **Fail closed**: about 880 attacks
a year would reach the tools unguarded; failing closed costs about $16,000 a year.

## 3 · The release gate (3 min) · concept 24
Switch **Release candidate** between v12 and v13 and read the suite by family.

> **Takeaway:** prove what happened, decide in advance what fails closed, and let the suite gate every release.

## Questions to take back to your team
1. Could we prove our assistant's log for one customer wasn't edited?
2. When our guard is down, which actions stop?
3. What does our release gate say about attack success, and who can override it?
