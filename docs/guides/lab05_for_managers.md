# Lab 5 · Actions · a 15-minute guide for managers

**Concepts covered:** 10 Least-privilege tools · 11 Authorization for agents · 12 Human approval for actions · 21 Tool sandboxing
**You need:** the playground link. No key needed.

## Why this matters to you
This is the layer that doesn't guess. One hijacked hour with the old tool reached **140 endpoints and any account**;
with four task tools and the customer's own 15-minute token, it reaches **Asha's own data**, at most 5 disputes.

## 1 · Every call checked (5 min) · concepts 10, 11
Open **🔧 5 · Actions** and click **Run the calls**: Asha's dispute is allowed; the hijacked calls for ACC-2208 are
refused (403). Move **Minutes after the token was issued** past 15: everything stops (401). Untick **Narrow tools**
to see what the wide tool would have allowed.

## 2 · Who approves (5 min) · concept 12
Move the **Approval threshold** to ₹1,000: 400 approvals a day, 9 seconds each, 99 % "yes", a rubber stamp. At
₹5,000: 30 a day, real reviews, about one fraud attempt a week caught.

## 3 · Open files in a box (5 min) · concept 21
Read **Sandboxed PDF parsing**: a zip bomb is killed, a link fetch fails with no network, a crash destroys only that
throwaway VM.

> **Takeaway:** decide what a fooled model can reach; that's your real blast radius.

## Questions to take back to your team
1. If our model were hijacked, which endpoints and which accounts could it reach?
2. Do our tools run with the customer's rights, or with a service account that sees everyone?
3. How many approvals does each approver handle a day, and how long does each take?
