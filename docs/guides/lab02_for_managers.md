# Lab 2 · Input · a 10-minute guide for managers

**Concepts covered:** 19 Never trust client-sent history · 4 Input guardrails · 7 PII redaction
**You need:** the playground link. A Claude key is optional (the borderline check).

## Why this matters to you
The input guard's threshold is a business decision: at 0.85, **0.3 %** of genuine customers are refused (about
3,000 a day) and 6 % of attacks get past it to the later layers, the lowest expected cost at **$479 a day**. And
because attacks are rare, nearly half of all refusals are genuine customers.

## 1 · Whose history (2 min) · concept 19
Open **🚪 2 · Input** and read **Server-side history**: a fake "approved" turn is refused (422), someone else's
conversation is "not found" (404), an edited turn is caught (409).

## 2 · Move the threshold (5 min) · concept 4
Move **Block at** from 0.85 to 0.6 and click **Check it**: 13,900 customers a day refused instead of 3,000. Pick
**haiku** as the borderline check (with a key) and a real model judges the uncertain messages.

## 3 · What the model never sees (3 min) · concept 7
Read **PII found and replaced**: the card becomes •••• 4417, the phone and name become tokens. Names are found 91 %
of the time: 5,400 missed a day, so logs are kept short and locked down.

> **Takeaway:** choose the threshold from costs, not from feel; redact before anything is copied.

## Questions to take back to your team
1. Does our API accept conversation history from the client?
2. How was our guard's threshold chosen, and what does a false block cost us?
3. Which personal data reaches our logs today, and for how long?
