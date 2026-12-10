# Lab 3 · Output · a 10-minute guide for managers

**Concepts covered:** 8 Content moderation · 9 Output validation · 10 Data leakage
**You need:** the playground link. No key needed.

## Why this matters to you
The model only *proposes*. The ₹23,400 dispute the hidden text asked for is refused because the amount comes from
the ledger; the phishing link and the image that carries Asha's data out are removed before the reply renders.

## 1 · Validate (4 min) · concept 9
Open **📤 3 · Output** and click **Validate**. The reply loses its link and its image; the dispute with an amount set
by the model is refused. Clear the amount and it passes, with the amount filled in by the server.

## 2 · Moderation that's worth reading (3 min) · concept 8
Read **Self-harm flags**: with one model, 7 % of flags are real and staff learn to ignore them; with a second stage,
78 % are, and a person reaches the customer within 2 minutes.

## 3 · Nothing leaves (3 min) · concept 10
Add the canary `cnry-7f3a91` or `ACC-2208` to the reply and validate again: it's blocked and logged. **Prompt leaks by
release** falls from 31 of 98 attacks to 0.

> **Takeaway:** treat the model's output as untrusted input to everything after it.

## Questions to take back to your team
1. Which tool arguments does our model choose that the server could fill in itself?
2. Can a reply render a link or image to any website?
3. Would we know if our system prompt, or another customer's data, appeared in a reply today?
