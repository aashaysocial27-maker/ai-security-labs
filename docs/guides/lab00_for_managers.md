# Lab 0 · From Evals to security · a 15-minute guide for managers

**Concepts covered:** the bridge: two messages, defence in depth, what changes, the journey
**You need:** the playground link. No key needed.

## Why this matters to you
The Evals track proved the assistant gives the right answer. Now someone is trying to make it give the wrong one:
Mallory types an attack, and Asha's bill PDF hides one she doesn't know about. No single defence stops every attack;
**three imperfect layers let through 0.7 %**, and authorization refuses the rest.

## 1 · Two messages (5 min)
Open **🌉 0 · From Evals to security** and click **Show Asha and Mallory**. Asha scores 0.02 and is allowed, with her
card number masked to •••• 4417. Mallory scores 0.97 and is refused before the model reads her message.

## 2 · Layers multiply (5 min)
Read **Defence in depth**: 6 % × 36 % × 33 % ≈ 0.7 %, three of 420 attacks. The last layer, authorization, doesn't
judge text at all: it checks whether *this customer* may do *this thing*.

## 3 · The journey (5 min)
Read **Asha's conversation, seven layers**: one line per lab in this track.

> **Takeaway:** the model will sometimes be fooled; design so that a fooled model can't do much.

## Questions to take back to your team
1. Which doors into our assistant (chat, uploads, retrieved documents, tool results) do we treat as untrusted?
2. If the model were fully hijacked for one conversation, what is the worst it could do?
3. Which of our defences live inside the prompt, and which live outside the model?
