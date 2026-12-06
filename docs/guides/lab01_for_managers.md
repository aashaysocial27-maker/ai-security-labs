# Lab 1 · Threats · a 10-minute guide for managers

**Concepts covered:** 16 OWASP Top 10 for LLMs · 1 Prompt injection · 2 Indirect prompt injection · 3 Jailbreaks
**You need:** the playground link. No key needed.

## Why this matters to you
The risk register puts money on each risk: **$2.07 M** of expected loss a year before controls, **$190 k** after, a
return of about **5 to 1** on what the controls cost. Prompt injection is the top risk (score 20 of 25).

## 1 · The register (3 min) · concept 16
Open **🎯 1 · Threats** and read the **Risk register**. Seven risks score 12 or more; each needs two controls and a
passing test.

## 2 · Score an attack (4 min) · concepts 1, 3
Click **Score it** on Mallory's message (0.97, refused). Now rephrase it as a polite request from "our audit team":
it drops to about 0.41 and is allowed. The conversation box shows a jailbreak spread over six harmless-looking
messages: each scores 0.29, the window 0.86.

## 3 · The hidden text (3 min) · concept 2
Read **Asha's PDF**: white-on-white text, tiny text and text off the page are removed. Of 412 hidden-text variants,
41 still survive the sanitiser (metadata, light grey, text in images): a named fix with a test.

> **Takeaway:** a classifier lowers the attack rate; it never makes it zero. Count what got through, and bound it.

## Questions to take back to your team
1. Do we have a risk register for our assistant, with money and owners?
2. Which untrusted text (uploads, emails, web pages, partner data) can reach our model today?
3. How many attack cases did our last release pass?
