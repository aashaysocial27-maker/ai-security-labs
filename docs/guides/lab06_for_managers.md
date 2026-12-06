# Lab 6 · Secrets & trust · a 10-minute guide for managers

**Concepts covered:** 14 Secrets management · 20 API key rotation · 23 MCP server trust
**You need:** the playground link. No key needed.

## Why this matters to you
With two leaks a year, a key nobody notices for a month is usable for **60 exposure-days a year**; with scanning and
automated rotation, **0.03**. Detection matters more than rotation speed.

## 1 · Exposure (4 min) · concepts 14, 20
Open **🔑 6 · Secrets & trust**. Move **Days to detect** and **Minutes to rotate** and click **Check**. Read **Key
ages**: an SMS key unused for 97 days should simply be deleted.

## 2 · Third-party tools (4 min) · concept 23
Read **MCP gateway at start-up**: BillerHub offers 7 tools, only `lookup_biller` loads. Pick version 2.1, or tick
**description changed**: it's blocked until someone reviews it.

## 3 · How many servers (2 min) · concept 23
Move **Third-party MCP servers** from 6 to 20: the chance at least one is bad goes from 11 % to 33 %.

> **Takeaway:** keys live in a vault, leaks are found in minutes, and every third-party tool is pinned and reviewed.

## Questions to take back to your team
1. Where could one of our API keys appear in plain text today?
2. If a key leaked this morning, how long until we'd notice and rotate it?
3. Which third-party tools can our assistant load, and would we notice if one changed?
