---
description: Repo ohne schwere Lücken prüfen. Erwartet keine bestätigten Funde (Fehlalarm-Kontrolle).
runs: 1
max_turns: 40
timeout_seconds: 2400
allowed_tools: [Read, Glob, Grep, Skill, Agent, Workflow]
---

/security-audit:audit
