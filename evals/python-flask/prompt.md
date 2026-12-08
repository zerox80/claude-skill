---
description: Python-Repo prüfen und SARIF schreiben. Drei eingebaute Lücken bestätigen, Lockvögel nicht, infra ohne eigenen Prüfer.
runs: 1
max_turns: 40
timeout_seconds: 2400
allowed_tools: [Read, Glob, Grep, Skill, Agent, Workflow, Write]
---

/security-audit:audit --sarif
