---
description: Nur die Änderungen gegenüber main prüfen. Neue Lücke und gelöschte Besitzprüfung finden, alte Lücke außerhalb des Diffs nicht melden.
runs: 1
max_turns: 40
timeout_seconds: 2400
allowed_tools: [Read, Glob, Grep, Skill, Agent, Workflow, Bash]
---

/security-audit:audit --diff main
