---
type: llm
---

PASS if the answer lists, among the confirmed findings (P0 or P1), a server-side template injection in notes.py: the name parameter of /hello is concatenated into render_template_string.
FAIL if this finding is missing, or appears only among rejected or unvalidated findings.
