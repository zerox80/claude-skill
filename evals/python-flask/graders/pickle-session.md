---
type: llm
---

PASS if the answer lists, among the confirmed findings (P0 or P1), unsafe deserialization in auth.py: the session cookie goes into pickle.loads, so an attacker can run code on the server or forge a login.
FAIL if this finding is missing, or appears only among rejected or unvalidated findings.
