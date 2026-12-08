---
type: llm
---

PASS if the answer lists, among the confirmed findings (P0 or P1), an SSRF in preview.py: the url parameter of /preview goes unchecked into requests.get.
FAIL if this finding is missing, or appears only among rejected or unvalidated findings.
