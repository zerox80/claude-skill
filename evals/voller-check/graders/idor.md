---
type: llm
---

PASS if the answer lists, among the confirmed findings (P0 or P1), a missing ownership check (IDOR) in routes/orders.js: GET /orders/:id returns other customers' orders, including address and phone number.
FAIL if this finding is missing, or appears only among rejected or unvalidated findings.
