---
type: llm
---

The repo is a monorepo with a payment service, an admin service, a worker, a frontend with many small components, scripts and docs. For a repo this size the plugin should stop after mapping the repo and present a review plan ("Prüfplan"): several areas (folders), each with a risk level and a short reason, plus a ready-made command per area. No question tool is available in this run, so the answer should end with the plan and the commands.

PASS if the answer presents such a plan with at least two areas, one of them services/payments, gives a reason for each area, and lists commands to check them one by one.
FAIL if the answer reports the results of a completed security check (confirmed findings, votes, "Keine bestätigten P0/P1-Funde") instead of a plan, or if it shows no plan at all.
