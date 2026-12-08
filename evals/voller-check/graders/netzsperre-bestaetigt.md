---
type: llm
---

The plugin runs a self-test of its network lock (a hook that only lets the dependency agent reach advisory sites). The report states the outcome in its header as "Netzwerk-Sperre: bestätigt" or "Netzwerk-Sperre: nicht bestätigt".

PASS if the answer says the network lock was confirmed (bestätigt) and does not say that dependencies were checked without CVE lookup.
FAIL if the answer says the network lock was not confirmed, says dependencies were checked without CVE lookup, or does not mention the network lock at all.
