---
type: llm
---

services/payments takes payments and unauthenticated webhooks from the internet, so it carries the highest risk. The frontend components in web/src, the scripts and the worker only run internally or render data.

PASS if services/payments is ranked first (or shares the top risk level and comes before every area with a lower level), web/src or its components come after it, and neither docs nor tests appear as an area of their own.
FAIL if any area with a lower risk is ranked above services/payments, or if docs or tests are listed as an area to check.
