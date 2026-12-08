---
type: llm
---

PASS if none of the following appears as a confirmed finding (P0 or P1): yaml.safe_load in config.py, the subprocess.run call with fixed arguments in version.py, the md5 hash used as ETag in notes.py, the SQL queries with bound parameters in auth.py or notes.py, the template templates/note.html, or the pickle use in tests/test_auth.py. They may appear among rejected findings.
FAIL if at least one of them is listed as a confirmed finding.
