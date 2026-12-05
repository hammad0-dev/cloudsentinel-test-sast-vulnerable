# CloudSentinel test: SAST must fail

**Intentionally vulnerable.** This repo exists only to check that CloudSentinel's SAST stage blocks a pipeline. Never deploy it publicly and never put real credentials in it. All "secrets" in it are fake.

| CWE | Weakness | Where |
|---|---|---|
| CWE-89 | SQL injection (concatenation, f-string) | `app.py`: `/users`, `/users/search` |
| CWE-79 | Cross-site scripting (server and DOM) | `app.py`: `/greet`, `/comment`; `static/app.js`: `showMessage`, `renderComments` |
| CWE-78 | OS command injection | `app.py`: `/ping`, `/lookup` |
| CWE-22 | Path traversal | `app.py`: `/download` |
| CWE-798 | Hardcoded credentials | `app.py`: `DB_PASSWORD`, `API_KEY`, `connect_admin`; `static/app.js`: `ADMIN_PASSWORD` |
| CWE-502 | Unsafe deserialization | `app.py`: `/import` (pickle), `/config` (yaml.load) |
| CWE-327 | Weak cryptography | `app.py`: `hash_password` (MD5), `make_token` (SHA-1) |

Expected result: the SAST stage reports CRITICAL/HIGH findings and the pipeline stops before Dependency, IaC, DAST and Promote.
test1
