# Vulnerable fixture project

Intentional security flaws for the scanner's smoke test
(`backend/scripts/smoke_scan.py`). **DO NOT** import / extend / use
this project for anything else.

Coverage matrix:

| Vulnerability                                          | CWE     | Expected to hit |
|---|---|---|
| Hard-coded AWS access key + secret in source           | CWE-798 | Trufflehog, possibly Semgrep |
| SQL injection via string concatenation                 | CWE-89  | Semgrep `jdbc-sqli` |
| Command injection via `Runtime.exec` with user input   | CWE-78  | Semgrep `command-injection` |
| Log4j 2.14.0 — Log4Shell                                | CWE-502 | Trivy (CVE-2021-44228), OWASP Dependency-Check |
| jackson-databind 2.9.10 — DoS                          | CWE-770 | Trivy, OWASP Dependency-Check |

The smoke test asserts that ≥3 distinct engines produce findings
against this fixture and that cross-engine corroboration creates
at least one finding_groups row.
