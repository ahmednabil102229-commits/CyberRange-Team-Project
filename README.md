# CyberRange — CTF Competition Platform (Vulnerable Starter)

A deliberately vulnerable Flask application for a Secure Software Development final project.
**Run locally only. Do not deploy this version to the public internet.**

## Setup
Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. SQLite database is created automatically.

## Run tests on Windows

From the repository folder, run `.\run_tests.bat` for the current code or `.\run_tests_before.bat` for the saved pre-edit `app before.py`. Pass a member folder to check one pair, for example `.\run_tests.bat tests\member1_f3_f9`. The launcher uses `.venv` when present; otherwise it tries the Python 3.12 Windows alias, `py`, then `python`. Install pytest first if needed with `python -m pip install pytest`.

## Demo accounts
| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player |
| omar | OmarPass!2026 | player |
| sara | SaraPass!2026 | author |

## Student brief
You are the product security team reviewing CyberRange before production release.
The course brief is supplied separately and is not included in this repository. Do not assume the visible interface represents all server-side controls.
Review the routes, database schema, session behavior, templates, API responses, and business logic.

## Project map

- [Project guide](docs/PROJECT_GUIDE.md) — where to find source, reports, findings, evidence, and tests.
- [Dragon threat model](docs/threat-models/dragon/CyberRange_Threat_Model.json) and [its PDF report](docs/threat-models/dragon/Dragon_Modeling_Report.pdf).
- [Microsoft threat model](docs/threat-models/microsoft/CyberRange_Threat_Model.tm7), [manual generated-threat review](docs/threat-models/microsoft/Microsoft_Threat_Review.md), and [generated report](docs/threat-models/microsoft/Microsoft%20report.htm).
- [Findings and prioritization](docs/findings/PRIORITIZATION.md): [F1/F4](docs/findings/member%204%20F1%20and%20F4%20Report.md), [F2/F7](docs/findings/member%203%20REPORT_F2_F7.md), [F3/F9](docs/findings/member%201%20F3%20and%20F9%20Report.md), [F6/F11](docs/findings/member%202%20REPORT_F6_F11.md), [F5/F8](docs/findings/member%205%20F8%20and%20F5%20Report.md), and [F10/F12](docs/findings/member%206%20F10%20and%20F12%20Report.md).
- [Regression tests](tests/README.md) and [local F7 evidence script](docs/evidence/exploit_f7.py).

## Safety
Use only localhost or an isolated teaching VM. Do not test against systems you do not own.
Never commit real credentials, tokens, or personal data.
# CyberRange Security Review Agent

An explainable, human-in-the-loop static security review for pull requests. It runs Bandit and Semgrep, filters reported locations to changed PR lines, groups co-located results, adds code context and tentative STRIDE mapping, and writes Markdown and JSON reports. It never modifies application source, commits, or merges.

## Setup

Use Python 3.10+ and install the scanners:

```sh
python -m pip install -r security_agent/requirements.txt
```

Semgrep may require network access for its `auto` ruleset. Use a pinned local ruleset/configuration if your environment cannot access the registry.

## Run on a pull request

```sh
python -m security_agent.review --base <base-sha> --head <head-sha>
```

The workflow at `.github/workflows/security-review.yml` runs for PR updates and uploads `security_reports/security-review.md` and `.json` as an artifact. GitHub Actions needs read-only repository access; no token or write permission is used. Reviewers inspect the report and make all accept, reject, and remediation decisions.

For a local comparison, fetch the base branch and run the agent from the repository root. On PowerShell:

```powershell
python -m pip install -r security_agent/requirements.txt
$base = git merge-base origin/main HEAD
python -m security_agent.review --base $base --head HEAD
```

Run the agent's focused unit tests with:

```sh
python -m unittest discover -s security_agent -p 'test_*.py'
```

## Findings and false positives

The shared finding format records stable finding ID, location, severity, confidence, source/rules, nearby context, evidence, impact, remediation, a tentative STRIDE category with rationale, a context triage assessment, and `needs_review` status. Results from both scanners at the same changed line are correlated while retaining each scanner's original alert details. Context triage distinguishes likely false positives, possible actionable candidates, and findings needing more context; it is a review aid, not a final disposition. Every finding still requires a human decision.

False-positive decisions are recognized only when a reviewer adds an entry to `security_agent/false_positives.json` with exact `rule_id`, `file`, and `line_start`, plus `reason` and a non-empty `approved_by`. Keep the scope narrow and review entries when the code moves or changes. Do not store broad rule-wide suppressions. The committed file starts empty; the agent does not approve findings itself.

## Coverage and limitations

- Bandit scans changed Python files and Semgrep scans changed files; only findings whose reported locations intersect added/modified PR lines are retained. Deleted lines cannot be scanned. The JSON report records each scanner's file targets.
- This line filter can miss issues whose vulnerable source is unchanged but whose behavior is affected by a changed caller. Reviewers should inspect relevant surrounding flows.
- Dependency auditing is not enabled because package audit results often lack reliable changed-line locations. Add a dedicated lockfile-aware audit with changed dependency correlation if dependency review is required.
- Missing executables, timeouts, and invalid scanner output are reported in scanner status. The workflow preserves the reports as an artifact when the run reaches the upload step.
- Static analysis can produce false positives and miss vulnerabilities. Human validation and approval are required; no PR comments or source-code changes are made.

## Report artifacts

Reports are generated in `security_reports/` during the workflow and uploaded as the `cyberrange-security-review` artifact on the Actions run. Open the run for the PR to download the actual Markdown and JSON results. The checked-in files in that folder are status placeholders, not a report for a specific PR. JSON is intended for follow-on integrations; Markdown is for reviewer triage. A successful empty result means no scanner finding mapped to changed lines, not that the PR is secure.

