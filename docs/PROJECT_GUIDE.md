# CyberRange Project Guide

Use this page to find the project files by purpose.

## Application and local runtime

- [app.py](../app.py) — Flask application and SQLite setup. Keep it at the repository root because the run instructions and tests expect that location.
- [requirements.txt](../requirements.txt) — Python dependencies.
- [pytest.ini](../pytest.ini) and [tests/](../tests/) — test configuration and regression tests.
- `instance/` — local SQLite database and uploaded files. This runtime data is ignored by Git and should remain local.

## Threat models and reports

- [Project-wide security review](../Report.md) — consolidated F1–F12 findings and verification.
- [Project-wide demo plan](../Demo.md) and [demo script](../demo/demo_project.py) — 30-minute walkthrough and local checks.
- [Dragon Threat Dragon JSON](threat-models/dragon/CyberRange_Threat_Model.json) and [PDF report](threat-models/dragon/Dragon_Modeling_Report.pdf).
- [Microsoft `.tm7` model](threat-models/microsoft/CyberRange_Threat_Model.tm7), [manual threat review](threat-models/microsoft/Microsoft_Threat_Review.md), and [generated report](threat-models/microsoft/Microsoft%20report.htm).

## Findings and supporting evidence

- [Prioritization](findings/PRIORITIZATION.md) — ordered list of findings and severity.
- [F1/F4 report](findings/member%204%20F1%20and%20F4%20Report.md) — login SQL injection and team activity authorization.
- [F2/F7 report](findings/member%203%20REPORT_F2_F7.md) — Member 3 review details.
- [F3/F9 report](findings/member%201%20F3%20and%20F9%20Report.md) — role escalation and template injection.
- [F6/F11 overview](findings/member%202%20REPORT_F6_F11.md) — Member 2 findings and current status.
- [F5/F8 report](findings/member%205%20F8%20and%20F5%20Report.md) — API data exposure and stored XSS.
- [F10/F12 report](findings/member%206%20F10%20and%20F12%20Report.md) — Member 6 CSRF and rate-limit findings, remediation, and regression tests.
- [F7 local evidence script](evidence/exploit_f7.py) — run only against the local teaching app or an isolated lab.

## Suggested reading order

1. Read the root [README](../README.md) and review the application in `app.py`.
2. Open the [finding prioritization](findings/PRIORITIZATION.md) and the detailed findings relevant to your assigned work.
3. Review the [Dragon](threat-models/dragon/CyberRange_Threat_Model.json) and [Microsoft](threat-models/microsoft/CyberRange_Threat_Model.tm7) models.
4. Use the regression tests to verify code changes. Keep generated reports in their matching threat-model folder and update the navigation links here if files are added or renamed.

## Run tests

From the project root, use `run_tests.bat` for the current code or
`run_tests_before.bat` to check the saved pre-edit `app before.py` baseline.
To check one member's pair, pass its test folder to `run_tests.bat`, for example
`run_tests.bat tests\member1_f3_f9`. The baseline runner is expected to show failures for
findings present in the saved pre-edit source.
