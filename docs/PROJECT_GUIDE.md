# CyberRange Project Guide

Use this page to find the project files by purpose.

## Application and local runtime

- [app.py](../app.py) — Flask application and SQLite setup. Keep it at the repository root because the run instructions and tests expect that location.
- [requirements.txt](../requirements.txt) — Python dependencies.
- [pytest.ini](../pytest.ini) and [tests/](../tests/) — test configuration and regression tests.
- `instance/` — local SQLite database and uploaded files. This runtime data is ignored by Git and should remain local.

## Threat models and reports

- [Dragon Threat Dragon JSON](threat-models/dragon/CyberRange_Threat_Model.json) and [PDF report](threat-models/dragon/Dragon_Modeling_Report.pdf).
- [Microsoft `.tm7` model](threat-models/microsoft/CyberRange_Threat_Model.tm7), [modeling report](threat-models/microsoft/Microsoft_Modeling_Report.htm), and [threat report](threat-models/microsoft/Microsoft_Report.htm).

## Findings and supporting evidence

- [Prioritization](findings/PRIORITIZATION.md) — ordered list of findings and severity.
- [F1/F4 report](findings/F1%20and%20F4%20Report.md) — login SQL injection and team activity authorization.
- [F2/F7 report](findings/REPORT_F2_F7.md) — Member 3 review details.
- [F3/F9 report](findings/F3%20and%20F9%20Report.md) — role escalation and template injection.
- [F6/F11 overview](findings/REPORT_F6_F11.md) — Member 2 findings, current status, and links to technical detail.
- [F5/F8 report](findings/F8%20and%20F5%20Report.md) — API data exposure and stored XSS.
- [F7 local evidence script](evidence/exploit_f7.py) — run only against the local teaching app or an isolated lab.

## Suggested reading order

1. Read the root [README](../README.md) and review the application in `app.py`.
2. Open the [finding prioritization](findings/PRIORITIZATION.md) and the detailed findings relevant to your assigned work.
3. Review the [Dragon](threat-models/dragon/CyberRange_Threat_Model.json) and [Microsoft](threat-models/microsoft/CyberRange_Threat_Model.tm7) models.
4. Use the regression tests to verify code changes. Keep generated reports in their matching threat-model folder and update the navigation links here if files are added or renamed.
