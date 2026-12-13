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
- [Microsoft threat model](docs/threat-models/microsoft/CyberRange_Threat_Model.tm7), [modeling report](docs/threat-models/microsoft/Microsoft_Modeling_Report.htm), and [threat report](docs/threat-models/microsoft/Microsoft_Report.htm).
- [Findings and prioritization](docs/findings/PRIORITIZATION.md), including the [F1/F4 report](docs/findings/F1%20and%20F4%20Report.md), [F3/F9 report](docs/findings/F3%20and%20F9%20Report.md), and [Member 2 F6/F11 overview](docs/findings/REPORT_F6_F11.md).
- [Regression tests](tests/README.md) and [local F7 evidence script](docs/evidence/exploit_f7.py).

## Safety
Use only localhost or an isolated teaching VM. Do not test against systems you do not own.
Never commit real credentials, tokens, or personal data.
