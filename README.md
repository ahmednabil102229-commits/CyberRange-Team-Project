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
