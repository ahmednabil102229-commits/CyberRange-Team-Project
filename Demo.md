# CyberRange Project-Wide Security Demonstration

## Goal

This is the Member 6 walkthrough for the complete CyberRange project. It covers all twelve findings, demonstrates the protections in the current application, and connects each result to the historical behavior and evidence in [Report.md](Report.md) and the member finding reports.

## Run the Local Walkthrough

From the repository root, install the listed dependencies and run the demo:

```powershell
python -m pip install -r requirements.txt
python demo/demo_project.py
```

The script uses Flask's local test client, a temporary SQLite database, and a temporary upload folder. It does not contact an external system or use the repository's normal database. Temporary files are removed when the script exits.

To verify the current regression suite before presenting:

```powershell
python -m pytest -q
```

## Presenter Plan — 30 Minutes

| Time | Segment | Findings and presenter focus |
|---:|---|---|
| 2 min | Product and scope | Explain player, team, author, and admin workflows; describe local-only test setup and the goal of showing each historical risk and current control. |
| 5 min | Authentication and search | F1 parameterized login query; F2 parameterized search; F9 safe template rendering. Explain that the harmless `{{7*7}}` input stays literal after remediation. |
| 5 min | Authorization and challenge data | F3 profile cannot change role; F4 team activity checks membership; F5 API field allowlist and unpublished challenge visibility. |
| 3 min | Score integrity | F6 repeated correct submissions create only one solve record, including under concurrent requests as covered by regression tests. |
| 4 min | Files and rendered content | F7 safe file paths, extension allowlist, and upload-size cap; F8 Jinja autoescaping of stored content. |
| 6 min | Browser and abuse protections | F10 CSRF token checks and protected logout; F11 secret/debug/cookie configuration; F12 login, registration, flag, and invite rate limits. |
| 5 min | Evidence and discussion | Run through test results, severity differences noted in the report, rate-limit deployment limitation, and questions from the team. Each team member can explain their assigned findings and evidence. |

## Expected Results

The script prints a `[PASS]` line for every finding. F3 and F9 are included because the current `main` contains their fixes: the demo verifies a player cannot become an administrator and Jinja syntax remains literal. No live or arbitrary code-execution payload is used.

| Finding | What the current-code check demonstrates |
|---|---|
| F1 | SQL injection-shaped login identity is rejected. |
| F2 | Search injection-shaped input does not expand the result set. |
| F3 | A player cannot change their role or access management. |
| F4 | A player cannot read another team's activity. |
| F5 | Private API fields are absent and unpublished challenges are hidden. |
| F6 | Two correct submissions create one solve record. |
| F7 | Traversal-shaped upload names stay inside the upload directory; `.py` is rejected. |
| F8 | Stored markup is rendered as escaped text. |
| F9 | `{{7*7}}` stays literal and is not evaluated. |
| F10 | Tokenless POSTs fail, valid tokens work, and GET logout is blocked. |
| F11 | Debug is off, the known fallback key is absent, and session cookie flags are enabled. |
| F12 | Repeated login, registration, flag, and invite requests receive HTTP 429 with `Retry-After`. |

The demo lowers rate limits in its own test configuration so that throttling is visible quickly. Those short limits are not written into application defaults.

## Safety and Presenter Notes

- Run only the bundled local teaching application.
- Do not expose a Flask debug server to the network.
- Use the saved `app before.py` and finding reports to explain the pre-fix behavior; the script itself exercises current `app.py` and avoids changing vulnerable code during the presentation.
- For F9, use only the harmless arithmetic string `{{7*7}}` when discussing the historical issue.
- Do not describe a finding as fixed unless the current code and its test evidence support the claim. The report identifies the limitations and the severity-rating discrepancy that still needs team agreement.
