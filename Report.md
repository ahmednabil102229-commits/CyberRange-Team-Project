# CyberRange Security Review Report

## Executive Summary

CyberRange is a Flask-based capture-the-flag platform. The team reviewed its login and search queries, profile and team authorization, challenge APIs, scoring, file handling, rendered content, session configuration, cross-site request protections, and request throttling.

The consolidated review records twelve findings (F1–F12). In the current `main` snapshot, the reviewed protections are implemented and the project-wide regression suite passes. The historical vulnerable behavior and its impact are documented below and in each member's finding report. This report does not claim that the current controls remove every deployment risk; the limitations are recorded under the affected findings.

| ID | Finding | Severity in shared prioritization | Current status | STRIDE |
|---|---|---:|---|---|
| F1 | SQL injection in login | Critical | Fixed and regression-tested | Spoofing, Elevation of Privilege |
| F2 | SQL injection in search | High | Fixed and regression-tested | Tampering, Information Disclosure |
| F3 | Self-service role escalation | Critical | Fixed and regression-tested | Elevation of Privilege |
| F4 | IDOR in team activity API | High | Fixed and regression-tested | Information Disclosure |
| F5 | Challenge API data exposure | High | Fixed and regression-tested | Information Disclosure |
| F6 | Duplicate solve race condition | High | Fixed and regression-tested | Tampering |
| F7 | Path traversal and unrestricted upload | Critical | Fixed and regression-tested | Tampering, Information Disclosure, Elevation of Privilege |
| F8 | Stored cross-site scripting | High | Fixed and regression-tested | Tampering, Information Disclosure |
| F9 | Server-side template injection in search | Critical | Fixed and regression-tested | Elevation of Privilege, Information Disclosure |
| F10 | Missing CSRF protection | Medium | Fixed and regression-tested | Spoofing, Tampering |
| F11 | Insecure application configuration | Critical | Fixed and regression-tested | Information Disclosure, Elevation of Privilege |
| F12 | Missing rate limits on sensitive actions | Medium | Fixed and regression-tested | Denial of Service, Spoofing |

The shared prioritization table rates F5 and F8 High, while Member 5's detailed report rates both Medium. This report retains the shared table's ratings for consistency and flags the discrepancy for the team to resolve against the course severity rubric.

## Scope and Method

- **Application:** the bundled CyberRange Flask application, including the saved pre-remediation source `app before.py` and current `app.py`.
- **Review:** source inspection, review of member evidence and regression checks, full regression-suite execution, and a scripted demonstration of all twelve current protections.
- **Dynamic testing boundary:** Flask test clients, a temporary SQLite database, and a temporary upload folder. The demo makes no network requests to external hosts and does not use the repository's normal database.
- **Verification result:** `python -m pytest -q` completed with **45 passed in 42.62 seconds**. `python demo/demo_project.py` completed all twelve checks successfully.
- **Current snapshot:** repository `main` at commit `95045bd` (`Finalize security findings, threat models, and tests`) when this report was prepared.

## Findings

### F1 — SQL Injection in Login

- **Affected component:** `POST /login`, `login()` in `app.py`.
- **Attacker and preconditions:** unauthenticated visitor; submits a crafted username or email value.
- **Assets and impact:** accounts, roles, and the user database; the prior query could be altered to authenticate as an injected account.
- **STRIDE / severity:** Spoofing and Elevation of Privilege / Critical.
- **Before:** login identity was interpolated into SQL query text, allowing SQL syntax to affect the query.
- **Expected:** identity values are treated only as data and invalid credentials are rejected.
- **Fix and current evidence:** parameterized username/email comparisons; the demo rejects an injection identity with HTTP 200 and an invalid-credentials response.
- **Regression test:** `tests/member4_f1_f4/test_member4.py`.

### F2 — SQL Injection in Search

- **Affected component:** authenticated `GET /search?q=...`, `search()` in `app.py`.
- **Attacker and preconditions:** authenticated player submits a crafted search string.
- **Assets and impact:** challenge, user, and flag-related database data; the former query could return records beyond the intended search results.
- **STRIDE / severity:** Tampering and Information Disclosure / High.
- **Before:** the query string was assembled with untrusted `q` content.
- **Expected:** search input is bound as a SQL parameter and a no-match payload returns no challenge rows.
- **Fix and current evidence:** parameterized `LIKE` terms; the demo confirms an injection-shaped no-match query returns no challenge rows.
- **Regression test:** `tests/member3_f2_f7/test_f2_search.py`.

### F3 — Self-Service Role Escalation

- **Affected component:** `POST /profile`, `profile()` in `app.py`.
- **Attacker and preconditions:** authenticated player submits a profile update with a privileged `role` value.
- **Assets and impact:** user roles, administrator routes, and challenge/announcement management; a player could previously promote themselves.
- **STRIDE / severity:** Elevation of Privilege / Critical.
- **Before:** the profile handler accepted a client-provided role and wrote it to the user's database row.
- **Expected:** self-service profile updates can change only permitted fields; a player remains blocked from management routes.
- **Fix and current evidence:** role is no longer accepted by the self-service handler or form; the demo submits `role=admin` and confirms `/manage` returns HTTP 403.
- **Regression test:** `tests/member1_f3_f9/test_f3_f9.py`.

### F4 — IDOR in Team Activity API

- **Affected component:** authenticated `GET /api/team/<id>/activity`, `api_team_activity()` in `app.py`.
- **Attacker and preconditions:** authenticated player guesses or obtains another team ID.
- **Assets and impact:** team usernames, submitted flags, correctness results, and timestamps.
- **STRIDE / severity:** Information Disclosure / High.
- **Before:** the requested team ID was used without verifying the caller's team membership.
- **Expected:** only members of the requested team can read its activity.
- **Fix and current evidence:** the handler checks `(team_id, user_id)` membership before returning records; the demo confirms cross-team access returns HTTP 404.
- **Regression test:** `tests/member4_f1_f4/test_member4.py`.

### F5 — Challenge API Data Exposure

- **Affected component:** authenticated `GET /api/challenge/<id>` and unpublished challenge access.
- **Attacker and preconditions:** authenticated player requests an API record or an unpublished challenge.
- **Assets and impact:** challenge hints, password hashes of flags, and unpublished challenge content; exposure could enable offline guessing or give players an unfair advantage.
- **STRIDE / severity:** Information Disclosure / High in shared prioritization; Member 5's detailed report rates it Medium.
- **Before:** the API returned the complete challenge row and publication visibility was not consistently enforced.
- **Expected:** return only public challenge fields and hide unpublished challenges from players.
- **Fix and current evidence:** an explicit response allowlist and shared visibility check; the demo confirms `flag_hash` and `hint` are absent and an unpublished challenge returns HTTP 404.
- **Regression test:** `tests/member5_f5_f8/test_f5.py`.

### F6 — Duplicate Solve Race Condition

- **Affected component:** `POST /submit/<challenge_id>` and the `solves` table.
- **Attacker and preconditions:** team member submits a correct flag more than once, including concurrent requests.
- **Assets and impact:** solve records, awarded points, and leaderboard integrity; duplicate rows could inflate a team's score.
- **STRIDE / severity:** Tampering / High.
- **Before:** each accepted correct submission could create another solve record for the same team and challenge.
- **Expected:** each team earns points for each challenge at most once, regardless of request timing.
- **Fix and current evidence:** a unique `(team_id, challenge_id)` index and idempotent `INSERT OR IGNORE`; two correct demo submissions produce one solve row.
- **Regression test:** `tests/member2_f6_f11/test_F6_race_condition.py`.

### F7 — Path Traversal and Unrestricted File Upload

- **Affected components:** `challenge_file()` and `new_challenge()` in `app.py`.
- **Attacker and preconditions:** authenticated player requests a file; an author uploads a challenge file.
- **Assets and impact:** database files, application files, and uploaded content; the earlier download path could escape its directory and unsafe uploads could overwrite files.
- **STRIDE / severity:** Tampering, Information Disclosure, and Elevation of Privilege / Critical.
- **Before:** downloads used an unsafe path and uploaded filenames/types were not adequately constrained.
- **Expected:** files remain inside the upload directory, only allowed types are accepted, and upload size is bounded.
- **Fix and current evidence:** `send_from_directory`, sanitized and randomized stored filenames, an extension allowlist, and a 5 MB request limit; the demo stores a traversal-shaped `.txt` name inside uploads and rejects `.py` with HTTP 400.
- **Regression tests:** `tests/member3_f2_f7/test_f7_files.py`.

### F8 — Stored Cross-Site Scripting

- **Affected areas:** rendered announcements, challenge descriptions, and other stored user-controlled content.
- **Attacker and preconditions:** a user with a content-writing path stores markup; a victim views the affected page.
- **Assets and impact:** victim browser session and actions performed in the application.
- **STRIDE / severity:** Tampering and Information Disclosure / High in shared prioritization; Member 5's detailed report rates it Medium.
- **Before:** stored values were inserted into HTML in ways that bypassed autoescaping.
- **Expected:** stored markup is presented as text and is not executed by the browser.
- **Fix and current evidence:** render stored values as template variables and rely on Jinja autoescaping; the demo confirms a harmless `<img>` payload appears escaped.
- **Regression test:** `tests/member5_f5_f8/test_f8.py`.

### F9 — Server-Side Template Injection in Search

- **Affected component:** authenticated `GET /search?q=...`, `search()` in `app.py`.
- **Attacker and preconditions:** authenticated player submits Jinja syntax in the search value.
- **Assets and impact:** server-side template context and application data; the prior route evaluated user-controlled template expressions.
- **STRIDE / severity:** Elevation of Privilege and Information Disclosure / Critical in shared prioritization. Arbitrary code execution was not demonstrated and is not claimed.
- **Before:** the route embedded `q` into a string later compiled by `render_template_string`; harmless `{{7*7}}` evaluated to `49`.
- **Expected:** search input remains literal data in a constant template.
- **Fix and current evidence:** use a constant template and pass `q` as a variable; the demo confirms `{{7*7}}` remains literal and does not become `49`.
- **Regression test:** `tests/member1_f3_f9/test_f3_f9.py`.

### F10 — Missing CSRF Protection

- **Affected operations:** state-changing POST routes, including registration, login, logout, submissions, team joining, profile edits, and management actions.
- **Attacker and preconditions:** a signed-in victim visits attacker-controlled content that induces a cross-site state-changing request.
- **Assets and impact:** profiles, team membership, challenge submissions, and staff actions.
- **STRIDE / severity:** Spoofing and Tampering / Medium.
- **Before:** state-changing forms did not require a session-bound token, and logout changed state through GET.
- **Expected:** unsafe requests without a valid session token are rejected; logout is a protected POST.
- **Fix and current evidence:** random session-bound CSRF tokens, hidden form fields, optional `X-CSRF-Token`, constant-time comparison, token rotation after login/registration, and POST-only logout; the demo confirms tokenless requests return HTTP 400, a valid token works, and GET logout returns HTTP 405.
- **Regression test:** `tests/member6_f10_f12/test_f10_f12.py::test_f10_join_team_post_without_csrf_token_is_rejected`.
- **Configuration note:** the test-only bypass is inactive in production; deployments must keep Flask testing mode disabled.

### F11 — Insecure Application Configuration

- **Affected areas:** Flask `SECRET_KEY`, debug mode, and session-cookie policy.
- **Attacker and preconditions:** a predictable key must be active for session forgery; debugger risk depends on debugger exposure.
- **Assets and impact:** sessions, accounts, roles, and application server.
- **STRIDE / severity:** Information Disclosure and Elevation of Privilege / Critical in shared prioritization.
- **Before:** the source included a predictable fallback key, debug was enabled in the run path, and cookie flags were not explicit.
- **Expected:** deployments provide a secret, debug is off by default, and session cookies have explicit security attributes.
- **Fix and current evidence:** environment-supplied or per-process random secret, debug off by default, and `HttpOnly`, `SameSite=Lax`, and `Secure` cookie settings; the demo verifies these current settings.
- **Regression test:** `tests/member2_f6_f11/test_F11_insecure_config.py`.
- **Deployment note:** production should set a stable secret through protected deployment configuration. `COOKIE_SECURE=0` is only for plain-HTTP local demos.

### F12 — Missing Rate Limits on Sensitive Actions

- **Affected operations:** `POST /login`, `POST /register`, `POST /submit/<challenge_id>`, and `POST /team/join`.
- **Attacker and preconditions:** unauthenticated user for login/registration attempts; authenticated player for flag and invite-code attempts.
- **Assets and impact:** accounts, challenge flags, team invite codes, and service availability.
- **STRIDE / severity:** Denial of Service and Spoofing / Medium.
- **Before:** repeated guesses reached the route handlers without a per-client request budget.
- **Expected:** attempts are limited in a time window and excess requests receive HTTP 429 with `Retry-After`.
- **Fix and current evidence:** per-endpoint/per-IP in-process windows: login 5/minute, registration 5/hour, flag submissions 20/minute, and team joining 10/minute; the demo applies short test-only budgets and observes 429 on the third attempt for all four operations.
- **Regression test:** `tests/member6_f10_f12/test_f10_f12.py::test_f12_repeated_failed_logins_are_throttled`.
- **Limitation:** counters are process-local and reset after restart. Multi-worker or multi-host deployments should use a shared rate-limit store or a trusted edge proxy.

## Verification and Reproduction

Run the complete regression suite and project-wide walkthrough from the repository root:

```powershell
python -m pytest -q
python demo/demo_project.py
```

The walkthrough should print one `[PASS]` line for every finding and report that temporary data was removed. See [Demo.md](Demo.md) for the 30-minute presenter flow and expected behavior.

## Supporting Records

- [Finding prioritization](docs/findings/PRIORITIZATION.md)
- [F1/F4 report](docs/findings/member%204%20F1%20and%20F4%20Report.md)
- [F2/F7 report](docs/findings/member%203%20REPORT_F2_F7.md)
- [F3/F9 report](docs/findings/member%201%20F3%20and%20F9%20Report.md)
- [F5/F8 report](docs/findings/member%205%20F8%20and%20F5%20Report.md)
- [F6/F11 report](docs/findings/member%202%20REPORT_F6_F11.md)
- [Member 6 F10/F12 report](docs/findings/member%206%20F10%20and%20F12%20Report.md)
