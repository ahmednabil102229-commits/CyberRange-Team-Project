# F8 - Stored XSS

| Field | Value |
|---|---|
| ID | F8 |
| Owner | Member 5 (reviewer: Member 4) |
| Affected routes | /dashboard, /competition/<id>, /challenge/<id>, /leaderboard/<id>, /team/<id>, /manage |
| STRIDE | Tampering, Information Disclosure |
| Severity | Medium |
| Branch | fix/F8-stored-xss |

## Vulnerable code
Stored data was joined into HTML strings, and the challenge description used the `|safe` filter, so it was not escaped.

## Reproduction (before the fix)
1. Register with the username `<img src=x onerror=alert(1)>`.
2. Join team 1 and open /team/1.
3. A popup appears: the username runs as code.

## Expected vs actual
Expected: the username is shown as text. Actual: it runs in the browser of anyone who opens the page.

## Impact
An attacker can run JavaScript in other users' browsers, read page data and perform actions as them.

## Severity rationale
Any registered player can plant it through the username, but the victim must open the team page. Medium.

## Remediation
Pages pass data as template variables, so Jinja escapes it. The `|safe` filter was removed.

## Regression tests (tests/test_f8.py)
Before the fix: 9 failed, 32 passed. After the fix: 41 passed.
