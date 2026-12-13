# Member 6 Security Findings Report — F10 and F12

| Field | Value |
|---|---|
| Owner | Ahmed Farouk (Member 6) |
| Source | `app.py`; saved pre-edit baseline: `app before.py` |
| Regression tests | `tests/member6_f10_f12/test_f10_f12.py` |
| Status | Protections and regression tests are present in current `main`; the full suite and project-wide demo passed on 2026-12-13. |

## F10 — Missing CSRF protection

| Field | Value |
|---|---|
| ID | F10 |
| Affected routes | All state-changing POST routes, including `/register`, `/login`, `/logout`, `/submit/<challenge_id>`, `/team/join`, `/profile`, `/manage/new`, and `/manage/announcement` |
| Attacker role | External website operator |
| Preconditions | A victim has an authenticated session and visits attacker-controlled content while using the application. The attacker must target an action the victim is authorized to perform. |
| Affected assets | User profile, team membership, challenge submissions, and author/admin actions |
| STRIDE | Spoofing, Tampering |
| Severity | Medium |

### Reproduction before remediation

1. Start the saved pre-edit application with `run_tests_before.bat` or inspect `app before.py`.
2. Authenticate a player and retain that session.
3. From a controlled attacker page or test client, send a state-changing POST to `/profile` with a changed email and the victim's session cookie, but without a CSRF token.
4. The baseline route processes the update; it has no global CSRF check or token field.

### Expected versus actual behavior

- **Expected:** The server rejects state-changing requests that do not contain a valid token bound to the victim's session.
- **Before:** The baseline accepts the POST and processes its form values. A malicious site could attempt an action as the logged-in victim.
- **After:** The current application rejects unsafe requests without a matching token. The regression test sends a tokenless request with an attacker `Origin` to `/team/join`, expects HTTP 400 or 403, and asserts that team membership was not created.

### Impact and severity rationale

An attacker could induce an authenticated victim's browser to submit a request that changes application state. The attacker cannot directly read the response, and the victim must be logged in and visit attacker-controlled content, so Medium is appropriate.

### Remediation in the current code

`app.py` creates a random session-bound token, validates submitted form tokens or the `X-CSRF-Token` header with a constant-time comparison for unsafe HTTP methods, and exposes the token to application forms. The token is rotated after registration and login. Logout now uses POST so it is covered by the same check.

The test-only compatibility bypass is controlled by `TESTING` and `CSRF_PROTECT_TESTING`; the regression test explicitly enables CSRF checks. Production must run with Flask testing mode disabled.

### Before-and-after evidence and regression test

- **Before evidence:** `app before.py` has no CSRF validation hook; for example, its `/profile` POST directly updates the user's email. Its HTML forms contain no CSRF tokens.
- **After evidence:** `tests/member6_f10_f12/test_f10_f12.py::test_f10_join_team_post_without_csrf_token_is_rejected` checks the rejection status and confirms there is no membership row after the request.
- **Run the fixed test:** `run_tests.bat tests\member6_f10_f12`.
- **Run against the baseline:** `run_tests_before.bat tests\member6_f10_f12`; the F10 assertion is expected to fail against the unprotected source.
- **Execution result:** `python -m pytest -q` passed the full repository suite: 45 passed in 42.62 seconds. The project-wide demonstration also passed its F10 check; see [Demo.md](../../Demo.md) and [Report.md](../../Report.md).

## F12 — Missing rate limiting on sensitive actions

| Field | Value |
|---|---|
| ID | F12 |
| Affected routes | `POST /login`, `POST /register`, `POST /submit/<challenge_id>`, and `POST /team/join` |
| Attacker role | Unauthenticated network user for login/registration; authenticated player for flag submission and invite-code attempts |
| Preconditions | The application is reachable over the network. Login guessing needs no account; submission and invite attempts require an authenticated account. |
| Affected assets | Accounts, challenge flags, team invite codes, and application availability |
| STRIDE | Spoofing, Denial of Service |
| Severity | Medium |

### Reproduction before remediation

1. Run the saved pre-edit application.
2. Send repeated POST requests to `/login` with an unknown username and incorrect password.
3. The baseline has no request counter or throttling response; each request reaches the login handler.
4. Repeat the same pattern against flag submission or team invite-code attempts when authenticated.

### Expected versus actual behavior

- **Expected:** Repeated sensitive requests from one client are limited within a time window and receive HTTP 429 after the configured threshold.
- **Before:** The baseline processes repeated attempts without a per-client limit.
- **After:** The current code applies these defaults per endpoint and client IP: login 5/minute, registration 5/hour, flag submission 20/minute, and team joining 10/minute. Excess requests receive HTTP 429 and a `Retry-After` header.

### Impact and severity rationale

Without throttling, attackers can make large numbers of online password guesses, flag submissions, or invite-code attempts. Login guessing can lead to account compromise; repeated requests also consume application resources. Medium reflects the need for network access and, for some routes, a player account, while acknowledging that the current limiter reduces rather than eliminates abuse.

### Remediation in the current code

`configure_rate_limiting()` in `app.py` tracks request timestamps by endpoint and client IP, removes expired attempts using a monotonic clock, protects shared in-process state with a lock, and returns HTTP 429 with `Retry-After` when the configured threshold is reached.

### Before-and-after evidence and regression test

- **Before evidence:** `app before.py` has no rate-limit configuration or request hook; repeated bad login attempts continue to the login handler.
- **After evidence:** `tests/member6_f10_f12/test_f10_f12.py::test_f12_repeated_failed_logins_are_throttled` submits ten bad logins and asserts that at least one response is HTTP 429.
- **Run the fixed test:** `run_tests.bat tests\member6_f10_f12`.
- **Run against the baseline:** `run_tests_before.bat tests\member6_f10_f12`; the F12 assertion is expected to fail against the unthrottled source.
- **Execution result:** The full repository suite passed with 45 tests, including the F12 regression check. The project-wide demonstration verified login, registration, flag-submission, and invite throttling; see [Demo.md](../../Demo.md) and [Report.md](../../Report.md).

### Limitation

The limiter stores buckets in process memory and keys them by client IP. Multiple workers do not share counters, process restarts reset them, and distributed clients can use different IPs. A production multi-worker deployment should use a shared rate-limit store or a trusted edge proxy with centralized limits.
