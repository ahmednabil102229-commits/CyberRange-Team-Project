# F11 - Hard-coded SECRET_KEY, debug mode, weak cookie flags

| Field | Value |
|---|---|
| ID | F11 |
| Owner | Member 2 (reviewer: Member 1) |
| Affected code | `app.py` line 7 (`SECRET_KEY` default) and the `app.run(..., debug=True)` line at the end |
| STRIDE | Information Disclosure, Elevation of Privilege (also Spoofing through forged sessions) |
| Severity | **High** if a deployment keeps the default key; Medium for `debug=True` (only when started with `python app.py`) |
| Branch / PR | `fix/F11-insecure-config` |

## Vulnerable code (before)
```python
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")
...
app.run(host="127.0.0.1", port=5000, debug=True)
```
No `SESSION_COOKIE_SAMESITE` / `SESSION_COOKIE_SECURE` was set.

## Reproduction (before the fix)
1. Read the default key from the source (or import the app without `SECRET_KEY` in the environment).
2. With that key anybody can sign a session cookie containing `{"user_id": 1}` (admin), for example with `itsdangerous`/`flask-unsign`; the app trusts `session["user_id"]`.
3. Start the app with `python app.py`: the Werkzeug debugger is enabled.
4. Log in and inspect `Set-Cookie`.

(I did not forge an admin cookie in this report; the key being public and `user_id` being the only thing checked are
visible in the code. The reviewer can repeat step 2.)

## Expected vs actual
- Expected: unknown key, debugger off, cookie with `HttpOnly; Secure; SameSite`.
- Actual (on `main`): `default SECRET_KEY = 'cyberrange-dev-secret-change-me'`, `Set-Cookie flags: ['HttpOnly', 'Path=/']`, `app.run(... debug=True)`.

## Impact
Forged sessions for any user including admin (assets A2, A6), source/environment leakage and possible code execution
through the debugger console if it is reachable (A8), and cookies that can travel over plain HTTP or be sent in
cross-site requests (helps F10).

## Severity rationale
Exploit needs only the source code (the repo is shared with every team member and probably public later) and
no account. High where the default key is used in a deployment.

## Remediation (what the PR does)
- `SECRET_KEY` comes from the environment; if it is missing a random 64-hex key is generated per process (no secret in git).
- `app.run()` no longer passes `debug=True`; debug stays available explicitly with `FLASK_DEBUG=1` for local work.
- Cookie flags: `HttpOnly`, `SameSite=Lax`, and `Secure` by default. For local `http://` demos where the browser refuses a
  Secure cookie, start with `COOKIE_SECURE=0`.

## After the fix
`default SECRET_KEY = '0bfb3c4f...' (random)`, `Set-Cookie flags: ['Secure', 'HttpOnly', 'Path=/', 'SameSite=Lax']`.
Production still needs a fixed `SECRET_KEY` in the environment (otherwise users are logged out on every restart) and HTTPS.

## Regression tests (`tests/test_F11_insecure_config.py`)
Five of seven fail on `main`: old default string absent from source, random strong key without env, no literal
`debug=True`, cookie has HttpOnly + SameSite=Lax + Secure, Secure can be relaxed only with `COOKIE_SECURE=0`.
The other two (key read from the environment, debug can be enabled explicitly) guard behavior that must keep working.

## Notes for the reviewer
- Check that the rest of the team's README/run instructions mention `COOKIE_SECURE=0` for http demos.
- Not covered here: session lifetime / server-side invalidation (listed as an extra threat in the threat model).
