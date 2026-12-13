# Member 2 Security Findings: F6 and F11

- **Prepared by:** Ahmed Farouk (Member 2)
- **Review date:** 2026-12-13
- **Scope:** Findings from the CyberRange Flask application. The PDF report was left unchanged.

> **ID note:** F6 is the duplicate-solve finding from the Member 2 task list. It is distinct from DFD flow F06, which represents database results.

## Current status

Both findings describe vulnerabilities present before the fixes on the current `main` branch. The latest project code includes remediation for each.

| ID | Finding | Severity / effort | Current `main` status |
|---|---|---|---|
| F6 | Duplicate solve awards through `/submit` | High / Hard (3) | Fixed with a unique database index and idempotent solve insert. |
| F11 | Hardcoded `SECRET_KEY`, debug mode, and weak cookie policy | Critical in project prioritization / Easy (1) | Fixed with safer key handling, explicit cookie flags, and debug off by default. |

## F6 — Race condition: duplicate solves in `/submit`

### Finding before the fix

Each correct submission previously inserted a new row into `solves`, with no existing-solve check or uniqueness constraint for `(team_id, challenge_id)`. Repeated or concurrent requests could award the same challenge points multiple times. The leaderboard sums all `points_awarded` rows, so duplicates inflated team scores and compromised competition results.

### Current remediation

- `setup()` removes old duplicates and creates the unique index `idx_solves_team_challenge`.
- `submit()` uses `INSERT OR IGNORE` and checks `rowcount`; points are credited only for the first solve.

- **Fix effort:** Hard (3)
- **Category:** Tampering / score integrity
- **Affected assets:** Solve records, team scores, leaderboard results

The detailed before/after evidence and regression notes are in [the F6 finding](docs/findings/F6_race_condition.md).

## F11 — Hardcoded `SECRET_KEY`, debug mode, and session-cookie policy

### Finding before the fix

The application previously used a predictable source-code fallback when `SECRET_KEY` was unset, ran with `debug=True`, and did not explicitly set `Secure` or `SameSite` cookie policy. With the fallback key active, a reachable application could accept forged session data. The debugger risk depended on the debugger being exposed beyond the local host; the prior `127.0.0.1` binding limited that exposure in the default setup.

### Current remediation

- `SECRET_KEY` is read from the environment; if absent, a random key is generated for the local process. Production should supply a stable secret through deployment configuration.
- The app explicitly sets `HttpOnly`, `SameSite=Lax`, and `Secure` by default. Plain-HTTP local demos can opt out with `COOKIE_SECURE=0`.
- The default `app.run()` no longer enables debug mode; local debugging requires `FLASK_DEBUG=1`.

- **Project priority:** Critical
- **Fix effort:** Easy (1)
- **Category:** Information disclosure / elevation of privilege
- **Affected assets:** Flask sessions, user accounts and roles, application server

The detailed evidence, deployment caveats, and regression notes are in [the F11 finding](docs/findings/F11_insecure_config.md).

## Review notes

The detailed finding reports contain the historical vulnerable code, reproduction notes, impact, and remediation. The comments added around the related sections in `app.py` credit Ahmed Farouk and mark the F6/F11 evidence and fixes. The source PDF was not edited.
