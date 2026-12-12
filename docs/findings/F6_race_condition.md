# F6 - Duplicate solves / race condition in `/submit`

| Field | Value |
|---|---|
| ID | F6 |
| Owner | Member 2 (reviewer: Member 1) |
| Affected route / function | `POST /submit/<challenge_id>`, `submit()` in `app.py` (the `INSERT INTO solves`, line ~202) |
| STRIDE | Tampering |
| Severity | **High** for a competition (scoreboard integrity), Medium for data confidentiality (none) |
| Branch / PR | `fix/F6-race-condition` |

## Vulnerable code (before)
```python
if correct:
    conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)", ...)
```
There is no check that the team already solved the challenge and the `solves` table has no unique key, so every
correct submission adds points. Parallel requests make it worse because any "already solved?" check done before the
insert would also be racy.

## Reproduction (before the fix)
1. Log in as `maya` (team NullPointers). Correct flag of challenge 1 is `flag{cookie_crumbs}` (100 points).
2. Send 10 `POST /submit/1` requests with that flag at the same moment (script: 10 threads released by a barrier;
   resubmitting the flag one after another also works).
3. Look at the `solves` table / the leaderboard.

## Expected vs actual
- Expected: one `solves` row, team score 100.
- Actual (on `main`): `10 parallel correct submissions -> solves rows: 10 | team score: 1000`.

## Impact
Any player can multiply their team's score at will and win the competition. Asset A4 (scores, leaderboard integrity).

## Severity rationale
Authenticated player, no special knowledge beyond a valid flag, trivially scripted, directly defeats the purpose
of the platform. High.

## Remediation (what the PR does)
- Unique index `idx_solves_team_challenge ON solves(team_id, challenge_id)`: the database, not the application, decides.
- `INSERT OR IGNORE` and `cursor.rowcount` tell the code whether points were really added; the player sees
  "already solved" instead of "Points added".
- A small migration in `setup()` removes existing duplicate rows (keeps the first solve) before it builds the index,
  so an old database does not break the app. It only runs while the index is missing.

## After the fix
`10 parallel correct submissions -> solves rows: 1 | team score: 100`

## Regression tests (`tests/test_F6_race_condition.py`)
Three fail on `main` and pass after the fix: repeated submission awards once, 10 parallel submissions award once,
old duplicate rows are cleaned. Four guard-rail tests pass before and after: single solve scores, wrong flag
scores nothing but is logged, different challenges add up, another team can still solve the same challenge.

## Notes for the reviewer
- The parallel test ran stably 3 times in a row here; if it ever flakes on CI, look at SQLite lock timeouts first (connection `timeout=10`).
- Flag brute force and missing rate limits are F12 (Member 6), not this PR.
