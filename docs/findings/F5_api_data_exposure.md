# F5 - API data exposure

| Field | Value |
|---|---|
| ID | F5 |
| Owner | Member 5 (reviewer: Member 4) |
| Affected routes | `GET /api/challenge/<id>`, `GET /challenge/<id>`, `GET /competition/<id>` in `app.py` |
| STRIDE | Information Disclosure |
| Severity | **Medium** |
| Branch / PR | `fix/F5-api-data-exposure` / #16 |

## Vulnerable code (before)
```python
c=db().execute("SELECT * FROM challenges WHERE id=?",(cid,)).fetchone()
if not c: abort(404)
return jsonify(dict(c))
```
The API returns the whole database row. None of the three routes checks `is_published`.

## Reproduction (before the fix)
1. Log in as the player `maya`.
2. Open `/api/challenge/1`: the response includes `flag_hash` and `hint`.
3. Open `/api/challenge/3`: an unpublished challenge ("Team Spirit", `is_published: 0`) is returned.
4. Open `/competition/1`: "Team Spirit" and "The Scorekeeper" are listed although unpublished.

## Expected vs actual
- Expected: players see only public fields of published challenges.
- Actual: any logged-in player sees flag hashes, hints and unpublished challenges.

## Impact
A player can try to crack a flag hash offline (the demo flags are guessable words) and can prepare for
challenges before they are released.

## Severity rationale
Needs only a normal account and a browser. It leaks competition secrets, but flags are stored as salted
scrypt hashes, so they are not exposed in plain text. Medium.

## Remediation (what the PR does)
- The API returns an allowlist of fields: `id, competition_id, title, category, description, points, file_name`.
- Players get 404 for unpublished challenges and do not see them in the competition list.
- Admins and authors can still preview unpublished challenges (role is read from the database).
- The hint stays on the page of a published challenge, which is the intended feature.

## After the fix
`/api/challenge/3` returns `Not Found` for a player.

## Regression tests (`tests/test_f5.py`)
Before the fix: 4 F5 tests failed (full run: 4 failed, 22 passed). After: full run 26 passed.
The fifth test checks that an admin can still preview an unpublished challenge.

## Notes for the reviewer
- `POST /submit/<id>` still accepts flags for unpublished challenges. This PR does not change it.
