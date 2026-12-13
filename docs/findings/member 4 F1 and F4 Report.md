# F1 and F4 Security Findings

| Field | Value |
|---|---|
| Owner | Ahmed Nabil |
| Scope | Login SQL handling and team activity authorization |
| Status | Fixed in the current `app.py` |
| Evidence reviewed | Original fix commit `bafbf01`, current source, and `tests/member4_f1_f4/test_member4.py` |

## F1 — SQL injection in `/login`

| Field | Value |
|---|---|
| STRIDE | Spoofing, Elevation of Privilege |
| Project severity | Critical |
| Attacker | Unauthenticated visitor |
| Affected assets | Login accounts, roles, and user database |

### Finding before the fix

The original login query interpolated the submitted identity into SQL text for both the username and email checks. SQL syntax in the identity could therefore change the query. The project prioritization describes a crafted `UNION` row with an attacker-known password hash, which could pass the later password-hash check and create an authenticated session for an injected account.

### Current remediation

`login()` now uses placeholders for both comparisons and supplies the identity as bound parameters. The identity is treated as data, so SQL operators in it cannot alter the query structure. Password verification still runs against the returned user’s stored hash.

### Regression evidence

`tests/member4_f1_f4/test_member4.py` checks valid login and verifies that a representative SQL-injection identity is rejected. Run this pair with `run_member4_tests.bat`.

## F4 — IDOR in team activity API

| Field | Value |
|---|---|
| STRIDE | Information Disclosure |
| Project severity | High |
| Attacker | Authenticated player |
| Affected route | `GET /api/team/<id>/activity` |
| Affected assets | Team usernames, submitted flags, correctness results, and timestamps |

### Finding before the fix

The original endpoint required a login but used the caller-supplied team ID directly to select activity. It did not verify that the logged-in user belonged to that team. A player who guessed another team’s ID could read its submission records, including submitted flag values.

### Reproduction

1. Sign in as the demo player `maya`, who belongs to team 1.
2. Request `/api/team/2/activity`.

**Before the fix:** the endpoint returned team 2 activity.

**Current behavior:** the membership check fails and the endpoint returns 404.

### Current remediation and regression evidence

The handler checks for a `(team_id, user_id)` membership row before querying activity. The team ID and user ID are bound SQL parameters. `tests/member4_f1_f4/test_member4.py` covers access to the caller’s own team, denial for another team, and denial for an unknown team. Run this pair with `run_member4_tests.bat`.

## Review notes

The report records the historical vulnerabilities and the current fixes. The corresponding F1 and F4 code sections in `app.py` have begin/end comments credited to Ahmed Nabil. No application behavior was changed for this documentation task.
