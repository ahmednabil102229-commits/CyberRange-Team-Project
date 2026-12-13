# Findings prioritization

| Rank | ID | Finding | Severity | Attacker role | Preconditions | Impact | Affected assets | STRIDE | Owner |
|---|---|---|---|---|---|---|---|---|---|
| 1 | F9 | Server-side template injection in /search (fixed) | Critical | Player | Logged in | Server-side template evaluation before remediation | Server, database, secret key | E | Ahmed Farouk |
| 2 | F11 | Hardcoded SECRET_KEY, debug mode, cookie flags | Critical | Unauthenticated | Default key in use; debugger reachable | Forged sessions, full takeover | Sessions, accounts, server | I, E | — |
| 3 | F1 | SQL injection in /login (fixed) | Critical | Unauthenticated | Crafted UNION row with attacker-known password hash | Authentication as an injected account | Accounts, database | S, E | Ahmed Nabil |
| 4 | F7 | Path traversal and unrestricted upload | Critical | Player (read), author (write) | Logged in | Database theft, file overwrite | Database, source code, uploads | T, I, E | — |
| 5 | F3 | Role escalation via /profile (fixed) | Critical | Player | Logged in | Player becomes admin | Admin functions, challenges | E | Ahmed Farouk |
| 6 | F2 | SQL injection in /search (fixed) | High | Player | Logged in | Read any table | Users, flag hashes | T, I | Ahmed Farouk |
| 7 | F8 | Stored XSS | High | Author (announcements, descriptions), player (team names, if settable) | Victim views the page | Actions run as the victim | User sessions, page content | T, I | — |
| 8 | F5 | API exposes flag_hash, hints, unpublished challenges | High | Player | Logged in | Offline flag cracking, unfair advantage | Flags, challenges | I | — |
| 9 | F4 | IDOR on team activity (fixed) | High | Player | Logged in, guess team id | Read other teams' submitted flags | Submissions, flags | I | Ahmed Nabil |
| 10 | F6 | Race condition in /submit | High | Player in a team | Valid flag, parallel requests | Points awarded several times | Leaderboard integrity | T | — |
| 11 | F12 | Missing rate limiting (protection added; test run pending) | Medium | Unauthenticated (login), player (flags, invites) | Network access | Brute force and request abuse | Accounts, flags, teams | D, S | Ahmed Farouk |
| 12 | F10 | Missing CSRF protection (protection added; test run pending) | Medium | External website | Victim is logged in and visits attacker content | Unwanted actions as the victim | Profiles, teams, challenges | S, T | Ahmed Farouk |

STRIDE: S Spoofing, T Tampering, I Information Disclosure, D Denial of Service, E Elevation of Privilege.

Ratings are based on code review. F2 and F7 were reproduced locally. Member 6's controls and regression assertions are described in `member 6 F10 and F12 Report.md`; the test runner could not start in this environment because no runnable Python interpreter was available.
