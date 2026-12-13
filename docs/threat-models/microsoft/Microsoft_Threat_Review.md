# Microsoft Threat Modeling Tool review

**Model:** `CyberRange_Threat_Model.tm7`

**Reviewed:** 2026-12-13

**Scope:** the local Flask/SQLite application and its local upload directory. Production hosting, reverse proxies, TLS termination, backups, monitoring, and host compromise remain outside this assessment.

This review records the disposition and reason for each generated STRIDE threat. The model now stores the review status and justification on each threat. The previous saved `.tm7` had 16 threat instances; the existing export showed 18. The two missing session-cookie threats have been added, and the runtime-configuration threats now point at the operator/host actor shown in the DFD.

## Generated threat review

| # | Generated threat / flow | Decision | Review justification |
|---:|---|---|---|
| 1 | Spoofing the player/browser — F01 player requests | Mitigation implemented | Login verifies the stored password hash, and F1 uses bound SQL parameters so identity input cannot change the login query. F12 throttles repeated login attempts. Account compromise remains a separate risk. |
| 2 | Elevation using impersonation — F01 player requests | Mitigation implemented | Authorization reads the user's role from the database. The self-service profile handler no longer accepts a role change (F3). |
| 3 | Spoofing the author/administrator browser — F02 privileged forms | Mitigation implemented | Privileged actions require an authenticated account and server-side role checks. F1's parameterized login query closes the reviewed authentication bypass. |
| 4 | Elevation using impersonation — F02 privileged forms | Mitigation implemented | Management routes use `role_required`; the player profile cannot grant author or administrator roles (F3). |
| 5 | Spoofing the destination SQLite database — F05 SQL operations | Not applicable | SQLite is a local file accessed by the Flask process, not a remote destination with an identity to spoof. Host-level replacement of the database is outside this app-level boundary; SQL injection and unauthorized reads are tracked separately. |
| 6 | Excessive resource consumption — F05 SQL operations | Needs investigation | Login and selected write actions are rate-limited, and SQLite connections have a timeout. The limiter is in-process and does not cover every read route or aggregate resource use across workers/clients. |
| 7 | Spoofing the source SQLite database — F06 database results | Not applicable | Database reads come from the configured local SQLite file. Spoofing that local file requires host/filesystem access, which is outside the assessed remote-app boundary. |
| 8 | Weak access control for a resource — F06 database results | Mitigation implemented | The reviewed SQL injection paths use parameters (F1/F2), the team activity API checks membership (F4), and challenge APIs return an allowlist while hiding unpublished challenges from players (F5). Regression tests cover these controls. |
| 9 | Spoofing the destination upload directory — F07 upload write | Not applicable | A local directory is not a separately authenticated service whose identity can be spoofed. Attacker-controlled paths and unsafe file types are a distinct F7 threat and are addressed with safe names, an extension allowlist, a size limit, and contained file serving. |
| 10 | Excessive resource consumption — F07 upload write | Needs investigation | Uploads are restricted by a 5 MB request limit and extension allowlist, but repeated uploads have no quota or endpoint rate limit. Disk-usage monitoring and cleanup policy are not modeled. |
| 11 | Spoofing the source upload directory — F08 file download | Not applicable | The upload directory is local application storage. Replacing it requires host/filesystem access, outside the remote-app boundary. File access authorization is considered separately below. |
| 12 | Weak access control for a resource — F08 file download | Needs investigation | Downloads require login and are confined to the upload directory, but the route accepts a filename without checking that it belongs to a published challenge or that the caller may view that challenge. Review this authorization separately from F7 path containment. |
| 13 | Spoofing the destination session cookie — F09 session cookie | Mitigation implemented | Flask signs session cookies with a high-entropy key; the app has no committed fallback key and sets `HttpOnly`, `SameSite=Lax`, and `Secure` by default (F11). Production must supply a stable secret and use HTTPS. |
| 14 | Excessive resource consumption — F09 session cookie | Needs investigation | Sensitive POST endpoints have per-IP limits, but general request volume and session creation are not covered by a shared, deployment-wide limiter. |
| 15 | Spoofing the player/browser — F10 cookie requests | Mitigation implemented | Unsafe requests require a session-bound CSRF token; the session cookie also uses `SameSite=Lax`. The F10 regression test verifies that a tokenless cross-origin team-join request is rejected. |
| 16 | Elevation using impersonation — F10 cookie requests | Mitigation implemented | Cookie signing prevents undetected session edits, role checks use database state, and CSRF checks block cross-site state changes. F3 and F10 regression tests cover the application-level paths. |
| 17 | Spoofing the operator/host — F11 runtime config | Not applicable | The operator is a trusted local host user, not a remote application principal. Host/OS account spoofing is outside this app model. Application secret/debug configuration is assessed separately as F11. |
| 18 | Elevation using impersonation — F11 runtime config | Not applicable | A local host owner already controls the process and its files; this is not an application-level privilege boundary. The app-level F11 configuration risk is tracked separately. |

## Missing application-specific threats

The generic Microsoft templates did not describe the following route and business-logic cases precisely. They are manually added here so the model is tied to the code rather than only to generic STRIDE prompts.

| Finding | Missing threat and STRIDE | Affected route/function | Current workspace disposition / regression test |
|---|---|---|---|
| F1 | SQL injection can alter login lookup and impersonate an account — Spoofing, Elevation of Privilege | `POST /login`, `login()` | Mitigated with bound parameters; `tests/member4_f1_f4/test_member4.py` |
| F2 | SQL injection can expose other tables through search — Information Disclosure, Tampering | `GET /search`, `search()` | Mitigated with bound `LIKE` parameters; `tests/member3_f2_f7/test_f2_search.py` |
| F3 | A player can assign themselves a privileged role — Elevation of Privilege | `POST /profile`, `profile()` | Mitigated by ignoring submitted roles; `tests/member1_f3_f9/test_f3_f9.py` |
| F4 | A player can read another team's activity — Information Disclosure | `GET /api/team/<id>/activity`, `api_team_activity()` | Mitigated by a membership check; `tests/member4_f1_f4/test_member4.py` |
| F5 | API responses can expose flag hashes, hints, and unpublished challenges — Information Disclosure | `GET /api/challenge/<id>`, `api_challenge()` | Mitigated by publication checks and a response-field allowlist; `tests/member5_f5_f8/test_f5.py` |
| F6 | Concurrent correct submissions can award points repeatedly — Tampering | `POST /submit/<id>`, `submit()` | Mitigated by a unique `(team_id, challenge_id)` index and idempotent insert; `tests/member2_f6_f11/test_F6_race_condition.py` |
| F7 | Traversal and unsafe uploads can read or overwrite files — Information Disclosure, Tampering, Elevation of Privilege | `GET /challenge-file/<path>`, `POST /manage/new` | Mitigated by contained serving, safe generated names, allowlisted types, and a size cap; `tests/member3_f2_f7/test_f7_files.py` |
| F8 | Stored user content can execute script in another user's browser — Tampering, Information Disclosure | Rendered names, announcements, and challenge content | Mitigated by Jinja autoescaping; `tests/member5_f5_f8/test_f8.py` |
| F9 | User input can be compiled as server-side Jinja template source — Elevation of Privilege, Information Disclosure | `GET /search`, `search()`, and `page()` | Mitigated by a constant template and variable rendering; `tests/member1_f3_f9/test_f3_f9.py` |
| F10 | A malicious site can cause an authenticated browser to submit an unwanted state change — Spoofing, Tampering | All unsafe methods, including `/profile`, `/submit`, `/team/join`, and `/manage/*` | Mitigated with session-bound CSRF tokens; `tests/member6_f10_f12/test_f10_f12.py` |
| F11 | A predictable signing key or exposed debugger can compromise sessions and the server — Spoofing, Information Disclosure, Elevation of Privilege | Flask initialization and application startup | Mitigated by removing the known fallback key, safer cookie defaults, and debug-off startup; `tests/member2_f6_f11/test_F11_insecure_config.py` |
| F12 | Repeated login, flag, or invite attempts can be automated without throttling — Denial of Service, Spoofing | `POST /login`, `/submit/<id>`, `/team/join` | Mitigated in the local workspace with per-IP rate limits; `tests/member6_f10_f12/test_f10_f12.py` |

## Review limits

- “Mitigation implemented” describes the current local workspace, not a production deployment or a merged GitHub revision. The local F10/F12 work and other pending edits still need to be pushed through the project's review workflow.
- The rate limiter is in-process. A multi-worker deployment needs shared rate-limit storage and broader capacity controls.
- This model does not establish which topics were or were not covered in class. Confirm the four “beyond class” findings against the course syllabus before submission.
- The existing Microsoft HTML reports are exports made before these status decisions. Open the updated `.tm7` in Microsoft Threat Modeling Tool and regenerate the reports for a matching native export.
