# CyberRange Manual Security Findings Report

## Team roster

Ahmed Mohamed Farouk — 2406243147  
Ahmed elsayed Mohamed Morsy — 2406247507  
Ahmed Nabil Morsy — 2406246516  
Hossam Samir abdelati — 2406243365  
abdelrhaman rashad — 2406249898  
ahmed Mohamed farouk allam — 2406242254

## Report scope and review status

This report consolidates the twelve findings documented in `docs/findings/`, the prioritization table, current `app.py`, and the listed regression tests. It describes the historical vulnerabilities and the remediations present in the current working copy. The line references below point to the current implementation and its fix locations; the per-member reports describe the before-fix behavior.

This is a manual project report, not fresh scanner output. Test outcomes are included only where the existing project reports state them. The Member 6 report says its tests could not start in the recorded environment. Formal independent reviewer sign-off is not recorded in the referenced reports. F5 and F8 have conflicting severity ratings between their detailed reports and the prioritization table; that conflict is called out below for human resolution.

## Findings

### F1 — SQL injection in login

- **Finding ID and title:** F1 — SQL injection in `/login`.
- **File and line number(s):** `app.py:271-282` (current parameterized login query).
- **Severity and confidence:** Critical; high confidence in the historical finding.
- **Security category / STRIDE mapping:** SQL injection / authentication bypass; Spoofing, Elevation of Privilege.
- **Evidence and explanation:** The F1 report describes the earlier login query as interpolating the submitted username or email into SQL. A crafted identity could change the query and supply an injected account row. The current query binds the identity as data.
- **Reproduction and expected versus actual:** Use the crafted `UNION` identity described in the F1 report against the pre-fix version. Before the fix, the query could return an attacker-controlled row; after the fix, the identity is parameterized and a representative injection identity is rejected.
- **Potential impact:** An unauthenticated attacker could obtain a session for an injected account, potentially gaining that account's role.
- **Severity rationale:** The vulnerable route was unauthenticated and could bypass account authentication; the project prioritizes it as Critical.
- **Recommended remediation:** Keep bound SQL parameters for both username and email comparisons, and verify the stored password hash for the returned account.
- **Before/after evidence and regression test:** Current implementation at `app.py:278-281`; regression coverage in `tests/member4_f1_f4/test_member4.py` checks valid login and rejection of a representative SQL injection identity.
- **Human-review status:** Finding and fix are documented in the Member 4 report; formal independent reviewer sign-off is not recorded.

### F2 — SQL injection in search

- **Finding ID and title:** F2 — SQL injection in `GET /search`.
- **File and line number(s):** `app.py:419-428` (current parameterized search query).
- **Severity and confidence:** High; high confidence, with payload behavior documented in the Member 3 report.
- **Security category / STRIDE mapping:** SQL injection / query manipulation; Information Disclosure, Tampering.
- **Evidence and explanation:** The report records search payloads that previously returned all challenges, including unpublished ones, and a `UNION` payload that exposed user names and roles. The current query uses `LIKE ?` placeholders.
- **Reproduction and expected versus actual:** As a logged-in player, submit `zzz' OR '1'='1' --` or the documented `UNION` payload as `q`. Before the fix, records outside the search were returned; after the fix, the payloads return no matches.
- **Potential impact:** A player could read data from other database tables, including account and flag-related records.
- **Severity rationale:** A normal player account and one crafted request were sufficient for broad database reads.
- **Recommended remediation:** Keep all user input in bound SQL parameters and add regression tests for representative injection strings.
- **Before/after evidence and regression test:** `tests/member3_f2_f7/test_f2_search.py` asserts that the injection string behaves like a no-match query; the detailed report records the earlier results.
- **Human-review status:** Manual finding details and a regression test are documented; formal independent reviewer sign-off is not recorded.

### F3 — Self-service role escalation

- **Finding ID and title:** F3 — Role escalation through `POST /profile`.
- **File and line number(s):** `app.py:392-408` (current profile handler accepts email only).
- **Severity and confidence:** Critical; high confidence.
- **Security category / STRIDE mapping:** Broken authorization / privilege escalation; Elevation of Privilege.
- **Evidence and explanation:** The Member 1 report says the earlier profile handler copied the submitted `role` value into the user's database row. The current handler updates only the email, and the profile displays the role as text.
- **Reproduction and expected versus actual:** As a player, submit the profile form with `role=admin`, then request `/manage`. Before the fix the role change enabled privileged access; after the fix the role remains unchanged and `/manage` returns 403.
- **Potential impact:** Any authenticated player could promote themselves and perform administrator or author operations.
- **Severity rationale:** A single self-service request could cross the application's role boundary.
- **Recommended remediation:** Never accept role changes through self-service profile fields; reserve role updates for an authorized administrative path.
- **Before/after evidence and regression test:** `tests/member1_f3_f9/test_f3_f9.py::test_f3_player_cannot_promote_self_to_admin` verifies the role cannot be changed and management remains forbidden.
- **Human-review status:** The finding and fix are documented; the Member 1 report states the full suite passed at the time of its review. Formal independent reviewer sign-off is not recorded.

### F4 — IDOR in team activity API

- **Finding ID and title:** F4 — Missing team membership authorization in `GET /api/team/<id>/activity`.
- **File and line number(s):** `app.py:491-509` (current membership check and activity query).
- **Severity and confidence:** High; high confidence.
- **Security category / STRIDE mapping:** Broken object-level authorization / IDOR; Information Disclosure.
- **Evidence and explanation:** The earlier route required login but queried activity using the caller-supplied team ID without checking membership. The current route verifies a `(team_id, user_id)` membership row before returning submissions.
- **Reproduction and expected versus actual:** Sign in as a player in team 1 and request `/api/team/2/activity`. Before the fix, team 2's activity was returned; after the fix, a non-member receives 404.
- **Potential impact:** A player could read other teams' usernames, submitted flags, correctness results, and timestamps.
- **Severity rationale:** An authenticated player only needed to guess or obtain another team ID.
- **Recommended remediation:** Check authorization against the authenticated user for every team-scoped request before reading its data.
- **Before/after evidence and regression test:** `tests/member4_f1_f4/test_member4.py` covers access to the caller's team and denial for another or unknown team.
- **Human-review status:** Manual finding and fix details are documented in the Member 4 report; formal independent reviewer sign-off is not recorded.

### F5 — Challenge API exposes private fields and unpublished challenges

- **Finding ID and title:** F5 — Challenge endpoints expose `flag_hash`, hints, and unpublished challenge data.
- **File and line number(s):** `app.py:227-230`, `316-324`, and `483-489` (current visibility checks and API allowlist).
- **Severity and confidence:** High in `docs/findings/PRIORITIZATION.md`; the Member 5 detailed report rates it Medium. Human review should reconcile this conflict. High confidence that the exposure was present before the fix.
- **Security category / STRIDE mapping:** Excessive data exposure / broken access control; Information Disclosure.
- **Evidence and explanation:** The Member 5 report shows the old API returning a full challenge database row and the old competition view listing unpublished challenges. The current API returns an explicit public-field allowlist, and player views filter unpublished challenges.
- **Reproduction and expected versus actual:** As a player, request `/api/challenge/1`, `/api/challenge/3`, and `/competition/1`. Before the fix, private fields and unpublished entries were returned; after the fix, private API fields are omitted and unpublished challenges are hidden from players.
- **Potential impact:** Players could inspect hints, obtain flag hashes for offline guessing, or learn challenge content before release.
- **Severity rationale:** The detailed report rates it Medium because it requires an account and hashes are salted; the prioritization table rates it High because it exposes competition secrets. Resolve the rating during review.
- **Recommended remediation:** Return only required public fields, apply publication checks consistently, and retain privileged previews only for staff.
- **Before/after evidence and regression test:** `tests/member5_f5_f8/test_f5.py` covers public-field filtering, unpublished challenge denial, and staff preview. The Member 5 report records the before/after test totals.
- **Human-review status:** The finding and fix are documented; severity needs reviewer reconciliation, and formal independent reviewer sign-off is not recorded.

### F6 — Duplicate solve awards under repeated or parallel submissions

- **Finding ID and title:** F6 — Race condition allows duplicate solves in `POST /submit/<challenge_id>`.
- **File and line number(s):** `app.py:170-175` (unique database index) and `343-364` (idempotent solve insert).
- **Severity and confidence:** High; high confidence.
- **Security category / STRIDE mapping:** Race condition / score integrity; Tampering.
- **Evidence and explanation:** The Member 2 report describes the earlier route inserting a solve row for every correct submission. The current database enforces uniqueness on `(team_id, challenge_id)` and the route uses `INSERT OR IGNORE`, crediting points only when a row is inserted.
- **Reproduction and expected versus actual:** Submit a correct flag repeatedly or issue parallel requests for the same team and challenge. Before the fix, duplicate rows could increase the leaderboard score; after the fix, only one solve is stored and awarded.
- **Potential impact:** A team could inflate its score and undermine leaderboard integrity.
- **Severity rationale:** A team member with a valid flag could exploit repeated or concurrent requests to gain duplicate points.
- **Recommended remediation:** Enforce the one-solve invariant in the database and make the application insert idempotent; do not rely on an application-only pre-check.
- **Before/after evidence and regression test:** `tests/member2_f6_f11/test_F6_race_condition.py` covers repeat submissions, parallel submissions, database migration, and score totals.
- **Human-review status:** The Member 2 report documents a code review and fix; formal independent reviewer sign-off is not recorded.

### F7 — Path traversal and unsafe file upload

- **Finding ID and title:** F7 — Path traversal in challenge-file access and unrestricted upload.
- **File and line number(s):** `app.py:104-109`, `410-415`, and `441-467` (current upload constraints and contained download).
- **Severity and confidence:** Critical; high confidence based on the before-fix reproduction recorded in the Member 3 report.
- **Security category / STRIDE mapping:** Path traversal / unsafe file handling; Information Disclosure, Tampering, Elevation of Privilege.
- **Evidence and explanation:** The report records a database download through traversal, a write outside the upload folder, and acceptance of a `.py` file. The current code uses `send_from_directory`, `secure_filename`, a file-extension allowlist, random filename prefixes, and a request size limit.
- **Reproduction and expected versus actual:** In the pre-fix version, request `/challenge-file/%2e%2e/cyberrange.sqlite` and upload `../F7_PROOF.txt` or `shell.py`. The report records successful database download, outside-folder write, and acceptance of the script; current regression tests expect denial or safe containment.
- **Potential impact:** An attacker could read sensitive files or overwrite application files within the server process's permissions.
- **Severity rationale:** The documented read required a player account; file writes required author access, with the earlier F3 issue increasing the risk. The reported application code execution impact was conditional and is not claimed as independently demonstrated here.
- **Recommended remediation:** Canonicalize and constrain file paths, generate server-controlled filenames, allow only approved extensions, cap upload size, and serve files only from the upload directory.
- **Before/after evidence and regression test:** `tests/member3_f2_f7/test_f7_files.py` checks traversal denial, safe upload paths, and rejection of executable extensions. The referenced `docs/evidence/exploit_f7.py` script is absent from the current working tree; the report therefore points to the regression tests for repeatable evidence.
- **Human-review status:** The earlier reproduction is described in the Member 3 report; formal independent reviewer sign-off is not recorded.

### F8 — Stored cross-site scripting

- **Finding ID and title:** F8 — Stored XSS through user-controlled names and stored content.
- **File and line number(s):** `app.py:132-136` (current rendering helper); affected current render sites include `/dashboard` at `306-314`, `/competition/<id>` at `316-327`, `/challenge/<id>` at `329-341`, `/team/<id>` at `374-381`, and management views at `434-475`.
- **Severity and confidence:** High in the prioritization table; the Member 5 detailed report rates it Medium. Human review should reconcile this conflict. High confidence in the documented browser execution.
- **Security category / STRIDE mapping:** Stored cross-site scripting / output encoding; Tampering, Information Disclosure.
- **Evidence and explanation:** The Member 5 report records a username payload `<img src=x onerror=alert(1)>` executing when a victim opened a team page. The current rendering pattern passes stored values as template variables so Jinja escapes them and removes unsafe rendering.
- **Reproduction and expected versus actual:** In the before-fix version, register the payload as a username and open `/team/1`. Before the fix, it executed in the browser; after the fix, it is displayed as text.
- **Potential impact:** Script could run in another user's browser, read page data, or perform actions using that user's session.
- **Severity rationale:** The detailed report says a victim must open an affected page and rates it Medium; the prioritization table rates it High. Resolve the discrepancy during review.
- **Recommended remediation:** Pass untrusted values as template variables, rely on context-aware escaping, and do not mark user-controlled content safe.
- **Before/after evidence and regression test:** `tests/member5_f5_f8/test_f8.py` covers escaping. The Member 5 report records the earlier failing and later passing test totals.
- **Human-review status:** Finding and fix are documented; severity needs reviewer reconciliation, and formal independent reviewer sign-off is not recorded.

### F9 — Server-side template injection in search

- **Finding ID and title:** F9 — Server-side template injection through `GET /search?q=...`.
- **File and line number(s):** `app.py:417-433` (current constant template and variable passing).
- **Severity and confidence:** Critical in project reports; high confidence that template evaluation occurred before the fix.
- **Security category / STRIDE mapping:** Server-side template injection; Elevation of Privilege, Information Disclosure.
- **Evidence and explanation:** The Member 1 report says user input was concatenated into HTML and compiled by `render_template_string`. The harmless expression `{{7*7}}` rendered as `49` before the fix. Arbitrary server-side code execution was not demonstrated by the documented reproduction.
- **Reproduction and expected versus actual:** As a logged-in player, request `/search?q=%7B%7B7*7%7D%7D`. Before the fix, the expression was evaluated; after the fix, the search value remains literal text.
- **Potential impact:** Template evaluation can expose server-side context and may enable more serious server-side impact depending on reachable objects and sandboxing; code execution is not claimed as proven by this report.
- **Severity rationale:** The project rates the historical server-side evaluation as Critical; the precise maximum impact was not demonstrated.
- **Recommended remediation:** Use a constant template and pass request data as a variable; never concatenate untrusted values into template source.
- **Before/after evidence and regression test:** `tests/member1_f3_f9/test_f3_f9.py::test_f9_search_treats_jinja_expression_as_plain_text` asserts `{{7*7}}` stays literal and is not rendered as `49`.
- **Human-review status:** The finding and fix are documented; formal independent reviewer sign-off is not recorded.

### F10 — Missing CSRF protection

- **Finding ID and title:** F10 — State-changing POST requests lacked CSRF protection.
- **File and line number(s):** `app.py:15-50` (current token validation), `237-240` (hook installation), plus forms/routes such as `/profile`, `/team/join`, and `/manage/new`.
- **Severity and confidence:** Medium; high confidence in the historical missing control. Current regression test execution is pending per the Member 6 report.
- **Security category / STRIDE mapping:** Cross-site request forgery; Spoofing, Tampering.
- **Evidence and explanation:** The Member 6 report says the pre-edit app had no global CSRF validation and forms lacked tokens. Current unsafe-method requests require a session-bound token; tokens are included in application forms, and logout is POST-only.
- **Reproduction and expected versus actual:** With an authenticated victim session, send a state-changing cross-origin POST without a token. Before the fix the form action was processed; after the fix the tokenless request is rejected and membership is not created in the documented test.
- **Potential impact:** A malicious site could induce a logged-in user to change profile, team, challenge, or management data.
- **Severity rationale:** The victim must be logged in, visit attacker-controlled content, and be authorized for the targeted action; the attacker cannot directly read the response.
- **Recommended remediation:** Require a session-bound unpredictable token on unsafe methods, compare tokens safely, include tokens in forms, and rotate them after authentication changes.
- **Before/after evidence and regression test:** `tests/member6_f10_f12/test_f10_f12.py::test_f10_join_team_post_without_csrf_token_is_rejected`. The Member 6 report says the runner could not start in its recorded environment, so no passing result is claimed.
- **Human-review status:** Code and test are documented; execution and independent reviewer sign-off remain pending.

### F11 — Insecure secret, debug, and cookie configuration

- **Finding ID and title:** F11 — Predictable secret key, debug mode, and incomplete session-cookie policy.
- **File and line number(s):** `app.py:93-102` and `513-516` (current secret, cookie, and debug defaults).
- **Severity and confidence:** Critical in the project prioritization; high confidence in the historical configuration finding.
- **Security category / STRIDE mapping:** Security misconfiguration / weak session protection; Information Disclosure, Elevation of Privilege.
- **Evidence and explanation:** The Member 2 report describes a fixed fallback `SECRET_KEY`, `debug=True`, and missing explicit `Secure`/`SameSite` cookie settings in the earlier source. The current code reads a configured secret or creates a random local-process key, sets cookie flags, and leaves debug disabled by default.
- **Reproduction and expected versus actual:** Inspect the pre-fix settings and session cookie. Before the fix, the known fallback key and weaker flags applied and debug mode was enabled; after the fix, the default key is not fixed, cookies use explicit flags, and debug requires `FLASK_DEBUG=1`.
- **Potential impact:** A known signing key can enable forged sessions; an exposed interactive debugger can enable server compromise. Debugger exposure depended on network reachability, and the default server binds to localhost.
- **Severity rationale:** Forged privileged sessions and an exposed debugger can cause major compromise; actual reachability depends on deployment configuration.
- **Recommended remediation:** Supply a stable high-entropy secret from deployment secrets, keep debug disabled outside local development, require HTTPS in production, and retain `HttpOnly` and `SameSite` cookie protections.
- **Before/after evidence and regression test:** `tests/member2_f6_f11/test_F11_insecure_config.py` checks for no known default key, random fallback behavior, environment configuration, debug defaults, and cookie flags.
- **Human-review status:** The Member 2 report documents code review and remediation; formal independent reviewer sign-off is not recorded.

### F12 — Missing rate limiting on sensitive actions

- **Finding ID and title:** F12 — No rate limiting on login and other sensitive actions.
- **File and line number(s):** `app.py:16-20` (current thresholds) and `53-90` (current limiter).
- **Severity and confidence:** Medium; high confidence in the historical missing control. Current regression test execution is pending per the Member 6 report.
- **Security category / STRIDE mapping:** Missing abuse controls / brute force and resource exhaustion; Spoofing, Denial of Service.
- **Evidence and explanation:** The Member 6 report says the baseline processed repeated login, flag, and invite attempts without throttling. The current code applies per-endpoint, per-client-IP limits and returns HTTP 429 with `Retry-After` after the configured threshold.
- **Reproduction and expected versus actual:** Submit repeated failed login requests. Before the fix each request reached the login handler; after the fix the configured threshold returns HTTP 429. Similar limits cover registration, flag submission, and team joining.
- **Potential impact:** Online password guessing, flag or invite-code abuse, and excess request load.
- **Severity rationale:** Login abuse needs network access but no account; some other limited actions require an authenticated player. The current in-process limiter reduces but does not eliminate distributed abuse.
- **Recommended remediation:** Keep endpoint-specific limits and use a shared rate-limit store or trusted edge limiter for multi-worker production deployments; monitor and tune thresholds.
- **Before/after evidence and regression test:** `tests/member6_f10_f12/test_f10_f12.py::test_f12_repeated_failed_logins_are_throttled` checks for HTTP 429. The Member 6 report says the runner could not start in its recorded environment, so no passing result is claimed.
- **Human-review status:** Code and regression assertion are documented; execution and independent reviewer sign-off remain pending.

## Source reports and test index

- [Prioritization table](../docs/findings/PRIORITIZATION.md)
- [Member 1: F3 and F9](../docs/findings/member%201%20F3%20and%20F9%20Report.md)
- [Member 2: F6 and F11](../docs/findings/member%202%20REPORT_F6_F11.md)
- [Member 3: F2 and F7](../docs/findings/member%203%20REPORT_F2_F7.md)
- [Member 4: F1 and F4](../docs/findings/member%204%20F1%20and%20F4%20Report.md)
- [Member 5: F5 and F8](../docs/findings/member%205%20F8%20and%20F5%20Report.md)
- [Member 6: F10 and F12](../docs/findings/member%206%20F10%20and%20F12%20Report.md)
