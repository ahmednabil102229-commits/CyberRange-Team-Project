# Findings report: Member 3

## F2: SQL injection in /search
- **Route / function:** `GET /search`, `search()` in app.py
- **Reproduction:** log in as `maya`, open /search and send each payload as `q`:
  1. `zzz' OR '1'='1' --`
  2. `zzz' UNION SELECT id,username||':'||role,email,1 FROM users --`
- **Expected:** no results.
- **Actual (before fix):** payload 1 returned all 4 challenges, including unpublished ones. Payload 2 listed `admin:admin, maya:player, omar:player, sara:author`.
- **Impact:** any logged-in player can read other tables (users, password hashes, flag hashes).
- **STRIDE:** Information Disclosure, Tampering
- **Severity:** High. Any player can exploit it with one request.
- **Remediation:** parameterized query (`LIKE ?`).
- **After fix:** both payloads return no results.
- **Regression test:** `tests/member3_f2_f7/test_f2_search.py`
- **Related open issue:** `q` is still concatenated into the page template (`{{7*7}}` renders as `49`). See the [F9 finding](F3%20and%20F9%20Report.md); it needs a separate fix.

## F7: Path traversal and unrestricted file upload
- **Routes:** `GET /challenge-file/<path:filename>`, `POST /manage/new`
- **Reproduction:** run `python app.py`, then `python docs/evidence/exploit_f7.py`.
  1. As a logged-in user, `GET /challenge-file/%2e%2e/cyberrange.sqlite`
  2. As an author, upload a file named `../F7_PROOF.txt`
  3. As an author, upload `shell.py`
- **Expected:** all three are refused or kept inside the upload folder.
- **Actual (before fix):** the database was downloaded (200), `instance/F7_PROOF.txt` was written outside uploads, and `shell.py` was accepted.
- **Impact:** theft of the whole database. An author can overwrite files such as app.py, which with debug mode on can lead to code execution.
- **STRIDE:** Information Disclosure, Tampering, Elevation of Privilege
- **Severity:** Critical. The read needs only a player account; with F3 any player can also become an author and write files.
- **Remediation:** `send_from_directory`, `secure_filename`, extension allowlist, random filename prefix, 5 MB size limit.
- **After fix:** download returns 404, the traversal name is saved safely inside uploads, `shell.py` returns 400.
- **Regression test:** `tests/member3_f2_f7/test_f7_files.py` (3 tests fail before the fix, all pass after).
