# Test suite

Run every test from the repository root with:

```powershell
.\run_tests.bat
```

To check the saved pre-edit source without replacing `app.py`, run:

```powershell
.\run_tests_before.bat
```

The baseline run is expected to fail security regression checks for issues
present in `app before.py`. Run one pair against the baseline by passing its
folder, for example `.\run_tests_before.bat tests\member1_f3_f9`.

Pass a member folder to run just that member's finding pair. For example:

```powershell
.\run_tests.bat tests\member1_f3_f9
```

## Finding pairs

| Member | Findings | Test folder |
|---|---|---|
| 1 | F3, F9 | `member1_f3_f9/` |
| 2 | F6, F11 | `member2_f6_f11/` |
| 3 | F2, F7 | `member3_f2_f7/` |
| 4 | F1, F4 | `member4_f1_f4/` |
| 5 | F5, F8 | `member5_f5_f8/` |
| 6 | F10, F12 | `member6_f10_f12/` |

Run a member's pair from the project root by passing its folder to the shared
runner. For example, Member 6's tests run with:

```powershell
.\run_tests.bat tests\member6_f10_f12
```

`test_smoke.py` remains at the top of this folder and runs with the full suite.
`conftest.py` adds the project root to Python's import path for IDE test runners.
GitHub Actions runs each member folder and the smoke test as a separate job on
every push and pull request.

The Member 6 tests assert the CSRF and login-rate-limit protections. F10 checks
that a cross-origin state-changing request without a CSRF token is rejected and
does not change membership. F12 expects a burst of failed login attempts to be
throttled with HTTP 429.
