# F3 and F9 Report

| Field | Value |
|---|---|
| IDs | F3, F9 |
| Owner | Ahmed Farouk (Member 2) |
| Affected routes | `POST /profile`; authenticated `GET /search?q=...` |
| Status | Fixed in the current `app.py` |

## F3 — Role escalation through `/profile`

| Field | Value |
|---|---|
| STRIDE | Elevation of Privilege |
| Severity | Critical |
| Attacker | Authenticated player |
| Impacted assets | User roles, admin functions, challenge and announcement management |

### Vulnerability before the fix

The self-service profile handler reads `role` from the POST form and writes it directly to the current user's database row. It does not restrict role changes to an administrator or validate that the requested role is safe. A player can submit `role=admin`; the authorization decorator checks the role stored in the database, so the new privilege applies to subsequent requests.

### Reproduction (local app only)

1. Sign in as the demo player `maya`.
2. Submit the profile form with `role=admin` and the account's existing email value.
3. Request an administrator-only route such as `/manage`.

**Expected:** the profile update must preserve the player's role, and administrator-only routes must remain forbidden.

**Before the fix:** the handler updated `users.role` from the submitted value, after which `role_required()` read the changed role from the database. The current handler updates email only and displays the role without accepting it as an editable field.

### Impact

Any authenticated player can grant themselves administrator privileges, access management routes, and perform privileged content operations.

### Remediation

- Remove the role field from the self-service profile form and ignore client-supplied role values.
- Change roles only through an administrator-authorized operation with an explicit role allowlist and audit record.
- Add regression coverage that a player cannot change their role and remains blocked from admin routes.

## F9 — Server-side template injection through `/search`

| Field | Value |
|---|---|
| STRIDE | Elevation of Privilege / Information Disclosure |
| Project severity | Critical |
| Attacker | Authenticated player |
| Impacted assets | Server-side template context, application data, server |

### Vulnerability before the fix

The search handler concatenates the untrusted `q` parameter into an HTML string and passes that string to `page()`. `page()` compiles the string with `render_template_string`, so Jinja syntax supplied in `q` is evaluated as template source. The existing F2/F7 report notes the harmless expression `{{7*7}}` rendering as `49`.

### Reproduction (local app only)

1. Sign in as a normal player.
2. Request `/search?q=%7B%7B7*7%7D%7D`.
3. Observe the evaluated expression in the rendered search field.

**Before the fix:** user input became part of the Jinja source before template compilation, evaluating expressions on the server. The current search route uses a constant template and passes `q` as a variable.

### Scope and impact

The confirmed historical path was `/search`. The prioritization table also listed announcements, but a separate announcement SSTI path was not confirmed by this review. The project severity was Critical; arbitrary server-side code execution was not demonstrated.

### Remediation

- Use a constant template and pass `q` as a template variable, for example `value="{{ q }}"` with `q=q`.
- Do not concatenate request parameters or stored data into strings later compiled as templates.
- Add a regression check showing that `{{7*7}}` appears literally and is not evaluated.

## Review notes

The current handlers include the F3 and F9 remediations. Security regression checks are in [tests/member1_f3_f9/test_f3_f9.py](../../tests/member1_f3_f9/test_f3_f9.py); they assert that a player cannot promote themselves and that Jinja expressions in `q` stay literal. The begin/end source comments credit Ahmed Farouk. The full project suite passed with 45 tests after the test organization update.
