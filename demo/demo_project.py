"""Run a safe, project-wide security walkthrough against the current app."""

from __future__ import annotations

import importlib.util
import io
import re
import sqlite3
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TOKEN_PATTERN = re.compile(r'name="csrf_token" value="([^"]+)"')
XSS_MARKUP = '<img src=x onerror=alert(1)>'


def load_application():
    """Load the repository app as an isolated module for this walkthrough."""
    spec = importlib.util.spec_from_file_location("cyberrange_demo_app", ROOT / "app.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(finding_id: str, title: str, condition: bool, detail: str) -> None:
    result = "PASS" if condition else "FAIL"
    print(f"[{result}] {finding_id} - {title}: {detail}")
    if not condition:
        raise AssertionError(f"{finding_id} did not produce the expected result")


def make_client(app, address: str):
    client = app.test_client()
    client.environ_base["REMOTE_ADDR"] = address
    return client


def csrf_token(client, path: str) -> str:
    response = client.get(path)
    if response.status_code != 200:
        raise RuntimeError(f"GET {path} returned HTTP {response.status_code}")
    match = TOKEN_PATTERN.search(response.get_data(as_text=True))
    if not match:
        raise RuntimeError(f"No CSRF token was rendered by {path}")
    return match.group(1)


def login(client, identity: str, password: str) -> None:
    token = csrf_token(client, "/login")
    response = client.post(
        "/login",
        data={"identity": identity, "password": password, "csrf_token": token},
    )
    if response.status_code != 302:
        raise RuntimeError(f"Login for {identity} returned HTTP {response.status_code}")


def run_demo() -> None:
    app_module = load_application()
    app = app_module.app

    with tempfile.TemporaryDirectory(prefix="cyberrange-demo-") as temp_name:
        temp_dir = Path(temp_name)
        upload_dir = temp_dir / "uploads"
        upload_dir.mkdir()
        app.config.update(
            TESTING=True,
            SECRET_KEY="demo-only-randomized-key",
            DATABASE=str(temp_dir / "cyberrange-demo.sqlite"),
            UPLOAD_FOLDER=str(upload_dir),
            SESSION_COOKIE_SECURE=True,
            CSRF_PROTECT_TESTING=True,
            RATE_LIMIT_TESTING=True,
            RATE_LIMIT_RULES={
                "login": (100, 60),
                "register": (100, 3600),
                "submit": (100, 60),
                "join_team": (100, 60),
            },
        )

        print("CyberRange project-wide security walkthrough")
        print("Scope: current app.py; local Flask test clients; temporary database and upload folder")
        print("Network: no external host is contacted")

        # F1: an SQL expression in the login identity is treated as data.
        f1_client = make_client(app, "10.20.0.1")
        f1_token = csrf_token(f1_client, "/login")
        f1 = f1_client.post(
            "/login",
            data={
                "identity": "' OR '1'='1' --",
                "password": "AdminPass!2026",
                "csrf_token": f1_token,
            },
        )
        check("F1", "Login SQL injection", f1.status_code == 200 and b"Invalid credentials" in f1.data,
              f"injection identity rejected with HTTP {f1.status_code}")

        player = make_client(app, "10.20.0.2")
        login(player, "maya", "MayaPass!2026")

        # F2: the search payload does not expand the query result set.
        f2_payload = "zzzz_no_match' OR '1'='1' --"
        f2 = player.get("/search", query_string={"q": f2_payload})
        f2_html = f2.get_data(as_text=True)
        check("F2", "Search SQL injection", f2.status_code == 200 and "<li><a href=/challenge/" not in f2_html,
              f"no challenge rows returned with HTTP {f2.status_code}")

        # F3: a player-supplied role is ignored and the management route remains blocked.
        f3_token = csrf_token(player, "/profile")
        f3_update = player.post(
            "/profile",
            data={"csrf_token": f3_token, "role": "admin", "email": "maya@cyberrange.local"},
        )
        f3_manage = player.get("/manage")
        check("F3", "Profile role escalation", f3_update.status_code == 302 and f3_manage.status_code == 403,
              f"player role remained unprivileged; /manage returned HTTP {f3_manage.status_code}")

        # F4: a team member cannot read another team's activity.
        f4 = player.get("/api/team/2/activity")
        check("F4", "Team activity authorization", f4.status_code == 404,
              f"non-member access denied with HTTP {f4.status_code}")

        # F5: private challenge data and unpublished challenges are withheld.
        f5_public = player.get("/api/challenge/1")
        f5_data = f5_public.get_json() or {}
        f5_unpublished = player.get("/api/challenge/3")
        f5_safe = not ({"flag_hash", "hint"} & f5_data.keys()) and f5_unpublished.status_code == 404
        check("F5", "Challenge API data exposure", f5_public.status_code == 200 and f5_safe,
              f"private fields omitted; unpublished challenge returned HTTP {f5_unpublished.status_code}")

        # F6: solving the same challenge twice awards one solve record.
        f6_token = csrf_token(player, "/challenge/1")
        f6_responses = [
            player.post("/submit/1", data={"csrf_token": f6_token, "flag": "flag{cookie_crumbs}"})
            for _ in range(2)
        ]
        connection = sqlite3.connect(app.config["DATABASE"])
        try:
            solve_count = connection.execute(
                "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1"
            ).fetchone()[0]
        finally:
            connection.close()
        check("F6", "Duplicate solve protection", solve_count == 1 and all(r.status_code == 302 for r in f6_responses),
              f"two correct submissions produced {solve_count} solve record")

        # F7: traversal-like names are stored inside the upload directory and unsafe extensions fail.
        author = make_client(app, "10.20.0.7")
        login(author, "sara", "SaraPass!2026")
        f7_token = csrf_token(author, "/manage/new")
        safe_upload = author.post(
            "/manage/new",
            data={
                "csrf_token": f7_token,
                "title": "Local security demonstration",
                "category": "Web",
                "description": "Temporary demo content",
                "flag": "flag{local_demo}",
                "file": (io.BytesIO(b"local demonstration only"), "../demo-evidence.txt"),
            },
            content_type="multipart/form-data",
        )
        saved_files = list(upload_dir.iterdir())
        upload_contained = (
            len(saved_files) == 1
            and saved_files[0].resolve().parent == upload_dir.resolve()
            and ".." not in saved_files[0].name
        )
        unsafe_upload = author.post(
            "/manage/new",
            data={
                "csrf_token": f7_token,
                "title": "Rejected executable",
                "category": "Web",
                "description": "Temporary demo content",
                "flag": "flag{rejected}",
                "file": (io.BytesIO(b"not executable"), "shell.py"),
            },
            content_type="multipart/form-data",
        )
        check("F7", "Upload path and type validation",
              safe_upload.status_code == 302 and upload_contained and unsafe_upload.status_code == 400,
              f"stored file stayed inside uploads; .py upload returned HTTP {unsafe_upload.status_code}")

        # F8: stored markup appears as escaped text.
        with app.app_context():
            app_module.db().execute("UPDATE announcements SET body=? WHERE id=1", (XSS_MARKUP,))
            app_module.db().commit()
        f8_html = player.get("/dashboard").get_data(as_text=True)
        check("F8", "Stored cross-site scripting", XSS_MARKUP not in f8_html
              and "&lt;img src=x onerror=alert(1)&gt;" in f8_html,
              "stored markup was HTML-escaped")

        # F9: Jinja syntax in a search query stays literal text.
        f9 = player.get("/search", query_string={"q": "{{7*7}}"})
        f9_html = f9.get_data(as_text=True)
        check("F9", "Search template injection", f9.status_code == 200
              and 'value="{{7*7}}"' in f9_html and 'value="49"' not in f9_html,
              "harmless arithmetic expression stayed unevaluated")

        # F10: unsafe requests require a session token, and logout is POST-only.
        csrf_client = make_client(app, "10.20.0.10")
        initial_token = csrf_token(csrf_client, "/login")
        tokenless_login = csrf_client.post(
            "/login", data={"identity": "maya", "password": "MayaPass!2026"}
        )
        valid_login = csrf_client.post(
            "/login",
            data={"identity": "maya", "password": "MayaPass!2026", "csrf_token": initial_token},
        )
        rotated_token = csrf_token(csrf_client, "/profile")
        tokenless_profile = csrf_client.post("/profile", data={"email": "attacker@example.test"})
        get_logout = csrf_client.get("/logout")
        valid_logout = csrf_client.post("/logout", data={"csrf_token": rotated_token})
        with csrf_client.session_transaction() as session_data:
            logged_out = "user_id" not in session_data
        check("F10", "CSRF and logout protection",
              tokenless_login.status_code == 400 and valid_login.status_code == 302
              and initial_token != rotated_token and tokenless_profile.status_code == 400
              and get_logout.status_code == 405 and valid_logout.status_code == 302 and logged_out,
              "tokenless POST rejected; token rotated; GET logout blocked; protected logout accepted")

        # F11: debug is off, the known development key is absent, and cookie flags are explicit.
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        f11_safe = (
            "cyberrange-dev-secret-change-me" not in source
            and app.debug is False
            and app.config.get("SESSION_COOKIE_HTTPONLY") is True
            and app.config.get("SESSION_COOKIE_SAMESITE") == "Lax"
            and app.config.get("SESSION_COOKIE_SECURE") is True
        )
        check("F11", "Application and session configuration", f11_safe,
              "debug off; no known fallback key; HttpOnly, SameSite=Lax and Secure enabled")

        # F12: short demo-only limits make all protected endpoint budgets visible.
        app.config["RATE_LIMIT_RULES"] = {
            "login": (2, 60),
            "register": (2, 3600),
            "submit": (2, 60),
            "join_team": (2, 60),
        }

        login_codes = []
        login_retry_after = None
        for _ in range(3):
            rate_client = make_client(app, "10.20.0.12")
            token = csrf_token(rate_client, "/login")
            response = rate_client.post(
                "/login",
                data={"identity": "unknown-demo-user", "password": "incorrect", "csrf_token": token},
            )
            login_codes.append(response.status_code)
            login_retry_after = response.headers.get("Retry-After") or login_retry_after

        registration_codes = []
        for index in range(3):
            register_client = make_client(app, "10.20.0.12")
            token = csrf_token(register_client, "/register")
            response = register_client.post(
                "/register",
                data={
                    "username": f"rate_demo_{index}",
                    "email": f"rate_demo_{index}@example.test",
                    "password": "DemoPassword!2026",
                    "csrf_token": token,
                },
            )
            registration_codes.append(response.status_code)

        rate_player = make_client(app, "10.20.0.12")
        with rate_player.session_transaction() as session_data:
            session_data["user_id"] = 2
        rate_submit_token = csrf_token(rate_player, "/challenge/2")
        submit_codes = [
            rate_player.post(
                "/submit/2", data={"csrf_token": rate_submit_token, "flag": "wrong-demo-flag"}
            ).status_code
            for _ in range(3)
        ]
        join_codes = [
            rate_player.post(
                "/team/join",
                data={"csrf_token": rate_submit_token, "team_id": "2", "invite_code": "wrong-demo-code"},
            ).status_code
            for _ in range(3)
        ]
        rate_limit_ok = (
            login_codes == [200, 200, 429]
            and registration_codes == [302, 302, 429]
            and submit_codes == [302, 302, 429]
            and join_codes == [302, 302, 429]
            and login_retry_after is not None
            and int(login_retry_after) > 0
        )
        check("F12", "Sensitive-action rate limits", rate_limit_ok,
              f"login {login_codes}; registration {registration_codes}; flags {submit_codes}; invites {join_codes}; "
              f"Retry-After={login_retry_after}")

    print("\nWalkthrough complete. Temporary database and upload data were removed.")


if __name__ == "__main__":
    run_demo()
