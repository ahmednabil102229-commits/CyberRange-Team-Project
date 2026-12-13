"""Regression tests for F11: hard-coded SECRET_KEY, debug=True and weak session-cookie flags."""
import os
import sys

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)
import app as app_module  # noqa: E402

_PASSWORDS = {"maya": "MayaPass!2026", "omar": "OmarPass!2026", "sara": "SaraPass!2026", "admin": "AdminPass!2026"}


@pytest.fixture()
def app(tmp_path):
    """Fresh, isolated, seeded app for every test (no conftest.py needed)."""
    flask_app = app_module.app
    (tmp_path / "uploads").mkdir()
    flask_app.config.update(TESTING=True, SECRET_KEY="test-only-secret",
                            DATABASE=str(tmp_path / "test.sqlite"),
                            UPLOAD_FOLDER=str(tmp_path / "uploads"))
    with flask_app.app_context():
        app_module.setup()
    return flask_app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def login(app):
    def _login(username):
        c = app.test_client()
        resp = c.post("/login", data={"identity": username, "password": _PASSWORDS[username]})
        assert resp.status_code in (302, 303), f"login failed for {username}"
        return c
    return _login


@pytest.fixture()
def maya_client(login):
    return login("maya")


@pytest.fixture()
def omar_client(login):
    return login("omar")


@pytest.fixture()
def db_conn(app):
    import sqlite3
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    yield conn
    conn.close()

import ast
import subprocess

ROOT = PROJECT_ROOT
OLD_DEFAULT = "cyberrange-dev-secret-change-me"
SOURCE_PATH = os.environ.get("CYBERRANGE_APP_PATH", os.path.join(ROOT, "app.py"))


def _import_app(**env):
    """Import app.py in a fresh interpreter with a controlled environment and print config values."""
    clean = {k: v for k, v in os.environ.items() if k not in ("SECRET_KEY", "FLASK_DEBUG", "COOKIE_SECURE")}
    clean.update(env)
    code = ("import importlib.util, os, sys; "
            "p=os.environ.get('CYBERRANGE_APP_PATH'); "
            "spec=importlib.util.spec_from_file_location('app',p) if p else importlib.util.find_spec('app'); "
            "app=importlib.util.module_from_spec(spec); sys.modules['app']=app; spec.loader.exec_module(app); "
            "c=app.app.config; "
            "print(c['SECRET_KEY']); print(app.app.debug); print(c['SESSION_COOKIE_SECURE'])")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=clean, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return out.stdout.split("\n")[:3]


def test_F11_source_has_no_known_default_secret():
    assert OLD_DEFAULT not in open(SOURCE_PATH).read()


def test_F11_without_env_secret_key_is_random_and_strong():
    a = _import_app()[0]
    b = _import_app()[0]
    assert a != OLD_DEFAULT and len(a) >= 32
    assert a != b                                   # new random key per process, never a fixed value


def test_F11_secret_key_comes_from_environment():
    assert _import_app(SECRET_KEY="x" * 40)[0] == "x" * 40


def test_F11_debug_is_off_by_default_and_not_hardcoded():
    assert _import_app()[1] == "False"
    tree = ast.parse(open(SOURCE_PATH).read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                assert not (kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True)


def test_F11_debug_can_still_be_enabled_explicitly_for_local_work():
    assert _import_app(FLASK_DEBUG="1")[1] == "True"


def test_F11_session_cookie_has_httponly_samesite_and_secure(client):
    resp = client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    cookie = [h for h in resp.headers.getlist("Set-Cookie") if h.startswith("session=")][0]
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "Secure" in cookie


def test_F11_secure_flag_can_be_relaxed_only_explicitly_for_http_dev():
    assert _import_app()[2] == "True"
    assert _import_app(COOKIE_SECURE="0")[2] == "False"
