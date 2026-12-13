"""Security regression tests for F3 (role escalation) and F9 (template injection)."""

from pathlib import Path
import sys

import pytest

# Allow IDE test runners that start in tests/ to import the root-level app.py.
PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Use an isolated database for each test."""
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "test.sqlite"))
    return app.test_client()


def login_as_maya(client):
    response = client.post(
        "/login",
        data={"identity": "maya", "password": "MayaPass!2026"},
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")


def test_f3_player_cannot_promote_self_to_admin(client):
    login_as_maya(client)

    response = client.post(
        "/profile",
        data={"email": "maya@cyberrange.local", "role": "admin"},
    )
    assert response.status_code == 302

    # A player must remain blocked from administrator-only management routes.
    assert client.get("/manage").status_code == 403


def test_f9_search_treats_jinja_expression_as_plain_text(client):
    login_as_maya(client)

    response = client.get("/search", query_string={"q": "{{7*7}}"})
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    # The query must stay literal; it must not be evaluated to 49 by Jinja.
    assert 'value="{{7*7}}"' in html
    assert 'value="49"' not in html
