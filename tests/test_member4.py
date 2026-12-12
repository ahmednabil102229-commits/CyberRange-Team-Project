import pytest

from app import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Use an isolated SQLite database for every test."""
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "test.sqlite"))
    return app.test_client()


def login(client, identity, password):
    return client.post(
        "/login",
        data={"identity": identity, "password": password},
        follow_redirects=False,
    )


def test_login_page_loads(client):
    response = client.get("/login")
    assert response.status_code == 200


def test_login_accepts_valid_credentials(client):
    response = login(client, "maya", "MayaPass!2026")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")


def test_login_rejects_sql_injection_payload(client):
    # This input used to alter the WHERE clause when interpolated into SQL.
    response = login(client, "' OR '1'='1' --", "AdminPass!2026")
    assert response.status_code == 200
    assert b"Invalid credentials" in response.data


def test_team_member_can_view_own_team_activity(client):
    login(client, "maya", "MayaPass!2026")  # Maya belongs to team 1.
    response = client.get("/api/team/1/activity")
    assert response.status_code == 200
    assert response.is_json


def test_user_cannot_view_another_teams_activity(client):
    login(client, "maya", "MayaPass!2026")  # Maya does not belong to team 2.
    response = client.get("/api/team/2/activity")
    assert response.status_code == 404


def test_unknown_team_activity_returns_not_found(client):
    login(client, "maya", "MayaPass!2026")
    response = client.get("/api/team/9999/activity")
    assert response.status_code == 404
