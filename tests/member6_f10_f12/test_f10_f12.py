"""Security regression checks for Member 6 findings F10 (CSRF) and F12 (rate limits)."""

import pytest

import app as cyberrange


@pytest.fixture
def player_client(tmp_path, monkeypatch):
    monkeypatch.setitem(cyberrange.app.config, "TESTING", True)
    monkeypatch.setitem(cyberrange.app.config, "SECRET_KEY", "test-only-secret")
    monkeypatch.setitem(cyberrange.app.config, "DATABASE", str(tmp_path / "test.sqlite"))
    monkeypatch.setitem(cyberrange.app.config, "SESSION_COOKIE_SECURE", False)

    client = cyberrange.app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = 2  # demo player maya
    return client


def test_f10_join_team_post_without_csrf_token_is_rejected(player_client, monkeypatch):
    monkeypatch.setitem(cyberrange.app.config, "CSRF_PROTECT_TESTING", True)
    response = player_client.post(
        "/team/join",
        data={"team_id": "2", "invite_code": "PACKET-2026"},
        headers={"Origin": "https://attacker.example"},
    )

    assert response.status_code in (400, 403)
    with cyberrange.app.app_context():
        membership = cyberrange.db().execute(
            "SELECT 1 FROM members WHERE team_id=? AND user_id=?",
            (2, 2),
        ).fetchone()
    assert membership is None


def test_f12_repeated_failed_logins_are_throttled(player_client, monkeypatch):
    monkeypatch.setitem(cyberrange.app.config, "CSRF_PROTECT_TESTING", False)
    monkeypatch.setitem(cyberrange.app.config, "RATE_LIMIT_TESTING", True)
    responses = [
        player_client.post(
            "/login",
            data={"identity": "unknown-rate-test", "password": "wrong"},
        )
        for _ in range(10)
    ]

    assert any(response.status_code == 429 for response in responses)
