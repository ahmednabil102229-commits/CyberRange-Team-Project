"""Regression tests for F5 (API data exposure)."""
import pytest
import app as cyberrange

ADMIN, MAYA = 1, 2
PUBLISHED, UNPUBLISHED = 1, 3


@pytest.fixture
def flask_app(tmp_path):
    cyberrange.app.config.update(TESTING=True, DATABASE=str(tmp_path / "test.sqlite"))
    with cyberrange.app.app_context():
        cyberrange.setup()
    return cyberrange.app


def client_for(flask_app, user_id):
    client = flask_app.test_client()
    with client.session_transaction() as s:
        s["user_id"] = user_id
    return client


@pytest.fixture
def player(flask_app):
    return client_for(flask_app, MAYA)


def run_sql(flask_app, sql, params=()):
    with flask_app.app_context():
        conn = cyberrange.db()
        conn.execute(sql, params)
        conn.commit()


# ---------- F5 ----------
def test_f5_api_hides_secret_fields(player):
    data = player.get(f"/api/challenge/{PUBLISHED}").get_json()
    assert data["title"] == "Cookie Crumbs"
    assert "flag_hash" not in data
    assert "hint" not in data


@pytest.mark.parametrize("url", [f"/api/challenge/{UNPUBLISHED}", f"/challenge/{UNPUBLISHED}"])
def test_f5_player_cannot_open_unpublished(player, url):
    assert player.get(url).status_code == 404


def test_f5_competition_hides_unpublished(player):
    html = player.get("/competition/1").get_data(as_text=True)
    assert "Cookie Crumbs" in html
    assert "Team Spirit" not in html


def test_f5_admin_can_still_preview_unpublished(flask_app):
    assert client_for(flask_app, ADMIN).get(f"/challenge/{UNPUBLISHED}").status_code == 200
