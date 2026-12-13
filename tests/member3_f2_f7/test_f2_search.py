import sqlite3

import pytest

from app import app, SCHEMA

INJECTION = "zzzz_no_match' OR '1'='1' --"
NO_MATCH = "zzzz_no_match"
RESULT_MARKER = b"<li><a href=/challenge/"


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test.sqlite"
    monkeypatch.setitem(app.config, "DATABASE", str(db_path))
    app.config["TESTING"] = True

    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    conn.execute(
        "INSERT INTO users(id, username, email, password_hash, role) "
        "VALUES (1, 'tester', 'tester@example.com', 'x', 'player')"
    )
    conn.execute(
        "INSERT INTO challenges(id, title, category, points, flag_hash) "
        "VALUES (1, 'Alpha Web', 'web', 100, 'h1')"
    )
    conn.execute(
        "INSERT INTO challenges(id, title, category, points, flag_hash) "
        "VALUES (2, 'Beta Crypto', 'crypto', 200, 'h2')"
    )
    conn.commit()
    conn.close()

    with app.test_client() as c:
        with c.session_transaction() as s:
            s["user_id"] = 1
            s["role"] = "player"
        yield c


def _count_results(client, q):
    resp = client.get("/search", query_string={"q": q})
    assert resp.status_code == 200
    return resp.data.count(RESULT_MARKER)


def test_search_works_normally(client):
    assert _count_results(client, "Alpha") == 1


def test_search_sqli_does_not_return_all_challenges(client):
    """F2: a SQL injection payload must behave like a plain no-match search."""
    assert _count_results(client, NO_MATCH) == 0
    assert _count_results(client, INJECTION) == 0