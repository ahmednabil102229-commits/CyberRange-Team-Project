import sqlite3

import pytest

from app import app

INJECTION = "zzzz_no_match' OR '1'='1' --"
NO_MATCH = "zzzz_no_match"


def _first_user_id():
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        row = conn.execute("SELECT id FROM users LIMIT 1").fetchone()
    finally:
        conn.close()
    return row[0] if row else None


@pytest.fixture
def client():
    app.config["TESTING"] = True
    uid = _first_user_id()
    if uid is None:
        pytest.skip("no users in DB")
    with app.test_client() as c:
        with c.session_transaction() as s:
            s["user_id"] = uid
            s["role"] = "player"
        yield c


def _count_results(client, q):
    resp = client.get("/search", query_string={"q": q})
    assert resp.status_code == 200
    return resp.data.count(b"/challenge/")


def test_search_sqli_does_not_return_all_challenges(client):
    """F2: a SQL injection payload must behave like a plain no-match search."""
    baseline = _count_results(client, NO_MATCH)
    injected = _count_results(client, INJECTION)
    assert injected == baseline