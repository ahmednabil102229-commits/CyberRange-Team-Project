import pytest
import app as cr

PAYLOAD = "<img src=x onerror=alert(1)>"

@pytest.mark.parametrize("sql, url", [
    ("UPDATE announcements SET title=?", "/dashboard"),
    ("UPDATE announcements SET body=?", "/dashboard"),
    ("UPDATE challenges SET description=? WHERE id=1", "/challenge/1"),
    ("UPDATE challenges SET description=? WHERE id=1", "/competition/1"),
    ("UPDATE challenges SET title=? WHERE id=1", "/competition/1"),
    ("UPDATE challenges SET title=? WHERE id=1", "/manage"),
    ("UPDATE teams SET name=? WHERE id=1", "/team/1"),
    ("UPDATE teams SET name=? WHERE id=1", "/leaderboard/1"),
    ("UPDATE users SET username=? WHERE id=2", "/team/1"),
])
def test_f8_stored_data_is_escaped(tmp_path, sql, url):
    cr.app.config.update(TESTING=True, DATABASE=str(tmp_path / "t.sqlite"))
    with cr.app.app_context():
        cr.setup()
        conn = cr.db()
        conn.execute(sql, (PAYLOAD,))
        conn.commit()
    client = cr.app.test_client()
    with client.session_transaction() as s:
        s["user_id"] = 1
    response = client.get(url)
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert PAYLOAD not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
