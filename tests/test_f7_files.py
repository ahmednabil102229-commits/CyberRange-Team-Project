import io

import pytest

from app import app, SCHEMA


@pytest.fixture
def client(tmp_path, monkeypatch):
    uploads = tmp_path / "instance" / "uploads"
    uploads.mkdir(parents=True)
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "test.sqlite"))
    monkeypatch.setitem(app.config, "UPLOAD_FOLDER", str(uploads))
    app.config["TESTING"] = True

    with app.app_context():
        import sqlite3
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.executescript(SCHEMA)
        conn.execute(
            "INSERT INTO users(id, username, email, password_hash, role) "
            "VALUES (1, 'author', 'a@example.com', 'x', 'author')"
        )
        conn.commit()
        conn.close()

    with app.test_client() as c:
        with c.session_transaction() as s:
            s["user_id"] = 1
        yield c


def _upload(client, filename):
    return client.post(
        "/manage/new",
        data={"title": "t", "flag": "f", "file": (io.BytesIO(b"test"), filename)},
        content_type="multipart/form-data",
    )


def test_download_cannot_escape_upload_folder(client, tmp_path):
    (tmp_path / "instance" / "secret.txt").write_text("TOP-SECRET")
    resp = client.get("/challenge-file/%2e%2e/secret.txt")
    assert resp.status_code == 404
    assert b"TOP-SECRET" not in resp.data


def test_upload_cannot_escape_upload_folder(client, tmp_path):
    _upload(client, "../escaped.txt")
    assert not (tmp_path / "instance" / "escaped.txt").exists()


def test_upload_rejects_dangerous_type(client, tmp_path):
    resp = _upload(client, "shell.py")
    assert resp.status_code == 400
    assert not list((tmp_path / "instance" / "uploads").iterdir())


def test_valid_upload_and_download_still_work(client, tmp_path):
    assert _upload(client, "notes.txt").status_code == 302
    saved = list((tmp_path / "instance" / "uploads").iterdir())
    assert len(saved) == 1
    resp = client.get("/challenge-file/" + saved[0].name)
    assert resp.status_code == 200
    assert resp.data == b"test"
