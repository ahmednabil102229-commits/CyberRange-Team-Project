"""Regression tests for F6: a team must receive the points of a challenge only once,
even when the correct flag is submitted repeatedly or by parallel requests."""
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

import threading

FLAG = "flag{cookie_crumbs}"      # challenge 1 (100 points); maya is in team 1


def _solves(db_conn):
    return db_conn.execute("SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1").fetchone()[0]


def _score(db_conn):
    return db_conn.execute("SELECT COALESCE(SUM(points_awarded),0) FROM solves WHERE team_id=1").fetchone()[0]


def test_F6_single_correct_submission_awards_points_once(maya_client, db_conn):
    maya_client.post("/submit/1", data={"flag": FLAG})
    assert _solves(db_conn) == 1 and _score(db_conn) == 100


def test_F6_resubmitting_correct_flag_does_not_award_again(maya_client, db_conn):
    for _ in range(3):
        maya_client.post("/submit/1", data={"flag": FLAG})
    assert _solves(db_conn) == 1 and _score(db_conn) == 100


def test_F6_parallel_correct_submissions_award_points_once(app, login, db_conn):
    clients = [login("maya") for _ in range(10)]
    barrier = threading.Barrier(len(clients))

    def fire(c):
        barrier.wait()
        c.post("/submit/1", data={"flag": FLAG})

    threads = [threading.Thread(target=fire, args=(c,)) for c in clients]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert _solves(db_conn) == 1 and _score(db_conn) == 100


def test_F6_wrong_flag_awards_nothing_and_is_still_logged(maya_client, db_conn):
    maya_client.post("/submit/1", data={"flag": "flag{nope}"})
    assert _solves(db_conn) == 0
    assert db_conn.execute("SELECT COUNT(*) FROM submissions WHERE is_correct=0").fetchone()[0] == 1


def test_F6_different_challenges_still_score_separately(maya_client, db_conn):
    maya_client.post("/submit/1", data={"flag": FLAG})
    maya_client.post("/submit/2", data={"flag": "flag{metadata_matters}"})
    assert _score(db_conn) == 250


def test_F6_other_team_can_still_solve_same_challenge(maya_client, omar_client, db_conn):
    maya_client.post("/submit/1", data={"flag": FLAG})
    omar_client.post("/submit/1", data={"flag": FLAG})
    assert db_conn.execute("SELECT COUNT(*) FROM solves WHERE challenge_id=1").fetchone()[0] == 2


def test_F6_duplicate_rows_are_cleaned_when_database_is_upgraded(app, db_conn):
    """An existing database that already holds duplicate solves must not break the app after the fix."""
    db_conn.execute("DROP INDEX IF EXISTS idx_solves_team_challenge")
    db_conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,1,100),(1,1,100)")
    db_conn.commit()
    client = app.test_client()
    assert client.get("/login").status_code == 200      # setup() runs the migration
    assert _solves(db_conn) == 1
