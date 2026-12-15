import hmac, os, secrets, sqlite3, uuid
from collections import defaultdict, deque
from functools import wraps
from math import ceil
from threading import Lock
from time import monotonic
from flask import Flask, Response, g, request, session, redirect, url_for, flash, jsonify, abort, send_from_directory, render_template_string, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# BEGIN F10/F12 protection dependencies by Ahmed Farouk (Member 6).
# These built-in Python modules support the inline CSRF and rate-limit checks below.
# END F10/F12 protection dependencies (Ahmed Farouk, Member 6).

# BEGIN F10/F12 protections by Ahmed Farouk (Member 6).
DEFAULT_RATE_LIMITS = {
    "login": (5, 60),       # 5 attempts per minute per IP
    "register": (5, 3600),  # 5 registrations per hour per IP
    "submit": (20, 60),     # 20 flag submissions per minute per IP
    "join_team": (10, 60),  # 10 invite-code attempts per minute per IP
}


def csrf_token():
    """Return a stable random CSRF token for the current session."""
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _reject_invalid_csrf_request():
    if request.method in {"GET", "HEAD", "OPTIONS", "TRACE"}:
        return None

    # Keep ordinary unit tests compatible; the F10 regression test opts in.
    if current_app.testing and not current_app.config.get("CSRF_PROTECT_TESTING", False):
        return None

    expected = session.get("_csrf_token")
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not expected or not provided or not hmac.compare_digest(expected, provided):
        abort(400, description="A valid CSRF token is required.")


def configure_csrf_protection(app):
    """Install token generation and checks on unsafe HTTP methods."""
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.before_request(_reject_invalid_csrf_request)


def configure_rate_limiting(app, _db=None):
    """Limit login, flag-submit, and team-invite POSTs by client IP."""
    lock = Lock()
    attempts = defaultdict(deque)

    @app.before_request
    def enforce_sensitive_action_limits():
        if request.method != "POST":
            return None
        if current_app.testing and not current_app.config.get("RATE_LIMIT_TESTING", False):
            return None

        rules = current_app.config.get("RATE_LIMIT_RULES", DEFAULT_RATE_LIMITS)
        rule = rules.get(request.endpoint)
        if not rule:
            return None

        limit, window_seconds = rule
        now = monotonic()
        # Include the configured database path so isolated test apps don't share buckets.
        key = (str(current_app.config.get("DATABASE", "")), request.endpoint,
               request.remote_addr or "unknown")
        with lock:
            bucket = attempts[key]
            while bucket and now - bucket[0] >= window_seconds:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, ceil(window_seconds - (now - bucket[0])))
                return Response(
                    "Too many requests. Please wait before trying again.\n",
                    status=429,
                    headers={"Retry-After": str(retry_after)},
                    mimetype="text/plain",
                )
            bucket.append(now)

        return None
# END F10/F12 protections (Ahmed Farouk, Member 6).

app = Flask(__name__)
# BEGIN F11 finding documentation by Hossam Samir: this configuration
# removes the committed fallback key and makes the session-cookie policy explicit.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Secure by default; for plain-http local demos only: COOKIE_SECURE=0
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") != "0",
)
# END F11 key and cookie-policy remediation evidence (Hossam Samir).
app.config["DATABASE"] = os.path.join(app.root_path, "instance", "cyberrange.sqlite")
# BEGIN F7 upload safeguards documented by Ahmed Sayed.
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "zip", "pcap"}
# END F7 upload safeguards (Ahmed Sayed).

LAYOUT = """
<!doctype html><html><head><title>CyberRange CTF</title>
<style>
body{background:#101722;color:#e8eef7;font:16px Arial;margin:35px auto;max-width:1000px;padding:0 20px}
a{color:#65d6c5;margin-right:12px} input,textarea,select{display:block;margin:8px 0 16px;padding:10px;width:95%;background:#172333;color:white;border:1px solid #52647b}
button{padding:10px 16px;background:#55cdbb;border:0;border-radius:5px;cursor:pointer}
.card{background:#1b293a;border:1px solid #30445c;padding:18px;border-radius:10px;margin:12px 0}
small,.muted{color:#a9b7c8}.flash{background:#493c22;padding:10px;margin:10px 0}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #34475e;text-align:left}
</style></head><body>
<nav><a href="/dashboard">CyberRange</a><a href="/profile">Profile</a>
<form method="post" action="/logout" style="display:inline;margin:0">
  <!-- BEGIN F10 token field by Ahmed Farouk (Member 6). -->
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button type="submit">Logout</button>
  <!-- END F10 token field (Ahmed Farouk, Member 6). -->
</form></nav>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
{{ body|safe }}
</body></html>
"""

# BEGIN F8 stored-XSS escaping documented by Abdelrahman Rashad: pass stored
# values as template variables so Jinja escapes them; do not mark them safe.
def page(body, **kwargs):
    return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))
# END F8 template-variable rendering (Abdelrahman Rashad).

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'player');
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, name TEXT UNIQUE, captain_id INTEGER,
 invite_code TEXT);
CREATE TABLE IF NOT EXISTS members(team_id INTEGER, user_id INTEGER, member_role TEXT DEFAULT 'member',
 PRIMARY KEY(team_id,user_id));
CREATE TABLE IF NOT EXISTS competitions(id INTEGER PRIMARY KEY, name TEXT, description TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS challenges(id INTEGER PRIMARY KEY, competition_id INTEGER, title TEXT,
 category TEXT, description TEXT, points INTEGER, flag_hash TEXT, hint TEXT, file_name TEXT,
 is_published INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, user_id INTEGER, team_id INTEGER,
 challenge_id INTEGER, submitted_flag TEXT, is_correct INTEGER, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS solves(id INTEGER PRIMARY KEY, team_id INTEGER, challenge_id INTEGER,
 points_awarded INTEGER, solved_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT, body TEXT);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn: conn.close()

def setup():
    conn = db()
    conn.executescript(SCHEMA)
    # F6: a team may solve a challenge only once. The database enforces it, so parallel requests
    # cannot slip past an application-level check. Old duplicate rows are removed before the index is built.
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_solves_team_challenge'").fetchone():
        conn.execute("DELETE FROM solves WHERE id NOT IN (SELECT MIN(id) FROM solves GROUP BY team_id, challenge_id)")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_solves_team_challenge ON solves(team_id, challenge_id)")
        conn.commit()
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo = [
            ("admin","admin@cyberrange.local","AdminPass!2026","admin"),
            ("maya","maya@cyberrange.local","MayaPass!2026","player"),
            ("omar","omar@cyberrange.local","OmarPass!2026","player"),
            ("sara","sara@cyberrange.local","SaraPass!2026","author")
        ]
        for u,e,p,r in demo:
            conn.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                         (u,e,generate_password_hash(p),r))
        conn.execute("INSERT INTO teams VALUES(1,'NullPointers',2,'NULL-2026')")
        conn.execute("INSERT INTO teams VALUES(2,'PacketPirates',3,'PACKET-2026')")
        conn.execute("INSERT INTO members VALUES(1,2,'captain')")
        conn.execute("INSERT INTO members VALUES(2,3,'captain')")
        conn.execute("INSERT INTO competitions VALUES(1,'Winter CTF','Practice competition for web, crypto, forensics and reversing.','open')")
        for title,cat,desc,pts,flag,hint,pub in [
            ("Cookie Crumbs","Web","Inspect how identity and session state are handled.",100,"flag{cookie_crumbs}","What does the browser send on every request?",1),
            ("Hidden in Plain Sight","Forensics","Download the evidence bundle and inspect its metadata.",150,"flag{metadata_matters}","Look beyond the visible file contents.",1),
            ("Team Spirit","Web","A challenge about team membership and access boundaries.",200,"flag{teams_need_boundaries}","Compare the UI with what the server enforces.",0),
            ("The Scorekeeper","Business Logic","One successful solve should count once.",250,"flag{one_solve_one_score}","Think about simultaneous requests.",0)
        ]:
            conn.execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published)
                            VALUES(1,?,?,?,?,?,?,?)""",
                         (title,cat,desc,pts,generate_password_hash(flag),hint,pub))
        conn.execute("INSERT INTO announcements VALUES(1,1,'Welcome to Winter CTF','Welcome! Read the rules before submitting flags.')")
        conn.commit()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("user_id"): return redirect("/login")
            row = db().execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
            if not row or row["role"] not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

def is_staff():
    row = db().execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return bool(row) and row["role"] in ("admin", "author")

# BEGIN F5 unpublished-challenge access check documented by Abdelrahman Rashad.
def get_visible_challenge(cid):
    c = db().execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
    if not c or (not c["is_published"] and not is_staff()): abort(404)
    return c
# END F5 challenge visibility check (Abdelrahman Rashad).

@app.before_request
def initialize():
    setup()

# BEGIN F10/F12 request protections by Ahmed Farouk (Member 6).
configure_csrf_protection(app)
configure_rate_limiting(app, db)
# END F10/F12 request protections (Ahmed Farouk, Member 6).

@app.route("/")
def index(): return redirect("/dashboard" if session.get("user_id") else "/login")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        email=request.form.get("email","").strip()
        password=request.form.get("password","")
        if len(username)<3 or len(password)<8:
            flash("Username or password does not meet requirements."); return redirect("/register")
        try:
            cur=db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (username,email,generate_password_hash(password)))
            db().commit()
            # BEGIN F10 session-token rotation by Ahmed Farouk (Member 6).
            session.pop("_csrf_token", None)
            # END F10 session-token rotation (Ahmed Farouk, Member 6).
            session["user_id"]=cur.lastrowid
            return redirect("/dashboard")
        except Exception:
            flash("Registration failed."); return redirect("/register")
    return page("""<h1>Create player account</h1><form method=post>
      <!-- BEGIN F10 token field by Ahmed Farouk (Member 6). -->
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <!-- END F10 token field (Ahmed Farouk, Member 6). -->
      Username<input name=username><Email><input name=email><label>Password</label><input name=password type=password>
      <button>Create account</button></form>""")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        identity=request.form.get("identity","").strip()
        password=request.form.get("password","")
        # Search by username or email.
        # BEGIN F1 SQL injection fix documented by Ahmed Nabil: bind identity as data.
        user = db().execute(
       "SELECT * FROM users WHERE username = ? OR email = ?",
        (identity, identity)
          ).fetchone()
        # END F1 parameterized login query (Ahmed Nabil).
        if user and check_password_hash(user["password_hash"],password):
            # BEGIN F10 session-token rotation by Ahmed Farouk (Member 6).
            session.pop("_csrf_token", None)
            # END F10 session-token rotation (Ahmed Farouk, Member 6).
            session["user_id"]=user["id"]; session["role"]=user["role"]
            return redirect("/dashboard")
        flash("Invalid credentials.")
    return page("""<h1>Sign in to CyberRange</h1><form method=post>
      <!-- BEGIN F10 token field by Ahmed Farouk (Member 6). -->
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <!-- END F10 token field (Ahmed Farouk, Member 6). -->
      <label>Username or email</label><input name=identity>
      <label>Password</label><input name=password type=password><button>Sign in</button></form>
      <p>Demo: admin / AdminPass!2026 · maya / MayaPass!2026 · omar / OmarPass!2026 · sara / SaraPass!2026</p>
      <a href=/register>Register</a>""")

# BEGIN F10 logout CSRF remediation by Ahmed Farouk (Member 6).
@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")
# END F10 logout CSRF remediation (Ahmed Farouk, Member 6).

@app.route("/dashboard")
@login_required
def dashboard():
    comps=db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns=db().execute("SELECT announcements.*,users.username author FROM announcements JOIN users ON users.id=announcements.author_id ORDER BY id DESC").fetchall()
    return page("""<h1>CyberRange Operations Hub</h1><p>Welcome, {{uid}}</p>
      {% for c in comps %}<div class=card><h2>{{c.name}}</h2><p>{{c.description}}</p><a href=/competition/{{c.id}}>Open competition</a> <a href=/leaderboard/{{c.id}}>Leaderboard</a></div>{% endfor %}
      {% for a in anns %}<div class=card><h3>{{a.title}}</h3><div>{{a.body}}</div><small>By {{a.author}}</small></div>{% endfor %}""",
      uid=session.get("user_id"), comps=comps, anns=anns)

@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp=db().execute("SELECT * FROM competitions WHERE id=?",(cid,)).fetchone()
    if not comp: abort(404)
    # BEGIN F5 published-challenge filtering documented by Abdelrahman Rashad.
    rows=db().execute("SELECT id,title,category,points,description FROM challenges WHERE competition_id=? AND (is_published=1 OR ?)",
                      (cid,is_staff())).fetchall()
    # END F5 published-challenge filtering (Abdelrahman Rashad).
    return page("""<h1>{{comp.name}}</h1><p>{{comp.description}}</p>
      {% for c in rows %}<div class=card><h3>{{c.title}}</h3><p>{{c.category}} · {{c.points}} points</p><p>{{c.description}}</p><a href=/challenge/{{c.id}}>Open challenge</a></div>{% endfor %}""",
      comp=comp, rows=rows)

@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    c=get_visible_challenge(challenge_id)
    return page("""<h1>{{c.title}}</h1><p>{{c.category}} · {{c.points}} points</p>
      <div class=card>{{c.description}}</div>
      <details><summary>Hint</summary><p>{{c.hint}}</p></details>
      {% if c.file_name %}<a href="/challenge-file/{{c.file_name}}">Download challenge file</a>{% endif %}
      <form method=post action="/submit/{{c.id}}">
      <!-- BEGIN F10 token field by Ahmed Farouk (Member 6). -->
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <!-- END F10 token field (Ahmed Farouk, Member 6). -->
      <label>Flag</label><input name=flag><button>Submit flag</button></form>""", c=c)

# BEGIN F6 finding documented by Hossam Samir: the unique database
# index and idempotent insert below enforce one solve per team and challenge.
@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    conn=db(); c=conn.execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c: abort(404)
    team=conn.execute("SELECT t.* FROM teams t JOIN members m ON m.team_id=t.id WHERE m.user_id=? LIMIT 1",(session["user_id"],)).fetchone()
    if not team: flash("Join a team first."); return redirect(f"/challenge/{challenge_id}")
    flag=request.form.get("flag","").strip()
    correct=check_password_hash(c["flag_hash"],flag)
    conn.execute("INSERT INTO submissions(user_id,team_id,challenge_id,submitted_flag,is_correct) VALUES(?,?,?,?,?)",
                 (session["user_id"],team["id"],challenge_id,flag[:250],int(correct)))
    if correct:
        # F6: INSERT OR IGNORE + unique index = at most one solve per team and challenge, even under parallel requests
        cur=conn.execute("INSERT OR IGNORE INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
                         (team["id"],challenge_id,c["points"]))
        flash("Correct flag! Points added." if cur.rowcount==1 else "Correct flag, but your team already solved this challenge.")
    else: flash("Incorrect flag.")
    conn.commit()
    return redirect(f"/challenge/{challenge_id}")
# END F6 duplicate-solve evidence (Hossam Samir).

@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    rows=db().execute("""SELECT t.name,COALESCE(SUM(s.points_awarded),0) score FROM teams t
      LEFT JOIN solves s ON s.team_id=t.id GROUP BY t.id ORDER BY score DESC""").fetchall()
    return page("""<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>
      {% for r in rows %}<tr><td>{{r.name}}</td><td>{{r.score}}</td></tr>{% endfor %}</table>""", rows=rows)

@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t: abort(404)
    members=db().execute("SELECT users.username,members.member_role FROM members JOIN users ON users.id=members.user_id WHERE members.team_id=?",(team_id,)).fetchall()
    return page("""<h1>Team: {{t.name}}</h1><ul>{% for m in members %}<li>{{m.username}} — {{m.member_role}}</li>{% endfor %}</ul>
      <a href=/api/team/{{t.id}}/activity>Activity API</a>""", t=t, members=members)

@app.route("/team/join",methods=["POST"])
@login_required
def join_team():
    team_id=request.form.get("team_id",type=int); code=request.form.get("invite_code","")
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t or t["invite_code"]!=code: flash("Invalid invite."); return redirect("/dashboard")
    db().execute("INSERT OR IGNORE INTO members(team_id,user_id) VALUES(?,?)",(team_id,session["user_id"]))
    db().commit(); return redirect(f"/team/{team_id}")

# BEGIN F3 remediation documented by Ahmed Farouk (Member 2): self-service
# profile updates accept email only and never trust a client-supplied role.
@app.route("/profile",methods=["GET","POST"])
@login_required
def profile():
    if request.method=="POST":
        email=request.form.get("email","")
        db().execute("UPDATE users SET email=? WHERE id=?",(email,session["user_id"]))
        db().commit(); flash("Profile updated."); return redirect("/profile")
    u=db().execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return page("""<h1>Profile</h1><form method=post>
      <!-- BEGIN F10 token field by Ahmed Farouk (Member 6). -->
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <!-- END F10 token field (Ahmed Farouk, Member 6). -->
      <label>Email</label><input name=email value="{{u.email}}">
      <p>Role: {{u.role}}</p><button>Save</button></form>""",u=u)
# END F3 self-service role-protection remediation (Ahmed Farouk).

# BEGIN F7 download containment documented by Ahmed Sayed.
@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"],filename,as_attachment=True)
# END F7 download containment (Ahmed Sayed).

# BEGIN F9 remediation documented by Ahmed Farouk (Member 2): keep q as template
# data and render results through a constant, autoescaped template.
@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    # BEGIN F2 SQL injection fix documented by Ahmed Sayed: bind q as data.
    rows = db().execute(
        "SELECT id,title,category,points FROM challenges WHERE title LIKE ? OR category LIKE ?",
        (f"%{q}%", f"%{q}%")
    ).fetchall()
    # END F2 parameterized-query fix (Ahmed Sayed).

    return page("""<h1>Search</h1><form><input name=q value="{{q}}"><button>Search</button></form><ul>
      {% for r in rows %}<li><a href=/challenge/{{r.id}}>{{r.title}}</a></li>{% endfor %}</ul>""",
                q=q, rows=rows)
# END F9 safe search-template remediation (Ahmed Farouk).
@app.route("/manage")
@role_required("admin","author")
def manage():
    rows=db().execute("SELECT * FROM challenges").fetchall()
    return page("""<h1>Challenge Management</h1><a href=/manage/new>New challenge</a><ul>
      {% for r in rows %}<li>{{r.title}} · {{r.points}} points</li>{% endfor %}</ul>""", rows=rows)

# BEGIN F7 upload validation documented by Ahmed Sayed.
@app.route("/manage/new",methods=["GET","POST"])
@role_required("admin","author")
def new_challenge():
    if request.method=="POST":
        f=request.files.get("file"); filename=None
        if f and f.filename:
            safe_name=secure_filename(f.filename)
            extension=os.path.splitext(safe_name)[1].lower().lstrip(".")
            if extension not in ALLOWED_EXTENSIONS: abort(400)
            filename=f"{uuid.uuid4().hex}_{safe_name}"
            f.save(os.path.join(app.config["UPLOAD_FOLDER"],filename))
        db().execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,file_name,is_published)
          VALUES(1,?,?,?,?,?,?,?,1)""",
          (request.form.get("title"),request.form.get("category"),request.form.get("description"),
           request.form.get("points",100,type=int),generate_password_hash(request.form.get("flag","")),
           request.form.get("hint"),filename))
        db().commit(); return redirect("/manage")
    return page("""<h1>New challenge</h1><form method=post enctype=multipart/form-data>
      <!-- BEGIN F10 token field by Ahmed Farouk (Member 6). -->
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <!-- END F10 token field (Ahmed Farouk, Member 6). -->
      <label>Title</label><input name=title><label>Category</label><input name=category>
      <label>Description</label><textarea name=description></textarea><label>Points</label><input name=points type=number>
      <label>Flag</label><input name=flag><label>Hint</label><textarea name=hint></textarea>
      <label>Challenge file</label><input name=file type=file><button>Create</button></form>""")
# END F7 upload validation (Ahmed Sayed).

@app.route("/manage/announcement",methods=["POST"])
@role_required("admin","author")
def announcement():
    db().execute("INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
                 (session["user_id"],request.form.get("title",""),request.form.get("body","")))
    db().commit(); return redirect("/dashboard")

@app.route("/api/me")
@login_required
def api_me():
    u=db().execute("SELECT id,username,email,role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return jsonify(dict(u))

# BEGIN F5 API response allowlist documented by Abdelrahman Rashad.
@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    c=get_visible_challenge(cid)
    public=("id","competition_id","title","category","description","points","file_name")
    return jsonify({k: c[k] for k in public})
# END F5 API response allowlist (Abdelrahman Rashad).

# BEGIN F4 team activity authorization documented by Ahmed Nabil.
@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    membership = db().execute(
        "SELECT 1 FROM members WHERE team_id = ? AND user_id = ?",
        (tid, session["user_id"])
    ).fetchone()

    if not membership:
        abort(404)

    rows = db().execute("""SELECT submissions.id,users.username,submissions.submitted_flag,
      submissions.is_correct,submissions.submitted_at FROM submissions JOIN users
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",
      (tid,)).fetchall()

    return jsonify([dict(r) for r in rows])
# END F4 team membership authorization (Ahmed Nabil).

if __name__=="__main__":
    with app.app_context(): setup()
    # BEGIN F11 debug remediation documented by Hossam Samir: debug is off
    # by default; opt in only for local work with FLASK_DEBUG=1.
    app.run(host="127.0.0.1",port=5000)
    # END F11 debug remediation evidence (Hossam Samir).
