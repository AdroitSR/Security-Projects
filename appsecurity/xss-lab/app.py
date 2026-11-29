"""
XSS Lab - deliberately vulnerable Flask app for LOCAL study only.

Covers the three classic XSS classes:
  1. Reflected XSS  -> /search?q=...
  2. Stored XSS     -> /guestbook  (comments persisted in SQLite)
  3. DOM-based XSS  -> /welcome#name=...  (client-side sink: innerHTML)

Run with SECURE_MODE=1 to see the fixed versions (output encoding,
HttpOnly cookie, strict Content-Security-Policy, safe DOM APIs).

    python app.py                 # vulnerable
    SECURE_MODE=1 python app.py   # patched

Binds to 127.0.0.1 only. Never expose this to a network.
"""
import os
import sqlite3
from html import escape

from flask import Flask, g, make_response, redirect, request, url_for

SECURE = os.environ.get("SECURE_MODE") == "1"
DB_PATH = os.path.join(os.path.dirname(__file__), "guestbook.db")

app = Flask(__name__)


# --------------------------------------------------------------------------- #
# DB helpers
# --------------------------------------------------------------------------- #
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.execute(
            "CREATE TABLE IF NOT EXISTS comments "
            "(id INTEGER PRIMARY KEY, author TEXT, body TEXT)"
        )
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def out(value: str) -> str:
    """Output helper: raw in vulnerable mode, HTML-encoded in secure mode."""
    return escape(value) if SECURE else value


def page(title: str, body: str) -> str:
    mode = "SECURE" if SECURE else "VULNERABLE"
    color = "#1a7f37" if SECURE else "#cf222e"
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{title} - XSS Lab</title>
<style>
 body{{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem}}
 .mode{{color:#fff;background:{color};padding:.2rem .6rem;border-radius:4px}}
 .c{{border:1px solid #ddd;padding:.5rem;margin:.5rem 0;border-radius:4px}}
 nav a{{margin-right:1rem}}
</style></head><body>
<p><span class="mode">{mode} MODE</span></p>
<nav><a href="/">Home</a><a href="/search?q=test">Reflected</a>
<a href="/guestbook">Stored</a><a href="/welcome#name=Student">DOM</a>
<a href="/profile">Profile</a></nav>
<h1>{title}</h1>
{body}
</body></html>"""


# --------------------------------------------------------------------------- #
# Security headers / session cookie
# --------------------------------------------------------------------------- #
@app.after_request
def headers(resp):
    if SECURE:
        # No inline scripts allowed -> injected <script> and on* handlers die.
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/")
def index():
    resp = make_response(page("XSS Lab", """
<p>Simulated logged-in user <b>alice</b>. Her session cookie is the
"secret" an attacker wants to steal.</p>
<ul>
 <li><b>Reflected</b>: <code>/search?q=</code> echoes input into the page.</li>
 <li><b>Stored</b>: <code>/guestbook</code> saves comments and renders them to every visitor.</li>
 <li><b>DOM</b>: <code>/welcome#name=</code> - JavaScript writes the URL fragment via <code>innerHTML</code>.</li>
</ul>"""))
    # Fake session token. In vulnerable mode it's readable from JS.
    resp.set_cookie(
        "session",
        "alice-SECRET-TOKEN-1337",
        httponly=SECURE,
        samesite="Lax",
    )
    return resp


@app.route("/profile")
def profile():
    sess = request.cookies.get("session", "(none - visit / first)")
    return page("Profile", f"<p>Session for this browser: <code>{escape(sess)}</code></p>")


# --------------------------------------------------------------------------- #
# 1. Reflected XSS
# --------------------------------------------------------------------------- #
@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULN: user input concatenated straight into HTML.
    return page("Search", f"""
<form><input name="q" value="{out(q)}"><button>Search</button></form>
<p>Results for: {out(q)}</p>
<p><i>No products found.</i></p>""")


# --------------------------------------------------------------------------- #
# 2. Stored XSS
# --------------------------------------------------------------------------- #
@app.route("/guestbook", methods=["GET", "POST"])
def guestbook():
    if request.method == "POST":
        db().execute(
            "INSERT INTO comments (author, body) VALUES (?, ?)",  # parameterised: no SQLi
            (request.form.get("author", "anon"), request.form.get("body", "")),
        )
        db().commit()
        return redirect(url_for("guestbook"))

    rows = db().execute("SELECT author, body FROM comments ORDER BY id DESC").fetchall()
    # VULN: stored content rendered without encoding.
    comments = "".join(
        f'<div class="c"><b>{out(a)}</b>: {out(b)}</div>' for a, b in rows
    ) or "<p>No comments yet.</p>"
    return page("Guestbook", f"""
<form method="post">
 <input name="author" placeholder="name"><br>
 <textarea name="body" rows="3" cols="50" placeholder="comment"></textarea><br>
 <button>Post</button>
</form>
<form method="post" action="/guestbook/reset"><button>Reset guestbook</button></form>
<h3>Comments</h3>{comments}""")


@app.route("/guestbook/reset", methods=["POST"])
def reset():
    db().execute("DELETE FROM comments")
    db().commit()
    return redirect(url_for("guestbook"))


# --------------------------------------------------------------------------- #
# 3. DOM-based XSS (server never sees the payload - it's in the #fragment)
# --------------------------------------------------------------------------- #
@app.route("/welcome")
def welcome():
    return page("Welcome", '<div id="greet"></div><script src="/static/welcome.js"></script>')


@app.route("/static/welcome.js")
def welcome_js():
    if SECURE:
        js = """
const p = new URLSearchParams(location.hash.slice(1));
// FIX: textContent treats input as text, never as markup.
document.getElementById('greet').textContent = 'Hello, ' + (p.get('name') || 'guest') + '!';
"""
    else:
        js = """
const p = new URLSearchParams(location.hash.slice(1));
// VULN: attacker-controlled fragment flows into an HTML sink.
document.getElementById('greet').innerHTML = 'Hello, ' + (p.get('name') || 'guest') + '!';
"""
    resp = make_response(js)
    resp.headers["Content-Type"] = "application/javascript"
    return resp


if __name__ == "__main__":
    print(f"[*] XSS Lab running in {'SECURE' if SECURE else 'VULNERABLE'} mode")
    app.run(host="127.0.0.1", port=5000, debug=False)
