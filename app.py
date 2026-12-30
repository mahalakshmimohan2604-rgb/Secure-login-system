import hashlib
import hmac
import os
import re
import sqlite3
import struct
import time
from functools import wraps
from flask import Flask, g, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
DB_PATH = os.path.join(BASE_DIR, "users.db")
ENABLE_2FA = os.environ.get("ENABLE_2FA", "0") == "1"

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def totp_code(secret_hex: str, step: int = 30, offset: int = 0) -> str:
    counter = int(time.time() // step) + offset
    key = bytes.fromhex(secret_hex)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    pos = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[pos : pos + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret_hex: str, token: str) -> bool:
    token = token.strip()
    if not (token.isdigit() and len(token) == 6):
        return False
    return any(hmac.compare_digest(totp_code(secret_hex, offset=d), token) for d in (-1, 0, 1))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


PAGE_TEMPLATE = """
<!doctype html>
<title>{{ title }}</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 440px; margin: 48px auto; padding: 0 16px; }
  input, button { width: 100%; padding: 10px; margin: 6px 0 14px; box-sizing: border-box; }
  .err { color: #b00020; margin-bottom: 12px; }
  .note { background: #f4f6f8; padding: 10px; border-radius: 6px; margin-bottom: 12px; font-size: 0.9em; }
</style>
<h2>{{ title }}</h2>
{% if error %}<div class="err">{{ error }}</div>{% endif %}
{% if note %}<div class="note">{{ note }}</div>{% endif %}
{{ body|safe }}
"""


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not EMAIL_RE.match(email):
            error = "Please enter a valid email address."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        else:
            pw_hash = generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)
            secret_hex = os.urandom(20).hex()
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users (email, password_hash, totp_secret) VALUES (?, ?, ?)",
                    (email, pw_hash, secret_hex),
                )
                db.commit()
                return redirect(url_for("login", registered="1"))
            except sqlite3.IntegrityError:
                error = "An account with that email already exists."

    body = """
    <form method="post">
      <label>Email</label><input name="email" type="email" required>
      <label>Password (min 8 chars)</label><input name="password" type="password" required>
      <button type="submit">Register</button>
    </form>
    <p><a href="/login">Already have an account? Log in</a></p>
    """
    return render_template_string(PAGE_TEMPLATE, title="Register", body=body, error=error, note=None)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    note = "Registration complete. Please sign in." if request.args.get("registered") == "1" else None

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            if ENABLE_2FA:
                session["pending_2fa_user_id"] = user["id"]
                return redirect(url_for("two_factor"))
            session["user_id"] = user["id"]
            session["email"] = user["email"]
            return redirect(url_for("dashboard"))
        error = "Invalid email or password."

    body = """
    <form method="post">
      <label>Email</label><input name="email" type="email" required>
      <label>Password</label><input name="password" type="password" required>
      <button type="submit">Log in</button>
    </form>
    <p><a href="/register">Create an account</a></p>
    """
    return render_template_string(PAGE_TEMPLATE, title="Login", body=body, error=error, note=note)


@app.route("/2fa", methods=["GET", "POST"])
def two_factor():
    pending_id = session.get("pending_2fa_user_id")
    if not pending_id:
        return redirect(url_for("login"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (pending_id,)).fetchone()
    if not user:
        session.clear()
        return redirect(url_for("login"))

    error = None
    if request.method == "POST":
        code = request.form.get("code", "")
        if verify_totp(user["totp_secret"], code):
            session.clear()
            session["user_id"] = user["id"]
            session["email"] = user["email"]
            return redirect(url_for("dashboard"))
        error = "Invalid or expired 6-digit code."

    demo_code = totp_code(user["totp_secret"])
    note = f"Demo 2FA code (for local testing): <strong>{demo_code}</strong>"
    body = """
    <form method="post">
      <label>6-Digit Verification Code</label><input name="code" maxlength="6" required>
      <button type="submit">Verify</button>
    </form>
    """
    return render_template_string(PAGE_TEMPLATE, title="Two-Factor Auth", body=body, error=error, note=note)


@app.route("/dashboard")
@login_required
def dashboard():
    body = f"""
    <p>Signed in as <strong>{session.get("email")}</strong>.</p>
    <form method="post" action="/logout"><button type="submit">Log out</button></form>
    """
    return render_template_string(PAGE_TEMPLATE, title="Dashboard", body=body, error=None, note=None)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
