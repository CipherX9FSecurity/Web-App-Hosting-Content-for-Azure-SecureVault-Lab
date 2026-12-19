import os

# 1) Telemetry first (must be before Flask is imported) -> Application Insights -> Log Analytics -> Sentinel
if os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING"):
    try:
        from azure.monitor.opentelemetry import configure_azure_monitor
        configure_azure_monitor()
    except Exception as exc:  # never block the app because telemetry failed
        print("Application Insights setup failed:", exc)

import functools
import json
import logging
import secrets
from datetime import timedelta

from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from passlib.hash import pbkdf2_sha256

logging.getLogger().setLevel(logging.INFO)
log = logging.getLogger("securevault")
log.setLevel(logging.INFO)

app = Flask(__name__)

try:
    from keyvault import get_secret
    app.secret_key = get_secret("FlaskSecretKey")      # secret stored in Key Vault
except Exception:
    log.exception("Could not read FlaskSecretKey from Key Vault; using a temporary key.")
    app.secret_key = secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

DEPARTMENTS = ["SOC", "Security Engineering", "Cloud Security", "IT"]


# ---------- helpers ----------
def client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    ip = xff.split(",")[0].strip() if xff else (request.remote_addr or "")
    return ip.rsplit(":", 1)[0] if ip.count(":") == 1 else ip   # drop :port


def audit(event, email="-", detail=""):
    """One JSON line per security event. Lands in AppTraces (Log Analytics) prefixed with AUDIT."""
    log.info("AUDIT " + json.dumps({"event": event, "email": email, "ip": client_ip(), "detail": detail}))


def login_required(view):
    @functools.wraps(view)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf")
        if not token or token != request.form.get("_csrf"):
            abort(400, "Invalid CSRF token")


@app.context_processor
def inject_csrf():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return {"csrf_token": session["_csrf"], "logged_in": "user_id" in session}


# ---------- pages ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""
        dept = request.form.get("department") or ""
        error = None
        if "@" not in email or len(email) > 320:
            error = "Enter a valid email."
        elif len(password) < 10:
            error = "Password must be at least 10 characters."
        elif password != confirm:
            error = "Passwords do not match."
        elif dept not in DEPARTMENTS:
            error = "Choose a department."
        if error:
            return render_template("register.html", error=error, departments=DEPARTMENTS), 400
        try:
            import database
            if database.get_user_by_email(email):
                audit("register_duplicate", email)
                return render_template("register.html", error="That email is already registered.",
                                       departments=DEPARTMENTS), 409
            # Passwords are HASHED (one-way, salted PBKDF2-SHA256), never encrypted.
            database.create_user(email, pbkdf2_sha256.using(rounds=310000).hash(password), dept)
            audit("register_succeeded", email, dept)
            flash("Account created. Please sign in.")
            return redirect(url_for("login"))
        except Exception:
            log.exception("Registration failed")
            return render_template("register.html", error="Server error - check /selftest.",
                                   departments=DEPARTMENTS), 500
    return render_template("register.html", departments=DEPARTMENTS)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        try:
            import database
            user = database.get_user_by_email(email)
            if user and pbkdf2_sha256.verify(password, user["PasswordHash"]):
                session.clear()
                session.permanent = True
                session["user_id"] = int(user["UserId"])
                session["email"] = user["Email"]
                session["department"] = user["Department"]
                audit("login_succeeded", email)
                return redirect(url_for("dashboard"))
            audit("login_failed", email, "invalid credentials")
            return render_template("login.html", error="Invalid email or password."), 401
        except Exception:
            log.exception("Login failed")
            return render_template("login.html", error="Server error - check /selftest."), 500
    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", email=session["email"], department=session["department"])


@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    import database
    from encryption import decrypt_content, encrypt_content
    uid, email = session["user_id"], session["email"]
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        content = (request.form.get("note") or "").strip()
        if not title or not content or len(title) > 200:
            flash("Title (max 200 chars) and note are required.")
            return redirect(url_for("notes"))
        try:
            database.add_note(uid, title, encrypt_content(content))
            audit("note_created", email, title)
            flash("Note encrypted with Key Vault and saved.")
        except Exception:
            log.exception("Saving note failed")
            flash("Could not save note - check /selftest.")
        return redirect(url_for("notes"))

    items = []
    try:
        for r in database.list_notes(uid):
            try:
                items.append({"title": r["Title"], "created": str(r["CreatedAt"]),
                              "content": decrypt_content(r["EncryptedContent"], r["Nonce"], r["WrappedKey"]),
                              "cipher": r["EncryptedContent"][:60] + "..."})
            except Exception:
                log.exception("Decrypt failed")
                items.append({"title": r["Title"], "created": str(r["CreatedAt"]),
                              "content": "[could not decrypt]", "cipher": ""})
        audit("notes_viewed", email, str(len(items)))
    except Exception:
        log.exception("Loading notes failed")
        flash("Could not load notes - check /selftest.")
    return render_template("notes.html", notes=items)


@app.route("/logout")
def logout():
    if "user_id" in session:
        audit("logout", session.get("email", "-"))
    session.clear()
    return redirect(url_for("index"))


# ---------- diagnostics ----------
@app.route("/selftest")
def selftest():
    """Tests each dependency separately so you know exactly what is broken. Remove after the lab."""
    result = {}

    def check(name, fn):
        try:
            fn()
            result[name] = "OK"
        except Exception as e:
            result[name] = f"FAIL: {type(e).__name__}: {str(e)[:300]}"

    check("env_KEY_VAULT_URL", lambda: os.environ["KEY_VAULT_URL"])
    check("env_KEY_VAULT_KEY_ID", lambda: os.environ["KEY_VAULT_KEY_ID"])
    check("env_SQL_settings", lambda: [os.environ[k] for k in ("SQL_SERVER", "SQL_DATABASE", "SQL_USERNAME")])

    def kv_secret():
        from keyvault import get_secret
        if not get_secret(os.environ.get("SQL_PASSWORD_SECRET_NAME", "SQLAdminPass")):
            raise RuntimeError("empty")
    check("keyvault_read_secret", kv_secret)

    def kv_key():
        from encryption import decrypt_content, encrypt_content
        e = encrypt_content("selftest")
        assert decrypt_content(e["encrypted_content"], e["nonce"], e["wrapped_key"]) == "selftest"
    check("keyvault_wrap_unwrap_key", kv_key)

    def sql():
        import database
        database.ping()
    check("sql_connection", sql)

    return jsonify(result), (200 if all(v == "OK" for v in result.values()) else 500)


@app.route("/keyvault-test")
def keyvault_test():
    return redirect(url_for("selftest"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
