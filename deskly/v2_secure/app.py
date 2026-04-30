from flask import Flask, request, session, redirect, url_for, render_template, flash, make_response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import sqlite3
import os
import re
import secrets
import time
import bcrypt

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = 1800

DB_PATH = os.path.join(os.path.dirname(__file__), "deskly_v2.db")

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

reset_tokens = {}

MAX_LOGIN_ATTEMPTS = 5
RESET_TOKEN_TTL = 900
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'USER',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            locked INTEGER DEFAULT 0,
            failed_attempts INTEGER DEFAULT 0,
            last_failed TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT DEFAULT 'LOW',
            status TEXT DEFAULT 'OPEN',
            owner_id INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT,
            resource TEXT,
            resource_id TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    """)
    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def log_action(user_id, action, resource="", resource_id=""):
    conn = get_db()
    ip = request.remote_addr
    conn.execute(
        "INSERT INTO audit_logs (user_id, action, resource, resource_id, ip_address) VALUES (?, ?, ?, ?, ?)",
        (user_id, action, resource, str(resource_id), ip)
    )
    conn.commit()
    conn.close()


def validate_password(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Parola trebuie să aibă minim 8 caractere."
    if not re.search(r"[A-Z]", password):
        return False, "Parola trebuie să conțină cel puțin o literă mare."
    if not re.search(r"[a-z]", password):
        return False, "Parola trebuie să conțină cel puțin o literă mică."
    if not re.search(r"\d", password):
        return False, "Parola trebuie să conțină cel puțin o cifră."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "Parola trebuie să conțină cel puțin un caracter special."
    return True, ""
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or "@" not in email:
            flash("Email invalid.", "error")
            return render_template("register.html")

        valid, msg = validate_password(password)
        if not valid:
            flash(msg, "error")
            return render_template("register.html")

        conn = get_db()
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            conn.close()
            flash("A apărut o eroare. Verificați datele introduse.", "error")
            return render_template("register.html")
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        conn.execute(
            "INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)",
            (email, password_hash, "USER")
        )
        conn.commit()
        user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        log_action(user["id"], "REGISTER", "auth", user["id"])
        conn.close()

        flash("Cont creat cu succes! Vă puteți autentifica.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        GENERIC_ERROR = "Credențiale invalide."

        if not user:
            conn.close()
            bcrypt.checkpw(b"dummy", bcrypt.hashpw(b"dummy", bcrypt.gensalt()))
            flash(GENERIC_ERROR, "error")
            return render_template("login.html")
        if user["locked"]:
            log_action(user["id"], "LOGIN_BLOCKED", "auth", user["id"])
            conn.close()
            flash(GENERIC_ERROR, "error")
            return render_template("login.html")

        if not bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
            new_attempts = user["failed_attempts"] + 1
            locked = 1 if new_attempts >= MAX_LOGIN_ATTEMPTS else 0
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked = ?, last_failed = CURRENT_TIMESTAMP WHERE id = ?",
                (new_attempts, locked, user["id"])
            )
            conn.commit()
            log_action(user["id"], "LOGIN_FAIL", "auth", user["id"])
            conn.close()
            flash(GENERIC_ERROR, "error")
            return render_template("login.html")

        # Login reușit – resetăm tentativele
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked = 0 WHERE id = ?",
            (user["id"],)
        )
        conn.commit()
        conn.close()

        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["email"] = user["email"]
        session["role"] = user["role"]

        log_action(user["id"], "LOGIN_SUCCESS", "auth", user["id"])
        return redirect(url_for("dashboard"))

    return render_template("login.html")
@app.route("/logout")
def logout():
    user_id = session.get("user_id")
    if user_id:
        log_action(user_id, "LOGOUT", "auth", user_id)
    session.clear()
    response = make_response(redirect(url_for("login")))
    response.delete_cookie("session")
    flash("Ați fost deconectat în siguranță.", "info")
    return response


# ──────────────────────────────────────────────
# DASHBOARD
# ──────────────────────────────────────────────
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db()
    tickets = conn.execute(
        "SELECT * FROM tickets WHERE owner_id = ? ORDER BY created_at DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()
    return render_template("dashboard.html", tickets=tickets)
@app.route("/tickets/create", methods=["GET", "POST"])
def create_ticket():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        severity = request.form.get("severity", "LOW")

        if severity not in ("LOW", "MED", "HIGH"):
            severity = "LOW"

        conn = get_db()
        conn.execute(
            "INSERT INTO tickets (title, description, severity, owner_id) VALUES (?, ?, ?, ?)",
            (title, description, severity, session["user_id"])
        )
        conn.commit()
        ticket = conn.execute("SELECT last_insert_rowid() as id").fetchone()
        log_action(session["user_id"], "CREATE_TICKET", "ticket", ticket["id"])
        conn.close()
        flash("Ticket creat cu succes.", "success")
        return redirect(url_for("dashboard"))
    return render_template("create_ticket.html")
@app.route("/tickets/<int:ticket_id>")
def view_ticket(ticket_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db()
    if session.get("role") == "MANAGER":
        ticket = conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    else:
        ticket = conn.execute(
            "SELECT * FROM tickets WHERE id = ? AND owner_id = ?",
            (ticket_id, session["user_id"])
        ).fetchone()
    conn.close()
    if not ticket:
        flash("Acces interzis sau ticket inexistent.", "error")
        return redirect(url_for("dashboard"))
    return render_template("view_ticket.html", ticket=ticket)


@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per hour")
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()

        flash("Dacă adresa există în sistem, veți primi un link de resetare.", "info")

        if user:
            token = secrets.token_urlsafe(32)
            reset_tokens[token] = {
                "email": email,
                "expires_at": time.time() + RESET_TOKEN_TTL,
                "used": False
            }
            reset_link = url_for("reset_password", token=token, _external=True)
            flash(f"[DEMO] Link resetare: {reset_link}", "info")
            log_action(user["id"], "FORGOT_PASSWORD", "auth", user["id"])

    return render_template("forgot_password.html")
@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_data = reset_tokens.get(token)
    if not token_data:
        flash("Token invalid sau inexistent.", "error")
        return redirect(url_for("forgot_password"))

    if token_data["used"]:
        flash("Acest link a fost deja utilizat.", "error")
        return redirect(url_for("forgot_password"))

    if time.time() > token_data["expires_at"]:
        del reset_tokens[token]
        flash("Link-ul a expirat. Solicitați unul nou.", "error")
        return redirect(url_for("forgot_password"))

    email = token_data["email"]

    if request.method == "POST":
        new_password = request.form.get("password", "")

        valid, msg = validate_password(new_password)
        if not valid:
            flash(msg, "error")
            return render_template("reset_password.html", token=token)
        password_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()

        conn = get_db()
        conn.execute("UPDATE users SET password_hash = ? WHERE email = ?", (password_hash, email))
        conn.commit()
        user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        log_action(user["id"] if user else None, "RESET_PASSWORD", "auth", "")
        conn.close()

        token_data["used"] = True

        flash("Parola a fost resetată cu succes!", "success")
        return redirect(url_for("login"))

    remaining = int(token_data["expires_at"] - time.time())
    return render_template("reset_password.html", token=token, email=email, remaining=remaining)
@app.route("/audit")
def audit_logs():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if session.get("role") != "MANAGER":
        flash("Acces interzis. Doar MANAGER poate vizualiza audit logs.", "error")
        return redirect(url_for("dashboard"))
    conn = get_db()
    logs = conn.execute(
        "SELECT al.*, u.email FROM audit_logs al LEFT JOIN users u ON al.user_id = u.id ORDER BY al.timestamp DESC LIMIT 100"
    ).fetchall()
    conn.close()
    return render_template("audit.html", logs=logs)


if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="127.0.0.1", port=5001)
