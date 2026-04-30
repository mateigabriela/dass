from flask import Flask, request, session, redirect, url_for, render_template, flash, make_response
import sqlite3
import os
import time

app = Flask(__name__)
app.secret_key = "supersecret123"

DB_PATH = os.path.join(os.path.dirname(__file__), "deskly_v1.db")

reset_tokens = {}
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'USER',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            locked INTEGER DEFAULT 0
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
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        role = "USER"

        if not email or not password:
            flash("Completați toate câmpurile.", "error")
            return render_template("register.html")

        conn = get_db()
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            conn.close()
            flash("Email-ul este deja înregistrat.", "error")
            return render_template("register.html")
        conn.execute(
            "INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
            (email, password, role)
        )
        conn.commit()
        user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        log_action(user["id"], "REGISTER", "auth", user["id"])
        conn.close()

        flash("Cont creat cu succes! Vă puteți autentifica.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if not user:
            conn.close()
            flash("Utilizatorul nu există.", "error")
            return render_template("login.html")

        if user["password"] != password:
            log_action(user["id"], "LOGIN_FAIL", "auth", user["id"])
            conn.close()
            flash("Parolă incorectă.", "error")
            return render_template("login.html")

        session["user_id"] = user["id"]
        session["email"] = user["email"]
        session["role"] = user["role"]

        log_action(user["id"], "LOGIN_SUCCESS", "auth", user["id"])
        conn.close()

        response = make_response(redirect(url_for("dashboard")))
        response.set_cookie(
            "session_demo",
            value=f"user_{user['id']}_{email}",
            httponly=False,
            secure=False,
            samesite=None
        )
        return response

    return render_template("login.html")


@app.route("/logout")
def logout():
    user_id = session.get("user_id")
    if user_id:
        log_action(user_id, "LOGOUT", "auth", user_id)
    session.clear()
    flash("Ați fost deconectat.", "info")
    return redirect(url_for("login"))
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
    ticket = conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    conn.close()
    if not ticket:
        flash("Ticket inexistent.", "error")
        return redirect(url_for("dashboard"))
    return render_template("view_ticket.html", ticket=ticket)
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()

        if not user:
            flash("Email-ul nu este înregistrat în sistem.", "error")
            return render_template("forgot_password.html")

        token = str(int(time.time()))
        reset_tokens[token] = email

        # În producție s-ar trimite email; aici afișăm direct (demo)
        reset_link = url_for("reset_password", token=token, _external=True)
        flash(f"Link de resetare (DEMO - nu se trimite email): {reset_link}", "info")
        log_action(user["id"], "FORGOT_PASSWORD", "auth", user["id"])

    return render_template("forgot_password.html")
@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    email = reset_tokens.get(token)
    if not email:
        flash("Token invalid.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        new_password = request.form.get("password", "")
        conn = get_db()
        conn.execute("UPDATE users SET password = ? WHERE email = ?", (new_password, email))
        conn.commit()
        user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        log_action(user["id"] if user else None, "RESET_PASSWORD", "auth", "")
        conn.close()
        flash("Parola a fost resetată cu succes!", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html", token=token, email=email)
@app.route("/audit")
def audit_logs():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db()
    logs = conn.execute(
        "SELECT al.*, u.email FROM audit_logs al LEFT JOIN users u ON al.user_id = u.id ORDER BY al.timestamp DESC LIMIT 100"
    ).fetchall()
    conn.close()
    return render_template("audit.html", logs=logs)


if __name__ == "__main__":
    init_db()

    app.run(debug=True, host="0.0.0.0", port=5000)
