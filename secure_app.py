import logging
import os
import sqlite3
import time
from contextlib import closing
from flask import Flask, redirect, render_template, request, session, url_for
from shared import get_db, register_dashboard

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(24)  # signs the session cookie
app.config.update(SESSION_COOKIE_NAME="session_secure", SESSION_COOKIE_SAMESITE="Lax")
logging.basicConfig(level=logging.INFO)
register_dashboard(app, "secure")

# Fix 1 - Login
@app.route("/", methods=["GET", "POST"])
def login():
    ctx = {"mode": "secure", "error": None, "query": None, "params": None}

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # reject empty or absurdly long input before it reaches the database.
        if not username or not password or len(username) > 64 or len(password) > 128:
            ctx["error"] = "Enter a username (max 64 characters) and a password (max 128)."
            return render_template("login.html", **ctx)

        query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
        params = (username, password)
        ctx["query"], ctx["params"] = query, repr(params)

        try:
            with closing(get_db()) as conn:
                row = conn.execute(query, params).fetchone()
        except sqlite3.Error:
            app.logger.exception("Database error during login")
            ctx["error"] = "Something went wrong. Please try again later."
        else:
            if row:
                session.clear()
                session["user_id"] = row["id"]
                session["login_query"] = query
                session["login_params"] = repr(params)
                return redirect(url_for("dashboard"))
            ctx["error"] = "Invalid username or password."

    return render_template("login.html", **ctx)

# Fix 2 & 3 - Employee directory
@app.route("/directory")
def directory():
    if "user_id" not in session:
        return redirect(url_for("login"))

    ctx = {"mode": "secure", "results": None, "profile": None,
           "search_query": None, "profile_query": None, "error": None}

    q = request.args.get("q")
    if q is not None:
        query = ("SELECT full_name, department, email FROM users "
                 "WHERE full_name LIKE ? OR department LIKE ?")
        like = f"%{q}%"
        ctx["search_query"] = query
        with closing(get_db()) as conn:
            ctx["results"] = conn.execute(query, (like, like)).fetchall()

    pid = request.args.get("id")
    if pid is not None:
        try:
            pid_int = int(pid)
        except ValueError:
            ctx["error"] = "ID must be a whole number."
        else:
            query = "SELECT full_name, department, email FROM users WHERE id = ?"
            ctx["profile_query"] = query
            with closing(get_db()) as conn:
                ctx["profile"] = conn.execute(query, (pid_int,)).fetchall()

    return render_template("directory.html", **ctx)

# Fix 4 - Account check
@app.route("/account/check")
def account_check():
    ctx = {"mode": "secure", "exists": None, "query": None, "elapsed": None}

    username = request.args.get("username")
    if username is not None:
        query = "SELECT 1 FROM users WHERE username = ?"
        ctx["query"] = query

        start = time.perf_counter()
        with closing(get_db()) as conn:
            row = conn.execute(query, (username,)).fetchone()
        ctx["exists"] = row is not None
        ctx["elapsed"] = round(time.perf_counter() - start, 2)
    return render_template("account_check.html", **ctx)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002, debug=False)
