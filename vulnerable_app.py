import os
import sqlite3
import time
from contextlib import closing
from flask import Flask, redirect, render_template, request, session, url_for
from shared import get_db, register_dashboard

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(24)
app.config.update(SESSION_COOKIE_NAME="session_vulnerable", SESSION_COOKIE_SAMESITE="Lax")
register_dashboard(app, "vulnerable")

#Authentication bypass with "+" concatenation
@app.route("/", methods=["GET", "POST"])
def login():
    ctx = {"mode": "vulnerable", "error": None, "query": None, "params": None}

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        query = (
            "SELECT id, username, role FROM users "
            "WHERE username = '" + username + "' AND password = '" + password + "'"
        )
        ctx["query"] = query

        try:
            with closing(get_db()) as conn:
                row = conn.execute(query).fetchone()
        except sqlite3.Error as exc:
            ctx["error"] = f"Database error: {exc}"
        else:
            if row:
                session.clear()
                session["user_id"] = row["id"]
                session["login_query"] = query
                return redirect(url_for("dashboard"))
            ctx["error"] = "Invalid username or password."
    return render_template("login.html", **ctx)

@app.route("/directory")
def directory():
    if "user_id" not in session:
        return redirect(url_for("login"))

    ctx = {"mode": "vulnerable", "results": None, "profile": None,
           "search_query": None, "profile_query": None, "error": None}

    q = request.args.get("q")
    if q is not None:
        query = (f"SELECT full_name, department, email FROM users "
                 f"WHERE full_name LIKE '%{q}%' OR department LIKE '%{q}%'")
        ctx["search_query"] = query
        try:
            with closing(get_db()) as conn:
                ctx["results"] = conn.execute(query).fetchall()
        except sqlite3.Error as exc:
            ctx["error"] = f"Database error: {exc}"

    pid = request.args.get("id")
    if pid is not None:
        query = "SELECT full_name, department, email FROM users WHERE id = %s" % pid
        ctx["profile_query"] = query
        try:
            with closing(get_db()) as conn:
                ctx["profile"] = conn.execute(query).fetchall()
        except sqlite3.Error as exc:
            ctx["error"] = f"Database error: {exc}"
    return render_template("directory.html", **ctx)

@app.route("/account/check")
def account_check():
    ctx = {"mode": "vulnerable", "exists": None, "query": None, "elapsed": None}
    username = request.args.get("username")
    if username is not None:
        query = "SELECT 1 FROM users WHERE username = '{}'".format(username)
        ctx["query"] = query

        start = time.perf_counter()
        try:
            with closing(get_db()) as conn:
                row = conn.execute(query).fetchone()
            ctx["exists"] = row is not None
        except sqlite3.Error:
            ctx["exists"] = None
        ctx["elapsed"] = round(time.perf_counter() - start, 2)
    return render_template("account_check.html", **ctx)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
