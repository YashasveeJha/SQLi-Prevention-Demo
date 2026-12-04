import os
import sqlite3
import time
from contextlib import closing
from flask import redirect, render_template, session, url_for

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")

def register_demo_functions(conn):
    conn.create_function("SLEEP", 1, lambda seconds: time.sleep(float(seconds)) or 0)

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    register_demo_functions(conn)
    return conn

def register_dashboard(app, mode):
    @app.route("/dashboard")
    def dashboard():
        user_id = session.get("user_id")
        if user_id is None:
            return redirect(url_for("login"))
        with closing(get_db()) as conn:
            me = conn.execute(
                "SELECT id, username, role, full_name, email, department, salary, private_note "
                "FROM users WHERE id = ?", (user_id,)).fetchone()
            everyone = []
            if me and me["role"] == "administrator":
                everyone = conn.execute(
                    "SELECT username, full_name, email, department, salary "
                    "FROM users ORDER BY id").fetchall()

        if me is None:
            session.clear()
            return redirect(url_for("login"))

        return render_template("dashboard.html", mode=mode, me=me, everyone=everyone,
                               query=session.get("login_query"),
                               params=session.get("login_params"))

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))
