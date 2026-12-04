import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")

USERS = [
    ("admin", "S3cr3t!Admin", "administrator", "Morgan Reyes", "morgan.reyes@acmecorp.test",
     "IT Security", 185000,
     "Prod DB root password: DEMO-r00t-9f3a. Board announces the Globex acquisition on Dec 1 (CONFIDENTIAL)."),
    ("alice", "alice123", "user", "Alice Johnson", "alice.johnson@acmecorp.test",
     "Marketing", 72000, "Resignation letter drafted, not submitted yet. Do not share."),
    ("bob", "bob456", "user", "Bob Martin", "bob.martin@acmecorp.test",
     "Finance", 81000, "Medical leave approved for March. Keep private."),
    ("carol", "carol789", "user", "Carol Nguyen", "carol.nguyen@acmecorp.test",
     "HR", 68000, "Preparing layoff list for Q1 (restricted to HR)."),
    ("dave", "dave321", "user", "Dave Okafor", "dave.okafor@acmecorp.test",
     "Engineering", 98000, "Negotiating a competing job offer."),
]

def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE users (
               id           INTEGER PRIMARY KEY AUTOINCREMENT,
               username     TEXT UNIQUE NOT NULL,
               password     TEXT NOT NULL,
               role         TEXT NOT NULL,
               full_name    TEXT NOT NULL,
               email        TEXT NOT NULL,
               department   TEXT NOT NULL,
               salary       INTEGER NOT NULL,
               private_note TEXT NOT NULL
           )"""
    )
    conn.executemany("INSERT INTO users (username, password, role, full_name, email, "
                     "department, salary, private_note) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", USERS)
    conn.commit()
    conn.close()
    print(f"Database created at {DB_PATH} with {len(USERS)} users")

if __name__ == "__main__":
    init_db()
