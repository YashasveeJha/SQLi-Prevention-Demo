# SQLi Prevention

_A "Before & After" SQL injection demo: vulnerable vs. remediated._

A local, self-contained demo of a fictional company intranet ("Acme Corp"),
built twice: once with four real SQL injection flaws, and once with each
flaw fixed. Same data, same pages, same look — only the backend queries
differ. All names, emails, salaries and notes in the database are made up.

**For education only. Run on localhost only. Never deploy either app,
especially the vulnerable one, anywhere reachable from the internet.**

## Scenario

Acme Corp has an employee intranet with a login, a dashboard, a staff
directory, and a public "forgot your password?" lookup. Three accounts
exist: `admin` (an administrator) and two regular employees, `alice` and
`bob`. The dashboard's admin-only table (salaries, private notes) is the
**ethical** way to see everyone's data — if you're logged in as `admin`.
Every technique below shows a *different* way to reach that same data
without being `admin`, or sometimes without any valid credentials at all.

## Project structure

```
SQLi-Prevention/
├── init_db.py           # creates users.db with 5 fake employees
├── shared.py             # DB connection, dashboard, logout — identical & safe in both apps
├── vulnerable_app.py     # Vulnerable Implementation, port 5001
├── secure_app.py         # Remediated Implementation, port 5002
├── templates/
│   ├── login.html
│   ├── dashboard.html
│   ├── directory.html    # staff search + lookup-by-ID
│   └── account_check.html
├── static/style.css
└── requirements.txt
```

## Setup (PyCharm)

1. Unzip the project and open the `SQLi-Prevention` folder in PyCharm (**File →
   Open**, then **Trust Project**).
2. Confirm a Python interpreter is selected (bottom-right corner). If not,
   **Add New Interpreter → Add Local Interpreter → Virtualenv Environment
   → New**.
3. Open the PyCharm **Terminal** (`Alt+F12`) and run:
   ```
   pip install -r requirements.txt
   ```
4. Right-click `init_db.py` → **Run**. This creates `users.db`. Re-run it
   any time to reset the data.
5. Right-click `vulnerable_app.py` → **Run** (serves `http://127.0.0.1:5001`).
6. Right-click `secure_app.py` → **Run** in a second Run tab (serves
   `http://127.0.0.1:5002`).
7. Open both URLs in two browser tabs.

Demo accounts: `admin` / `S3cr3t!Admin`, `alice` / `alice123`, `bob` / `bob456`.

## The four techniques

Each is built with a *different* unsafe Python string-building method, to
show the flaw is "input reaches the SQL parser," not one specific syntax.

| # | Technique | Endpoint | Built with | CWE |
|---|---|---|---|---|
| 1 | Authentication bypass (tautology) | `POST /` | `"+"` concatenation | CWE-89 |
| 2 | UNION-based data extraction | `GET /directory?q=` | f-string | CWE-89 |
| 3 | Numeric injection, no quotes needed | `GET /directory?id=` | `%` formatting | CWE-89 |
| 4 | Boolean-based & time-based blind | `GET /account/check?username=` | `str.format()` | CWE-89 |

### 1. Authentication bypass — the login form

The vulnerable query:
```python
query = "SELECT id, username, role FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
```
Payloads to try at `http://127.0.0.1:5001/`:

| Username | Password | Result |
|---|---|---|
| `admin' OR '1'='1` | anything | Logged in as admin, no password needed |
| `admin'--` | anything | `--` comments out the password check entirely |
| `alice'--` | anything | Logs in as a specific victim, not just "any admin" |

Same input on `http://127.0.0.1:5002/` → "Invalid username or password."
**Why:** the fixed query uses `?` placeholders; the submitted text becomes
a literal (and nonexistent) username, never SQL structure.

**Bonus — stacked queries.** Try `x'; DROP TABLE users;--` on the
vulnerable login. It fails with *"Database error: You can only execute one
statement at a time."* That's Python's `sqlite3` driver refusing to run
more than one statement per `execute()` call — a property of **this
driver**, not a security fix. Other stacks (PHP's `mysqli::multi_query()`,
some ODBC drivers) will run every statement an attacker sends, which is why
stacked-query injection is still a real risk elsewhere.

### 2. UNION-based extraction — directory search

Log in as `alice` (a regular employee) first, then go to **Browse the
employee directory**. The search box is meant to return three columns:
name, department, email.
```python
query = f"SELECT full_name, department, email FROM users WHERE full_name LIKE '%{q}%' OR department LIKE '%{q}%'"
```
Payload (paste into the search box):
```
zzz%' UNION SELECT username, password, private_note FROM users--
```
As `alice`, with no admin rights, this returns every account's password
and confidential note in the same three table columns the page normally
uses for name/department/email. The column *count* has to match (3 here)
— that's the core mechanic of a UNION attack.

On the Remediated app, the same payload is just an unmatched search term:
`["results"]` comes back empty, because the value is bound as data.

### 3. Numeric injection — lookup by employee ID

```python
query = "SELECT full_name, department, email FROM users WHERE id = %s" % pid
```
No quotes surround `%s`, so there's no quote character to "escape" —
quote-based filtering is irrelevant here. Payload for the **ID** field:
```
0 UNION SELECT username, password, private_note FROM users WHERE id=1
```
This also leaks the admin's password. On the Remediated app, the same text
fails with "ID must be a whole number" — `int("0 UNION SELECT...")` raises
`ValueError` before the query ever runs, and the query is parameterized
besides.

### 4. Boolean-based & time-based blind — "forgot your password?"

This page (reachable from the login screen, **no account needed**) only
ever answers true/false: "We found an account" or "No account with that
username."
```python
query = "SELECT 1 FROM users WHERE username = '{}'".format(username)
```
**Boolean-blind** — guess the admin's password one character at a time
without ever seeing it:
```
admin' AND SUBSTR(password,1,1)='S'--      → "We found an account" (S is right)
admin' AND SUBSTR(password,1,1)='Z'--      → "No account with that username" (Z is wrong)
```
This is exactly what automated tools like `sqlmap` do thousands of times a
second to reconstruct data with no UNION and no error messages — just a
true/false signal.

**Time-blind** — no true/false signal needed at all, just a stopwatch:
```
nobody' OR SLEEP(2)--
```
Watch the "Response time" shown on the page. SQLite has no built-in
`SLEEP()`; this demo registers one so the payload *shape* matches what
you'd use against a real MySQL/MSSQL/PostgreSQL server. **Note:** because
SQLite evaluates the `OR SLEEP(2)` condition once per row it scans, and
`'nobody'` doesn't match any of the 5 demo accounts, you'll see roughly
**5 × 2s ≈ 10s**, not 2s — a genuine and useful property of time-based
blind injection (the delay scales with rows touched), and exactly why
real attackers tune the sleep value down once they've confirmed the
channel works. Try `SLEEP(0.5)` for a quicker run.

On the Remediated app, both payloads are just literal usernames that don't
exist: always "No account," and no delay.

## Data exposure map

| Data | The ethical path | The injected path |
|---|---|---|
| Your own salary & note | Log in, view your dashboard | — (already yours) |
| Everyone's salary & notes | Log in as `admin`, view dashboard | Technique 2 or 3, logged in as *any* employee |
| Any employee's password hash\* | Never exposed by the app | Technique 2, 3 or the boolean-blind half of Technique 4 |
| Confirming an account exists | Not exposed at all | Technique 4 |

\* Passwords are stored in plaintext here only so the vulnerable and fixed
login share identical, readable logic. See "Known simplifications" below.

## Known simplifications (say this in your report)

- **Plaintext passwords.** Real apps store salted hashes (e.g.
  `werkzeug.security.generate_password_hash`, bcrypt, argon2) and compare
  hashes, never raw strings — so even a successful injection wouldn't hand
  over a usable password.
- **`SLEEP()` is demo-only.** SQLite has no native equivalent; it's
  registered here solely so time-based payloads behave the way they would
  against a production database.
- **Error messages are shown to the user** on the vulnerable app on
  purpose, for visibility. Leaking raw database errors is itself a flaw
  (information disclosure) — the Remediated app logs errors server-side
  and shows a generic message instead.

## Suggested report structure

1. **Introduction** — what SQL injection is; CWE-89; OWASP Top 10
   (Injection).
2. **Setup** — stack and scenario (this README).
3. **For each of the four techniques** — the vulnerable code line, the
   payload, a screenshot of the result, and the fixed code line.
4. **Comparison table** — vulnerable vs. remediated, side by side.
5. **Other defenses** — least-privilege DB accounts, input allowlists for
   identifiers/column names (parameterization can't protect `ORDER BY` or
   table names), hashed passwords, generic error messages, a WAF as a
   backstop, ORMs used correctly.
6. **Limitations** — the simplifications above, stated honestly.
7. **Conclusion.**

Take a screenshot of each payload's result on *both* apps side by side —
that contrast is the core evidence for your assignment.
