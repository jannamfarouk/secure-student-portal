# Secure Student Portal

A Flask + SQLite web app for managing student accounts, profiles and grades. It is built to demonstrate four software security concepts: **Input Validation, Error Handling, SQL Injection Prevention and Cryptography**.

## Features
- Student registration, login and logout
- Students can view their profile, grades and GPA, and can update permitted fields (phone and address only)
- Admin dashboard: add, edit, delete and search student records, and add, update and remove grades
- All data is stored in SQLite (`instance/portal.sqlite3`)

## Quick start (Windows PowerShell)
The AES-256 encryption key is kept in a `.env` file in the project root (next to `run.py`). `.env` is listed in `.gitignore`, so the key never goes into the repo, the database or the source code. `run.py` and `scripts/seed_demo.py` load it with `python-dotenv`.

```powershell
pip install -r requirements.txt

# Create .env with a new key (one time only)
"PORTAL_ENC_KEY=$(python scripts/generate_key.py)" | Out-File -Encoding ascii .env

python scripts/seed_demo.py        # optional demo data (password: DemoPass2026!)
python run.py                      # http://127.0.0.1:5000
```
You can also create `.env` by hand: run `python scripts/generate_key.py`, then open Notepad (`notepad .env`) and save one line:
```
PORTAL_ENC_KEY=<the key you generated>
```

Demo logins: `admin@portal.test` (admin) and `layla@portal.test` (student). To create your own admin, run `flask --app portal create-admin`.

Keep the same `PORTAL_ENC_KEY` between runs. Without it, encrypted National IDs cannot be decrypted. Don't run the `.env` command again once you have data, because it would replace the key. If you do need a new key, delete `instance/portal.sqlite3` first. Never commit `.env`.

## Security requirements → where they are implemented

| Requirement | Implementation | Code |
|---|---|---|
| **A. Input Validation** | Allow-list validators check email format, password length (12–128) and content, required fields, Student ID format (`S` + 7 digits), names, phone, course code, grade and semester. They reject control characters and enforce maximum lengths. Students can change only phone and address; any other submitted fields are ignored. | `portal/validation.py`, `portal/student.py` |
| **B. Error Handling** | Users see general error pages. Unexpected and database errors show an incident reference, while the full stack trace goes to `instance/logs/app.log` (permissions 0600). Debug mode is always off. Login failures say "Invalid email or password" without saying which part was wrong, and registration errors are generic so they don't reveal which accounts exist. | `portal/errors.py` |
| **C. SQL Injection Prevention** | Every query uses `?` placeholders with bound parameters. LIKE wildcards in search input are escaped. `scripts/sqli_demo.py` runs the same test inputs against an unsafe string-built query and a parameterized query on a throw-away in-memory DB. | `portal/db.py`, `portal/admin.py`, `scripts/sqli_demo.py` |
| **D. Cryptography** | The National ID field is encrypted with **AES-256-GCM** using a random 96-bit nonce per encryption. The record's Student ID is bound as associated data, so a ciphertext copied into another row fails to decrypt. The key is loaded from a gitignored `.env` file (or the environment) and the app refuses to start without one. Passwords are hashed with **Argon2id**, never encrypted, and are re-hashed automatically when the hash parameters change. | `portal/crypto.py`, `portal/students.py` |

Additional protections: a CSRF token on every POST, session-cookie hardening (HttpOnly, SameSite, 30-minute lifetime, a new session on login), role-based access control, login throttling (5 failures per 15 minutes), a strict Content-Security-Policy and other security headers, auto-escaped templates, and timing-safe login for unknown emails.

## SQL injection demo
```powershell
python scripts/sqli_demo.py
```
With the input `' OR '1'='1`, the unsafe query returns **all 3 rows** and a `UNION` payload leaks the users table. The parameterized query returns **0 rows** for every injection attempt.

## Tests
```powershell
python -m pytest -q      # 62 tests covering validation, errors, SQLi, crypto, access control and features
```

## Project layout
```
portal/        app factory, blueprints (auth, student, admin), security modules, templates, static
scripts/       sqli_demo.py, seed_demo.py, generate_key.py
tests/         pytest suite
```
