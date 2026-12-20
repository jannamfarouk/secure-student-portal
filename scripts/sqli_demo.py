"""SQL Injection demonstration (Security Requirement C).

Runs entirely against a throw-away in-memory SQLite database with fake
data. It compares an UNSAFE query built by string concatenation with the
SAFE parameterized query style used everywhere in the portal.

    python scripts/sqli_demo.py
"""
import sqlite3

TEST_INPUTS = [
    ("Normal search", "S2026001"),
    ("Tautology", "' OR '1'='1"),
    ("Comment out the rest", "S2026001' --"),
    ("UNION to read another table", "x' UNION SELECT email, password_hash, 'leaked' FROM users --"),
]


def build_db():
    conn = sqlite3.connect(":memory:")
    conn.executescript("""
        CREATE TABLE students (student_id TEXT, full_name TEXT, major TEXT);
        CREATE TABLE users (email TEXT, password_hash TEXT);
        INSERT INTO students VALUES ('S2026001', 'Alice Test', 'Computer Science'),
                                    ('S2026002', 'Bob Test',   'Mathematics'),
                                    ('S2026003', 'Cara Test',  'Physics');
        INSERT INTO users VALUES ('admin@example.test', '$argon2id$...fake-hash...');
    """)
    return conn


def unsafe_lookup(conn, student_id):
    # DO NOT DO THIS: user input becomes part of the SQL text.
    sql = "SELECT student_id, full_name, major FROM students WHERE student_id = '" + student_id + "'"
    return sql, conn.execute(sql).fetchall()


def safe_lookup(conn, student_id):
    # The portal's approach: SQL text is fixed; input is bound as data.
    sql = "SELECT student_id, full_name, major FROM students WHERE student_id = ?"
    return sql, conn.execute(sql, (student_id,)).fetchall()


def main():
    conn = build_db()
    for label, payload in TEST_INPUTS:
        print("=" * 78)
        print(f"{label}:  input = {payload!r}")
        print("-" * 78)
        try:
            sql, rows = unsafe_lookup(conn, payload)
            print(f"UNSAFE  SQL : {sql}")
            print(f"        rows: {len(rows)} -> {rows}")
        except sqlite3.Error as exc:
            print(f"UNSAFE  raised {type(exc).__name__}: {exc}")
        sql, rows = safe_lookup(conn, payload)
        print(f"SAFE    SQL : {sql}   params={(payload,)}")
        print(f"        rows: {len(rows)} -> {rows}")
    print("=" * 78)
    print("With parameters, the payload is compared as a literal string, so only the\n"
          "normal search returns a row; injection attempts match nothing.")


if __name__ == "__main__":
    main()
