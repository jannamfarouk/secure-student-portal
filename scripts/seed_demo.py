"""Fill a local database with fictional demo data.

    python scripts/seed_demo.py

Creates admin@portal.test and student accounts, all with the password
DemoPass2026!  — for local demos only.
"""
from dotenv import load_dotenv
load_dotenv()

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from portal import create_app  # noqa: E402
from portal.crypto import hash_password  # noqa: E402
from portal.db import execute, query  # noqa: E402
from portal.students import encrypt_national_id  # noqa: E402

PASSWORD = "DemoPass2026!"

STUDENTS = [
    ("S2026001", "Layla Hassan", "layla@portal.test", "Computer Science", "29001011234567", True),
    ("S2026002", "Omar Khaled", "omar@portal.test", "Information Security", "29105052345678", True),
    ("S2026003", "Mina Adel", "mina@portal.test", "Mathematics", "29203033456789", False),
    ("S2026004", "Sara Youssef", "sara@portal.test", "Computer Engineering", "", False),
]
GRADES = {
    "S2026001": [("CS101", "Intro to Programming", "A", "Fall 2026"),
                 ("CS205", "Software Security", "A-", "Fall 2026"),
                 ("MA110", "Discrete Mathematics", "B+", "Spring 2026")],
    "S2026002": [("CS101", "Intro to Programming", "B+", "Fall 2026"),
                 ("IS210", "Network Security", "A", "Fall 2026")],
    "S2026003": [("MA201", "Linear Algebra", "A+", "Spring 2026")],
}


def main():
    app = create_app()
    with app.app_context():
        if not query("SELECT 1 FROM users WHERE email = ?", ("admin@portal.test",), one=True):
            execute("INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin')",
                    ("admin@portal.test", hash_password(PASSWORD)))
        for sid, name, email, major, nid, has_account in STUDENTS:
            if query("SELECT 1 FROM students WHERE student_id = ?", (sid,), one=True):
                continue
            user_id = None
            if has_account:
                user_id = execute("INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'student')",
                                  (email, hash_password(PASSWORD)))
            pk = execute(
                "INSERT INTO students (user_id, student_id, full_name, email, major, national_id_enc) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, sid, name, email, major, encrypt_national_id(nid, sid)),
            )
            for code, cname, grade, sem in GRADES.get(sid, []):
                execute("INSERT INTO grades (student_pk, course_code, course_name, grade, semester) "
                        "VALUES (?, ?, ?, ?, ?)", (pk, code, cname, grade, sem))
    print(f"Demo data ready. Log in as admin@portal.test or layla@portal.test with {PASSWORD}")


if __name__ == "__main__":
    main()
