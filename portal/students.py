"""Student record helpers shared by the student and admin views."""
from flask import current_app

from .crypto import DecryptionError
from .db import execute, query


def cipher():
    return current_app.extensions["field_cipher"]


def nid_context(student_id):
    # Bound as AES-GCM associated data: the ciphertext only decrypts for this record.
    return f"students.national_id:{student_id}"


def encrypt_national_id(value, student_id):
    return cipher().encrypt(value, nid_context(student_id)) if value else None


def decrypt_national_id(row):
    if not row["national_id_enc"]:
        return ""
    try:
        return cipher().decrypt(row["national_id_enc"], nid_context(row["student_id"]))
    except DecryptionError:
        current_app.logger.error("National ID decryption failed for student row %s", row["id"])
        return None  # shown to the user as "unavailable", never as an error dump


def mask(value):
    if not value:
        return ""
    return "•" * max(len(value) - 4, 0) + value[-4:]


def get_student_by_user(user_id):
    return query("SELECT * FROM students WHERE user_id = ?", (user_id,), one=True)


def get_student(pk):
    return query("SELECT * FROM students WHERE id = ?", (pk,), one=True)


def get_grades(student_pk):
    return query(
        "SELECT * FROM grades WHERE student_pk = ? ORDER BY semester DESC, course_code",
        (student_pk,),
    )


GRADE_POINTS = {"A+": 4.0, "A": 4.0, "A-": 3.7, "B+": 3.3, "B": 3.0, "B-": 2.7,
                "C+": 2.3, "C": 2.0, "C-": 1.7, "D+": 1.3, "D": 1.0, "F": 0.0}


def gpa(grades):
    if not grades:
        return None
    return round(sum(GRADE_POINTS[g["grade"]] for g in grades) / len(grades), 2)


def update_contact(student_pk, phone, address):
    execute(
        "UPDATE students SET phone = ?, address = ?, updated_at = datetime('now') WHERE id = ?",
        (phone or None, address or None, student_pk),
    )
