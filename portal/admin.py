"""Administrator dashboard: add, edit, delete and search student records,
and manage grades."""
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .db import escape_like, execute, get_db, query
from .errors import security_log
from .security import role_required
from .students import (decrypt_national_id, encrypt_national_id, get_grades, get_student, gpa)
from .validation import (ValidationError, validate_address, validate_course_code,
                         validate_course_name, validate_email, validate_grade, validate_int_id,
                         validate_major, validate_name, validate_national_id, validate_phone,
                         validate_search, validate_semester, validate_student_id, VALID_GRADES)

bp = Blueprint("admin", __name__, url_prefix="/admin")

STUDENT_FIELDS = ("student_id", "full_name", "email", "phone", "address", "major", "national_id")


def _student_or_404(pk):
    try:
        pk = validate_int_id(pk)
    except ValidationError:
        abort(404)
    record = get_student(pk)
    if record is None:
        abort(404)
    return record


def _validated_student(form):
    return {
        "student_id": validate_student_id(form["student_id"]),
        "full_name": validate_name(form["full_name"]),
        "email": validate_email(form["email"]),
        "phone": validate_phone(form["phone"]) or None,
        "address": validate_address(form["address"]) or None,
        "major": validate_major(form["major"]) or None,
        "national_id": validate_national_id(form["national_id"]),
    }


@bp.route("/")
@role_required("admin")
def dashboard():
    try:
        term = validate_search(request.args.get("q", ""))
    except ValidationError as exc:
        flash(str(exc), "error")
        term = ""
    if term:
        like = f"%{escape_like(term)}%"
        # User input is a bound parameter; wildcards in it are escaped.
        students = query(
            "SELECT s.*, (u.id IS NOT NULL) AS has_account FROM students s "
            "LEFT JOIN users u ON u.id = s.user_id "
            "WHERE s.student_id LIKE ? ESCAPE '\\' OR s.full_name LIKE ? ESCAPE '\\' "
            "OR s.email LIKE ? ESCAPE '\\' OR s.major LIKE ? ESCAPE '\\' "
            "ORDER BY s.student_id",
            (like, like, like, like),
        )
    else:
        students = query(
            "SELECT s.*, (u.id IS NOT NULL) AS has_account FROM students s "
            "LEFT JOIN users u ON u.id = s.user_id ORDER BY s.student_id"
        )
    stats = query(
        "SELECT (SELECT COUNT(*) FROM students) AS students, "
        "(SELECT COUNT(*) FROM students WHERE user_id IS NOT NULL) AS accounts, "
        "(SELECT COUNT(*) FROM grades) AS grades",
        one=True,
    )
    return render_template("admin/dashboard.html", students=students, q=term, stats=stats)


@bp.route("/students/new", methods=["GET", "POST"])
@role_required("admin")
def add_student():
    form = {k: "" for k in STUDENT_FIELDS}
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in STUDENT_FIELDS}
        try:
            data = _validated_student(form)
        except ValidationError as exc:
            flash(str(exc), "error")
            return render_template("admin/student_form.html", form=form, mode="new"), 400
        try:
            pk = execute(
                "INSERT INTO students (student_id, full_name, email, phone, address, major, national_id_enc) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (data["student_id"], data["full_name"], data["email"], data["phone"], data["address"],
                 data["major"], encrypt_national_id(data["national_id"], data["student_id"])),
            )
        except sqlite3.IntegrityError:
            flash("A student with that Student ID or email already exists.", "error")
            return render_template("admin/student_form.html", form=form, mode="new"), 400
        security_log.info("Admin %s created student %s", g.user["id"], data["student_id"])
        flash("Student record created.", "success")
        return redirect(url_for("admin.view_student", pk=pk))
    return render_template("admin/student_form.html", form=form, mode="new")


@bp.route("/students/<pk>")
@role_required("admin")
def view_student(pk):
    record = _student_or_404(pk)
    grades = get_grades(record["id"])
    return render_template("admin/student_view.html", s=record, grades=grades, gpa=gpa(grades),
                           national_id=decrypt_national_id(record), grade_options=VALID_GRADES)


@bp.route("/students/<pk>/edit", methods=["GET", "POST"])
@role_required("admin")
def edit_student(pk):
    record = _student_or_404(pk)
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in STUDENT_FIELDS}
        try:
            data = _validated_student(form)
        except ValidationError as exc:
            flash(str(exc), "error")
            return render_template("admin/student_form.html", form=form, mode="edit", s=record), 400
        conn = get_db()
        try:
            # Re-encrypt on every save: the ciphertext is bound to the Student ID.
            conn.execute(
                "UPDATE students SET student_id = ?, full_name = ?, email = ?, phone = ?, address = ?, "
                "major = ?, national_id_enc = ?, updated_at = datetime('now') WHERE id = ?",
                (data["student_id"], data["full_name"], data["email"], data["phone"], data["address"],
                 data["major"], encrypt_national_id(data["national_id"], data["student_id"]), record["id"]),
            )
            if record["user_id"] is not None:
                conn.execute("UPDATE users SET email = ? WHERE id = ?", (data["email"], record["user_id"]))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            flash("Another record already uses that Student ID or email.", "error")
            return render_template("admin/student_form.html", form=form, mode="edit", s=record), 400
        security_log.info("Admin %s updated student row %s", g.user["id"], record["id"])
        flash("Student record updated.", "success")
        return redirect(url_for("admin.view_student", pk=record["id"]))

    form = {k: (record[k] or "") for k in STUDENT_FIELDS if k != "national_id"}
    form["national_id"] = decrypt_national_id(record) or ""
    return render_template("admin/student_form.html", form=form, mode="edit", s=record)


@bp.route("/students/<pk>/delete", methods=["POST"])
@role_required("admin")
def delete_student(pk):
    record = _student_or_404(pk)
    conn = get_db()
    conn.execute("DELETE FROM students WHERE id = ?", (record["id"],))
    if record["user_id"] is not None:
        conn.execute("DELETE FROM users WHERE id = ? AND role = 'student'", (record["user_id"],))
    conn.commit()
    security_log.info("Admin %s deleted student %s", g.user["id"], record["student_id"])
    flash(f"Student {record['student_id']} deleted.", "success")
    return redirect(url_for("admin.dashboard"))


@bp.route("/students/<pk>/grades", methods=["POST"])
@role_required("admin")
def save_grade(pk):
    record = _student_or_404(pk)
    try:
        code = validate_course_code(request.form.get("course_code"))
        name = validate_course_name(request.form.get("course_name"))
        grade = validate_grade(request.form.get("grade"))
        semester = validate_semester(request.form.get("semester"))
    except ValidationError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.view_student", pk=record["id"]))
    execute(
        "INSERT INTO grades (student_pk, course_code, course_name, grade, semester) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT (student_pk, course_code, semester) DO UPDATE SET "
        "course_name = excluded.course_name, grade = excluded.grade",
        (record["id"], code, name, grade, semester),
    )
    security_log.info("Admin %s set grade %s/%s for student row %s", g.user["id"], code, semester, record["id"])
    flash(f"Grade saved for {code} ({semester}).", "success")
    return redirect(url_for("admin.view_student", pk=record["id"]))


@bp.route("/students/<pk>/grades/<gid>/delete", methods=["POST"])
@role_required("admin")
def delete_grade(pk, gid):
    record = _student_or_404(pk)
    try:
        gid = validate_int_id(gid)
    except ValidationError:
        abort(404)
    execute("DELETE FROM grades WHERE id = ? AND student_pk = ?", (gid, record["id"]))
    flash("Grade removed.", "success")
    return redirect(url_for("admin.view_student", pk=record["id"]))
