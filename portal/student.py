"""Student self-service views."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .security import role_required
from .students import (decrypt_national_id, get_grades, get_student_by_user, gpa, mask,
                       update_contact)
from .validation import ValidationError, validate_address, validate_phone

bp = Blueprint("student", __name__, url_prefix="/me")


def _own_record():
    # The record is looked up from the session's user id only - never from a
    # URL or form parameter - so a student can only ever reach their own data.
    record = get_student_by_user(g.user["id"])
    if record is None:
        abort(404)
    return record


@bp.route("/")
@role_required("student")
def profile():
    record = _own_record()
    grades = get_grades(record["id"])
    nid = decrypt_national_id(record)
    return render_template("student/profile.html", s=record, grades=grades, gpa=gpa(grades),
                           national_id=mask(nid) if nid else nid)


@bp.route("/edit", methods=["GET", "POST"])
@role_required("student")
def edit():
    record = _own_record()
    if request.method == "POST":
        # Only these two fields are permitted for students; anything else in
        # the form (student_id, email, grades, ...) is ignored.
        form = {"phone": request.form.get("phone", ""), "address": request.form.get("address", "")}
        try:
            phone = validate_phone(form["phone"])
            address = validate_address(form["address"])
        except ValidationError as exc:
            flash(str(exc), "error")
            return render_template("student/edit.html", s=record, form=form), 400
        update_contact(record["id"], phone, address)
        flash("Your information was updated.", "success")
        return redirect(url_for("student.profile"))
    return render_template("student/edit.html", s=record,
                           form={"phone": record["phone"] or "", "address": record["address"] or ""})
