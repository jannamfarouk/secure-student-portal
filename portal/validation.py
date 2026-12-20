"""Input validation (Security Requirement A).

Every value that arrives from a request passes through one of these
functions before it is processed or stored. Validators normalise the
value and either return it or raise ValidationError with a message that
is safe to show to the user.
"""
import re

EMAIL_MAX = 254
PASSWORD_MIN = 12
PASSWORD_MAX = 128

# Deliberately strict allow-lists: we describe what *is* valid instead of
# trying to list what is dangerous.
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}$")
STUDENT_ID_RE = re.compile(r"^S\d{7}$")                     # e.g. S2026001
NAME_RE = re.compile(r"^[^\W\d_]+(?:[ '\-.][^\W\d_]+)*\.?$")  # letters, single spaces/'-.
PHONE_RE = re.compile(r"^\+?[0-9][0-9 \-]{6,18}[0-9]$")
NATIONAL_ID_RE = re.compile(r"^[A-Z0-9]{6,20}$")
COURSE_CODE_RE = re.compile(r"^[A-Z]{2,4}\d{3}$")             # e.g. CS101
SEMESTER_RE = re.compile(r"^(Fall|Spring|Summer) (19|20)\d{2}$")
VALID_GRADES = ("A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D+", "D", "F")
VALID_ROLES = ("student", "admin")


class ValidationError(ValueError):
    """Raised when user input fails validation. The message is user-safe."""


def _text(value, field, required=True, max_len=255):
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} is invalid.")
    value = value.strip()
    if not value:
        if required:
            raise ValidationError(f"{field} is required.")
        return ""
    if len(value) > max_len:
        raise ValidationError(f"{field} must be at most {max_len} characters.")
    if any(ord(c) < 32 for c in value):
        raise ValidationError(f"{field} contains invalid characters.")
    return value


def validate_email(value):
    value = _text(value, "Email", max_len=EMAIL_MAX).lower()
    if not EMAIL_RE.match(value):
        raise ValidationError("Enter a valid email address.")
    return value


def validate_password(value, field="Password"):
    if not isinstance(value, str) or value == "":
        raise ValidationError(f"{field} is required.")
    if len(value) < PASSWORD_MIN:
        raise ValidationError(f"{field} must be at least {PASSWORD_MIN} characters.")
    if len(value) > PASSWORD_MAX:
        raise ValidationError(f"{field} must be at most {PASSWORD_MAX} characters.")
    if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
        raise ValidationError(f"{field} must contain at least one letter and one digit.")
    return value  # never strip or alter passwords


def validate_student_id(value):
    value = _text(value, "Student ID", max_len=8).upper()
    if not STUDENT_ID_RE.match(value):
        raise ValidationError("Student ID must be 'S' followed by 7 digits (e.g. S2026001).")
    return value


def validate_name(value):
    value = _text(value, "Full name", max_len=100)
    value = re.sub(r"\s+", " ", value)
    if len(value) < 2 or not NAME_RE.match(value):
        raise ValidationError("Full name may contain only letters, spaces, hyphens, apostrophes and periods.")
    return value


def validate_phone(value):
    value = _text(value, "Phone", required=False, max_len=20)
    if value and not PHONE_RE.match(value):
        raise ValidationError("Phone must contain 8–20 digits, optionally starting with '+'.")
    return value


def validate_address(value):
    return _text(value, "Address", required=False, max_len=200)


def validate_major(value):
    value = _text(value, "Major", required=False, max_len=80)
    if value and not re.match(r"^[\w &,.()\-]+$", value):
        raise ValidationError("Major contains invalid characters.")
    return value


def validate_national_id(value, required=False):
    value = _text(value, "National ID", required=required, max_len=20).upper().replace(" ", "")
    if value and not NATIONAL_ID_RE.match(value):
        raise ValidationError("National ID must be 6–20 letters or digits.")
    return value


def validate_course_code(value):
    value = _text(value, "Course code", max_len=7).upper()
    if not COURSE_CODE_RE.match(value):
        raise ValidationError("Course code must look like CS101 (2–4 letters, 3 digits).")
    return value


def validate_course_name(value):
    return _text(value, "Course name", max_len=100)


def validate_grade(value):
    value = _text(value, "Grade", max_len=2).upper()
    if value not in VALID_GRADES:
        raise ValidationError("Grade must be one of: " + ", ".join(VALID_GRADES) + ".")
    return value


def validate_semester(value):
    value = _text(value, "Semester", max_len=11)
    value = value[:1].upper() + value[1:].lower() if value else value
    if not SEMESTER_RE.match(value):
        raise ValidationError("Semester must look like 'Fall 2026', 'Spring 2027' or 'Summer 2027'.")
    return value


def validate_search(value):
    return _text(value, "Search", required=False, max_len=100)


def validate_int_id(value, field="ID"):
    try:
        number = int(str(value))
    except (TypeError, ValueError):
        raise ValidationError(f"{field} is invalid.")
    if number < 1 or number > 2**31:
        raise ValidationError(f"{field} is invalid.")
    return number
