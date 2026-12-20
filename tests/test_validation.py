import pytest

from portal import validation as v

from conftest import login, post, register


@pytest.mark.parametrize("email", ["a@b.co", "First.Last+tag@uni.example.edu"])
def test_valid_emails(email):
    assert v.validate_email(email) == email.lower()


@pytest.mark.parametrize("email", ["", "   ", "no-at-sign", "a@b", "a@@b.com", "a b@c.com",
                                   "x@y.com' OR '1'='1", "a" * 250 + "@b.com"])
def test_invalid_emails(email):
    with pytest.raises(v.ValidationError):
        v.validate_email(email)


@pytest.mark.parametrize("pw", ["short1", "allletterslong", "123456789012", "a1" * 65])
def test_weak_or_oversized_passwords_rejected(pw):
    with pytest.raises(v.ValidationError):
        v.validate_password(pw)


def test_good_password_unchanged():
    assert v.validate_password("  spaces kept 123  ") == "  spaces kept 123  "


@pytest.mark.parametrize("sid", ["S2026001", "s2026001"])
def test_valid_student_ids(sid):
    assert v.validate_student_id(sid) == "S2026001"


@pytest.mark.parametrize("sid", ["", "2026001", "S202600", "S20260011", "X2026001", "S2026'01"])
def test_invalid_student_ids(sid):
    with pytest.raises(v.ValidationError):
        v.validate_student_id(sid)


def test_name_rejects_markup_and_digits():
    for bad in ["<script>alert(1)</script>", "R2D2", "", "A"]:
        with pytest.raises(v.ValidationError):
            v.validate_name(bad)
    assert v.validate_name("  Anne-Marie   O'Neil ") == "Anne-Marie O'Neil"


def test_control_characters_rejected():
    with pytest.raises(v.ValidationError):
        v.validate_address("line1\x00line2")


def test_grade_and_semester():
    assert v.validate_grade("b+") == "B+"
    assert v.validate_semester("fall 2026") == "Fall 2026"
    with pytest.raises(v.ValidationError):
        v.validate_grade("E")
    with pytest.raises(v.ValidationError):
        v.validate_semester("Autumn 2026")


def test_register_rejects_empty_fields(client):
    resp = register(client, full_name="")
    assert resp.status_code == 400
    assert b"Full name is required" in resp.data


def test_register_rejects_bad_student_id(client):
    resp = register(client, student_id="12345")
    assert resp.status_code == 400
    assert b"Student ID must be" in resp.data


def test_register_rejects_password_mismatch(client):
    resp = register(client, confirm_password="Different123!")
    assert resp.status_code == 400


def test_student_can_only_update_permitted_fields(client, app):
    register(client)
    login(client, "student@test.example")
    resp = post(client, "/me/edit", {"phone": "+20 100 123 4567", "address": "12 Nile St",
                                     "student_id": "S9999999", "email": "evil@x.com", "grade": "A+"})
    assert resp.status_code == 302
    page = client.get("/me/").get_data(as_text=True)
    assert "+20 100 123 4567" in page and "S2026001" in page and "student@test.example" in page


def test_student_update_rejects_bad_phone(client):
    register(client)
    login(client, "student@test.example")
    resp = post(client, "/me/edit", {"phone": "call me maybe", "address": ""})
    assert resp.status_code == 400
