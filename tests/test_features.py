from portal.db import query

from conftest import login, post, register

STUDENT = {"student_id": "S2026010", "full_name": "Nour Samir", "email": "nour@test.example",
           "phone": "", "address": "", "major": "Computer Science", "national_id": "ABC123456"}


def admin(client):
    login(client, "admin@test.example")


def test_register_login_profile_logout(client):
    assert register(client).status_code == 302
    assert login(client, "student@test.example").status_code == 302
    page = client.get("/me/").get_data(as_text=True)
    assert "Test Student" in page and "S2026001" in page
    assert "4567" in page and "29001011234567" not in page   # National ID masked for display
    resp = post(client, "/logout", {}, token_page="/me/")
    assert resp.status_code == 302
    assert client.get("/me/").status_code == 302


def test_duplicate_registration_is_generic(client):
    register(client)
    resp = register(client, email="other@test.example")
    assert resp.status_code == 400 and b"Registration could not be completed" in resp.data


def test_admin_crud_and_search(client, app):
    admin(client)
    resp = post(client, "/admin/students/new", STUDENT)
    assert resp.status_code == 302
    with app.app_context():
        pk = query("SELECT id FROM students WHERE student_id = ?", ("S2026010",), one=True)["id"]

    view = client.get(f"/admin/students/{pk}").get_data(as_text=True)
    assert "ABC123456" in view                       # admin sees decrypted value

    assert "Nour Samir" in client.get("/admin/?q=nour").get_data(as_text=True)
    assert "Nour Samir" not in client.get("/admin/?q=zzz").get_data(as_text=True)

    edited = dict(STUDENT, student_id="S2026011", major="Mathematics")
    assert post(client, f"/admin/students/{pk}/edit", edited).status_code == 302
    view = client.get(f"/admin/students/{pk}").get_data(as_text=True)
    assert "S2026011" in view and "Mathematics" in view and "ABC123456" in view  # re-encrypted under new ID

    grade = {"course_code": "cs101", "course_name": "Intro", "grade": "A", "semester": "Fall 2026"}
    assert post(client, f"/admin/students/{pk}/grades", grade, token_page=f"/admin/students/{pk}").status_code == 302
    assert "CS101" in client.get(f"/admin/students/{pk}").get_data(as_text=True)

    assert post(client, f"/admin/students/{pk}/delete", {}, token_page="/admin/").status_code == 302
    with app.app_context():
        assert query("SELECT COUNT(*) AS n FROM grades", one=True)["n"] == 0
    assert client.get(f"/admin/students/{pk}").status_code == 404


def test_student_claims_admin_created_record(client, app):
    admin(client)
    post(client, "/admin/students/new", STUDENT)
    post(client, "/logout", {}, token_page="/admin/")
    # Wrong email for that Student ID -> refused
    assert register(client, student_id="S2026010", email="someone@test.example").status_code == 400
    # Matching email -> linked
    assert register(client, student_id="S2026010", email="nour@test.example", full_name="Nour Samir").status_code == 302
    login(client, "nour@test.example")
    assert "Computer Science" in client.get("/me/").get_data(as_text=True)


def test_student_sees_own_grades_only(client, app):
    register(client)
    register(client, student_id="S2026002", email="two@test.example", full_name="Second Student")
    admin(client)
    with app.app_context():
        pk2 = query("SELECT id FROM students WHERE student_id = 'S2026002'", one=True)["id"]
    post(client, f"/admin/students/{pk2}/grades",
         {"course_code": "MA101", "course_name": "Calculus", "grade": "B", "semester": "Fall 2026"},
         token_page=f"/admin/students/{pk2}")
    post(client, "/logout", {}, token_page="/admin/")
    login(client, "student@test.example")
    assert "MA101" not in client.get("/me/").get_data(as_text=True)
