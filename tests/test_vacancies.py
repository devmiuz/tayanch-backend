"""Vacancies, applications and logos."""
import io

import pytest
from PIL import Image

from app.db.store import store
from app.models.schemas import VacancyDto
from app.security.passwords import hash_password
from app.db.store import User
from tests.test_security import PASSWORD, PDF, bearer, new_phone, portal, raw_rows, register, sql_only, upload

ADMIN = "/api/v1/interviewer/vacancies"
APPS = "/api/v1/interviewer/applications"
FORM = {"title": "Sinov lavozimi", "company": "Sinov MCHJ", "salary": 9_000_000, "location": "Toshkent",
        "category": "Backend", "tags": ["Rust"], "requirements": ["Rust"]}


def create(client, staff, **changes):
    resp = client.post(ADMIN, headers=staff, json={**FORM, **changes})
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def apply(client, auth, vid):
    return client.post("/api/v1/vacancies/apply", headers=auth, json={"vacancy_id": vid})


def other_employer(client):
    phone = new_phone()
    store.add_user(User(id=f"int-{phone}", phone=phone, full_name="Boshqa Ish Beruvchi",
                        password_hash=hash_password(PASSWORD), role="INTERVIEWER"))
    return bearer(client.post("/api/v1/interviewer/login", json={"phone_number": phone, "password": PASSWORD}))


@pytest.mark.parametrize("bad, message", [
    ({"salary": -5}, "musbat"), ({"salary": 0}, "musbat"), ({"salary": 2_000_000_000}, "1 milliard"),
    ({"title": "  "}, "Lavozim"), ({"location": ""}, "Manzil"), ({"requirements": [" "]}, "talab"),
])
def test_invalid_vacancy_is_rejected(client, bad, message):
    staff = portal(client)
    before = len(store.list_vacancies())
    resp = client.post(ADMIN, headers=staff, json={**FORM, **bad})
    assert resp.status_code == 422 and message in resp.json()["detail"][0]["msg"]
    assert client.put(f"{ADMIN}/v1", headers=staff, json={**FORM, **bad}).status_code == 422
    assert len(store.list_vacancies()) == before


def test_salary_is_a_number_even_in_old_rows(client):
    _, auth = register(client)
    assert client.get("/api/v1/vacancies/v1", headers=auth).json()["salary"] == 8_000_000
    old = {**store.get_vacancy("v1"), "salary": "8 000 000 UZS"}
    assert VacancyDto(**old).salary == 8_000_000


def test_search_runs_on_the_server(client):
    _, auth = register(client)

    def titles(**params):
        return {v["id"] for v in client.get("/api/v1/vacancies", headers=auth, params=params).json()["vacancies"]}

    assert titles(q="fastapi") == {"v3"} and titles(q="uzINFO") == {"v2"}
    assert titles(category="Backend") >= {"v3"} and "v1" not in titles(category="Backend")
    assert titles(q="fastapi", category="Dizayn") == set()
    assert titles(q="  ") == titles()


def test_application_carries_the_resume_that_was_sent(client):
    staff, (_, auth) = portal(client), register(client)
    vid = create(client, staff)
    assert apply(client, auth, vid).status_code == 409                  # no resume yet
    upload(client, auth, name="birinchi.pdf")
    assert apply(client, auth, vid).status_code == 200
    assert apply(client, auth, vid).status_code == 200                  # repeated tap
    upload(client, auth, data=PDF + b"% yangi", name="ikkinchi.pdf")    # replaced afterwards

    mine = [a for a in client.get(APPS, headers=staff).json() if a["vacancy_title"] == FORM["title"]
            and a["resume_filename"] == "birinchi.pdf"]
    assert len(mine) == 1 and mine[0]["status"] == "PENDING"
    assert client.get(f"{APPS}/{mine[0]['id']}/resume", headers=staff).content == PDF
    assert PDF not in store.get_application(mine[0]["id"]).resume_blob  # ciphertext only

    client.post(f"{APPS}/{mine[0]['id']}/accept", headers=staff)
    seen = client.get(f"/api/v1/vacancies/{vid}", headers=auth).json()
    assert (seen["is_applied"], seen["application_status"]) == (True, "ACCEPTED")
    client.delete(f"{ADMIN}/{vid}", headers=staff)


def test_deleting_a_vacancy_deletes_its_applications(client):
    staff, (_, auth) = portal(client), register(client)
    vid, kept = create(client, staff), create(client, staff, title="Qoladigan")
    upload(client, auth)
    for v in (vid, kept):
        apply(client, auth, v)
    client.put(f"{ADMIN}/{vid}/logo", headers=staff, files={"file": ("l.png", png(), "image/png")})
    assert client.delete(f"{ADMIN}/{vid}", headers=staff).status_code == 200
    left = [a.vacancy_id for a in store.list_applications()]
    assert vid not in left and kept in left
    assert store.get_logo(vid) is None
    client.delete(f"{ADMIN}/{kept}", headers=staff)


@sql_only
def test_the_cascade_is_done_by_the_database(client):
    staff, (_, auth) = portal(client), register(client)
    vid = create(client, staff)
    upload(client, auth)
    apply(client, auth, vid)
    assert raw_rows("applications", f"WHERE vacancy_id = '{vid}'")
    with store.engine.begin() as c:
        c.exec_driver_sql(f"DELETE FROM vacancies WHERE id = '{vid}'")
    assert not raw_rows("applications", f"WHERE vacancy_id = '{vid}'")


def test_another_employer_sees_and_changes_nothing(client):
    staff, (_, auth) = portal(client), register(client)
    vid = create(client, staff)
    upload(client, auth)
    apply(client, auth, vid)
    app_id = next(a.id for a in store.list_applications() if a.vacancy_id == vid)
    stranger = other_employer(client)
    assert client.get(APPS, headers=stranger).json() == []
    assert client.get(ADMIN, headers=stranger).json() == []
    assert client.get(f"{APPS}/{app_id}/resume", headers=stranger).status_code == 403
    assert client.post(f"{APPS}/{app_id}/accept", headers=stranger).status_code == 403
    assert client.put(f"{ADMIN}/{vid}", headers=stranger, json=FORM).status_code == 403
    assert client.delete(f"{ADMIN}/{vid}", headers=stranger).status_code == 403
    assert client.get(APPS, headers=auth).status_code == 403            # a candidate
    client.delete(f"{ADMIN}/{vid}", headers=staff)


def png(size=(600, 300)):
    out = io.BytesIO()
    Image.new("RGBA", size, (0, 128, 0, 255)).save(out, format="PNG")
    return out.getvalue()


def test_logo_is_redrawn_and_served_to_signed_in_users(client):
    staff, (_, auth) = portal(client), register(client)
    vid = create(client, staff)
    url = f"{ADMIN}/{vid}/logo"
    fake = client.put(url, headers=staff, files={"file": ("l.png", b"<script>alert(1)</script>", "image/png")})
    assert fake.status_code == 415
    payload = png() + b"<script>alert(1)</script>"
    first = client.put(url, headers=staff, files={"file": ("l.png", payload, "image/png")}).json()["logo_url"]
    served = client.get(first, headers=auth)
    assert served.headers["content-type"] == "image/png" and b"script" not in served.content
    assert Image.open(io.BytesIO(served.content)).size == (256, 128)
    assert client.get(first).status_code == 401
    client.put(f"{ADMIN}/{vid}", headers=staff, json=FORM)               # an edit keeps the logo
    assert client.get(f"/api/v1/vacancies/{vid}", headers=auth).json()["logo_url"] == first
    client.delete(f"{ADMIN}/{vid}", headers=staff)
