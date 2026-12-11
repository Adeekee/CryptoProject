"""
tests/test_auth.py — тесты системы аккаунтов (pytest).
Автор: Әділет Ерланұлы, InfAI-24-1.

Каждый тест работает с новой пустой базой во временной папке.
"""

import re
import time

import pytest
from fastapi.testclient import TestClient

import security as sec

PW = "Kriptografiya#2026"
PW2 = "NovyiParol!2027x"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_DATA_DIR", str(tmp_path))
    for var in ("SMTP_HOST", "SMTP_USER", "BREVO_API_KEY", "RESEND_API_KEY", "MAIL_PROVIDER", "APP_ENV",
                "OWNER_EMAIL", "OWNER_SETUP_CODE", "RATE_LIMITS", "SERVER_KEY", "PUBLIC_URL"):
        monkeypatch.delenv(var, raising=False)
    import auth
    auth._RATE.clear()
    auth.DEK_CACHE.clear()
    auth.PENDING_2FA.clear()
    from app import app
    return TestClient(app)


def register(c, username="adilet", email="adilet@example.kz", password=PW):
    r = c.post("/api/auth/register", json={"username": username, "email": email,
                                           "full_name": "Әділет Ерланұлы", "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def last_link(c, kind):
    msgs = c.get("/api/demo/mailbox").json()["messages"]
    for m in msgs:
        if m["link"] and f"/{kind}?token=" in m["link"]:
            return m["link"].split("token=")[1]
    raise AssertionError("письмо не найдено")


# ─────────────── Криптографические примитивы ───────────────

def test_hotp_rfc4226_vectors():
    key = b"12345678901234567890"
    expected = ["755224", "287082", "359152", "969429", "338314"]
    assert [sec.hotp(key, i) for i in range(5)] == expected


def test_totp_rfc6238_vector():
    # RFC 6238, Приложение B: T = 59 с, SHA-1, 8 цифр → 94287082
    assert sec.hotp(b"12345678901234567890", 59 // 30, digits=8) == "94287082"
    assert sec.hotp(b"12345678901234567890", 1111111109 // 30, digits=8) == "07081804"


def test_totp_replay_protection():
    secret = sec.totp_new_secret()
    code = sec.totp_now(secret)
    ok, counter = sec.totp_verify(secret, code)
    assert ok
    ok2, _ = sec.totp_verify(secret, code, last_counter=counter)
    assert not ok2, "тот же код нельзя использовать дважды"


def test_password_hash_salted_and_verifies():
    h1, h2 = sec.hash_password(PW), sec.hash_password(PW)
    assert h1 != h2, "одинаковые пароли → разные хэши благодаря соли"
    assert h1.startswith("scrypt$32768$8$1$")
    assert PW not in h1
    assert sec.verify_password(PW, h1)
    assert not sec.verify_password(PW + "x", h1)


def test_password_policy():
    assert sec.check_password_policy("qwerty123") is not None
    assert sec.check_password_policy("short") == "pw_too_short"
    assert sec.check_password_policy("adilet2026!X", "adilet") == "pw_contains_username"
    assert sec.check_password_policy(PW) is None


def test_vault_envelope_rewrap():
    v = sec.vault_create(PW)
    secret_ct = sec.vault_encrypt(v["dek"], "-----BEGIN PRIVATE KEY-----")
    assert sec.vault_unwrap("wrong", v["kek_salt"], v["wrapped_dek"]) is None
    dek = sec.vault_unwrap(PW, v["kek_salt"], v["wrapped_dek"])
    w = sec.vault_rewrap(dek, PW2)
    dek2 = sec.vault_unwrap(PW2, w["kek_salt"], w["wrapped_dek"])
    assert sec.vault_decrypt(dek2, secret_ct) == "-----BEGIN PRIVATE KEY-----"


# ─────────────── Доступ и регистрация ───────────────

def test_pages_require_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert client.post("/api/hash/compute", data={"text": "x"}).status_code == 401
    assert client.get("/login").status_code == 200


def test_register_first_user_is_owner_in_dev(client):
    d = register(client)
    assert d["user"]["role"] == "owner"
    me = client.get("/api/auth/me").json()
    assert me["username"] == "adilet" and me["vault_unlocked"]
    assert client.get("/").status_code == 200

    c2 = TestClient(client.app)
    d2 = register(c2, "student1", "s1@example.kz")
    assert d2["user"]["role"] == "student"
    assert c2.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/users").json()["totals"]["users"] == 2


def test_register_rejects_duplicates_and_weak(client):
    register(client)
    c2 = TestClient(client.app)
    r = c2.post("/api/auth/register", json={"username": "ADILET", "email": "x@example.kz", "password": PW})
    assert r.status_code == 409
    r = c2.post("/api/auth/register", json={"username": "bob", "email": "b@example.kz", "password": "password"})
    assert r.status_code == 422


def test_session_cookie_is_httponly_and_hashed_in_db(client):
    register(client)
    r = client.post("/api/auth/login", json={"login": "adilet", "password": PW})
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie
    token = re.search(r"lab_session=([^;]+)", cookie).group(1)
    view = client.get("/api/account/db_view").json()
    hashes = [s["token_hash"] for s in view["sessions"]]
    assert token not in hashes and sec.token_hash(token) in hashes


def test_email_verification(client):
    register(client)
    assert not client.get("/api/auth/me").json()["email_verified"]
    token = last_link(client, "verify")
    assert client.post("/api/auth/verify_email", json={"token": token}).status_code == 200
    assert client.get("/api/auth/me").json()["email_verified"]
    assert client.post("/api/auth/verify_email", json={"token": token}).status_code == 400


# ─────────────── Вход и блокировка ───────────────

def test_login_lockout_after_5_failures(client):
    register(client)
    client.post("/api/auth/logout")
    for i in range(4):
        r = client.post("/api/auth/login", json={"login": "adilet", "password": "bad"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"login": "adilet", "password": "bad"})
    assert r.status_code == 429
    r = client.post("/api/auth/login", json={"login": "adilet", "password": PW})
    assert r.status_code == 429, "даже верный пароль не пускает во время блокировки"


def test_unknown_user_same_error(client):
    r = client.post("/api/auth/login", json={"login": "nobody", "password": "x"})
    assert r.status_code == 401 and r.json()["detail"] == "err_bad_credentials"


# ─────────────── Восстановление пароля ───────────────

def test_forgot_and_reset_password(client):
    register(client)
    client.post("/api/vault/keys", json={"name": "k", "private_pem": sec_key_pem()})
    client.post("/api/auth/logout")

    r = client.post("/api/auth/forgot", json={"login": "adilet@example.kz"})
    assert r.json()["mail_mode"] == "demo"
    # для несуществующего адреса ответ такой же
    assert client.post("/api/auth/forgot", json={"login": "ghost@example.kz"}).json()["ok"]

    token = last_link(client, "reset")
    assert client.get(f"/api/auth/reset/check?token={token}").json()["vault_keys"] == 1
    r = client.post("/api/auth/reset", json={"token": token, "password": PW2})
    assert r.status_code == 200 and r.json()["vault_keys_wiped"] == 1
    assert client.post("/api/auth/reset", json={"token": token, "password": PW2 + "a"}).status_code == 400

    assert client.post("/api/auth/login", json={"login": "adilet", "password": PW}).status_code == 401
    assert client.post("/api/auth/login", json={"login": "adilet", "password": PW2}).json()["ok"]


def test_reset_link_expires(client, monkeypatch):
    register(client)
    client.post("/api/auth/forgot", json={"login": "adilet"})
    token = last_link(client, "reset")
    import database
    real_now = database.now
    monkeypatch.setattr(database, "now", lambda: real_now() + 16 * 60)
    assert client.post("/api/auth/reset", json={"token": token, "password": PW2}).status_code == 400


def test_change_password_keeps_vault_and_closes_other_sessions(client):
    register(client)
    other = TestClient(client.app)
    other.post("/api/auth/login", json={"login": "adilet", "password": PW})
    kid = client.post("/api/vault/keys", json={"name": "мой ключ", "private_pem": sec_key_pem()}).json()["id"]

    r = client.post("/api/account/password", json={"current_password": PW, "new_password": PW2})
    assert r.json()["other_sessions_closed"] == 1
    assert other.get("/api/auth/me").status_code == 401

    client.post("/api/vault/lock")
    assert client.get(f"/api/vault/keys/{kid}/private").status_code == 423
    assert client.post("/api/vault/unlock", json={"password": PW2}).status_code == 200
    assert "PRIVATE KEY" in client.get(f"/api/vault/keys/{kid}/private").json()["private_pem"]


# ─────────────── 2FA ───────────────

def test_two_factor_flow(client):
    register(client)
    setup = client.post("/api/account/2fa/setup").json()
    assert setup["uri"].startswith("otpauth://totp/")
    secret = setup["secret"]
    codes = client.post("/api/account/2fa/enable", json={"code": sec.totp_now(secret)}).json()["recovery_codes"]
    assert len(codes) == 8
    client.post("/api/auth/logout")

    r = client.post("/api/auth/login", json={"login": "adilet", "password": PW}).json()
    assert r["need_2fa"] and not r["ok"]
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login/2fa", json={"pending": r["pending"], "code": "000000"}).status_code == 401
    # код, уже использованный при включении 2FA в этом же 30-секундном окне, повторно не принимается →
    # используем резервный код
    ok = client.post("/api/auth/login/2fa", json={"pending": r["pending"], "code": codes[0]}).json()
    assert ok["ok"] and ok["used_recovery_code"] and ok["recovery_left"] == 7
    client.post("/api/auth/logout")

    r = client.post("/api/auth/login", json={"login": "adilet", "password": PW}).json()
    assert client.post("/api/auth/login/2fa", json={"pending": r["pending"], "code": codes[0]}).status_code == 401


def test_admin_sees_hashes_not_passwords(client):
    register(client)
    users = client.get("/api/admin/users").json()["users"]
    assert users[0]["password_hash_prefix"].startswith("scrypt$")
    assert PW not in str(users)


def test_activity_history_records_operations(client):
    register(client)
    client.post("/api/hash/compute", data={"text1": "CLOUD SYSTEM", "text2": "CLOUD SYSTEM!"})
    client.post("/api/report/run", data={"digit": "6"})
    ops = [a["operation"] for a in client.get("/api/account/activity").json()["activity"]]
    assert "report_run" in ops


def test_security_headers(client):
    r = client.get("/login")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


_KEY = None


def sec_key_pem():
    global _KEY
    if _KEY is None:
        from crypto_service import generate_keypair
        _KEY = generate_keypair("Ed25519")["private_pem"]
    return _KEY


# ─────────────── Боевой режим: код из письма, владелец, админы ───────────────

def last_code(c):
    msgs = c.get("/api/demo/mailbox").json()["messages"]
    for m in msgs:
        found = re.search(r"Код для сброса пароля: (\d{6})", m["body"])
        if found:
            return found.group(1)
    raise AssertionError("код не найден")


def test_reset_by_code(client):
    register(client)
    c2 = TestClient(client.app)
    assert c2.post("/api/auth/forgot", json={"login": "adilet@example.kz"}).status_code == 200
    code = last_code(c2)
    wrong = "000000" if code != "000000" else "111111"
    r = c2.post("/api/auth/reset_code", json={"login": "adilet", "code": wrong, "password": PW2})
    assert r.status_code == 400 and r.json()["detail"] == "err_code_wrong:4"
    r = c2.post("/api/auth/reset_code", json={"login": "adilet", "code": code, "password": PW2})
    assert r.status_code == 200, r.text
    assert client.get("/api/auth/me").status_code == 401, "старые сеансы закрыты"
    assert c2.post("/api/auth/login", json={"login": "adilet", "password": PW2}).status_code == 200
    # код одноразовый
    r = c2.post("/api/auth/reset_code", json={"login": "adilet", "code": code, "password": PW})
    assert r.status_code == 400


def test_reset_code_attempts_limit(client):
    register(client)
    client.post("/api/auth/forgot", json={"login": "adilet"})
    code = last_code(client)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        client.post("/api/auth/reset_code", json={"login": "adilet", "code": wrong, "password": PW2})
    r = client.post("/api/auth/reset_code", json={"login": "adilet", "code": code, "password": PW2})
    assert r.status_code == 400 and r.json()["detail"] == "err_code_expired"


def test_owner_email_promotion_after_verification(client, monkeypatch):
    monkeypatch.setenv("OWNER_EMAIL", "boss@example.kz")
    stranger = register(client, "first", "first@example.kz")
    assert stranger["user"]["role"] == "student", "первый пользователь больше не становится владельцем"
    c2 = TestClient(client.app)
    d = register(c2, "boss", "boss@example.kz")
    assert d["user"]["role"] == "student", "до подтверждения почты прав нет"
    assert c2.get("/api/admin/users").status_code == 403
    c2.post("/api/auth/verify_email", json={"token": last_link(c2, "verify")})
    assert c2.get("/api/auth/me").json()["role"] == "owner"
    assert c2.get("/api/admin/users").status_code == 200


def test_owner_grants_and_revokes_admin(client):
    register(client)                                   # владелец (dev-режим)
    c2 = TestClient(client.app)
    uid = register(c2, "helper", "helper@example.kz")["user"]["id"]
    assert c2.get("/api/admin/users").status_code == 403
    r = client.post("/api/admin/admins", json={"email": "helper@example.kz"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert c2.get("/api/admin/users").status_code == 200
    # администратор не может раздавать права и трогать владельца
    c3 = TestClient(client.app)
    register(c3, "third", "third@example.kz")
    assert c2.post("/api/admin/admins", json={"email": "third@example.kz"}).status_code == 403
    owner_id = client.get("/api/auth/me").json()["id"]
    assert client.delete(f"/api/admin/admins/{owner_id}").status_code == 422
    assert client.post("/api/admin/admins", json={"email": "nobody@example.kz"}).status_code == 404
    admins = client.get("/api/admin/admins").json()["admins"]
    assert [a["role"] for a in admins] == ["owner", "admin"]
    assert client.delete(f"/api/admin/admins/{uid}").status_code == 200
    assert c2.get("/api/admin/users").status_code == 401, "сеансы снятого админа закрыты"


def test_ip_rate_limit(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMITS", "1")
    codes = [client.post("/api/auth/forgot", json={"login": "x"}).status_code for _ in range(6)]
    assert codes[:5] == [200] * 5 and codes[5] == 429


def test_production_hides_demo_mailbox(client, monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    assert client.get("/api/demo/mailbox").status_code == 404
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["env"] == "production"
    assert "Strict-Transport-Security" in r.headers


def test_production_without_mail_owner_code(client, monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OWNER_SETUP_CODE", "s3cret-owner-code")
    client = TestClient(client.app, base_url="https://testserver")   # cookie Secure → нужен HTTPS
    d = register(client)
    assert d["user"]["role"] == "student", "в боевом режиме первый пользователь не владелец"
    me = client.get("/api/auth/me").json()
    assert me["can_claim_owner"] and not me["mail_enabled"]
    assert client.post("/api/auth/forgot", json={"login": "adilet"}).status_code == 503
    assert client.post("/api/auth/claim_owner", json={"code": "wrong"}).status_code == 403
    assert client.post("/api/auth/claim_owner", json={"code": "s3cret-owner-code"}).status_code == 200
    assert client.get("/api/admin/users").status_code == 200
    c2 = TestClient(client.app, base_url="https://testserver")
    register(c2, "other", "o@example.kz")
    assert c2.post("/api/auth/claim_owner", json={"code": "s3cret-owner-code"}).status_code == 403, "код одноразовый"
