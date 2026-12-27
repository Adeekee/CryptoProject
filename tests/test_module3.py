"""
tests/test_module3.py — нововведения: реестр документов с QR, хэш-цепочка журнала, обмен ключами X25519.
Автор: Әділет Ерланұлы, InfAI-24-1.
"""
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

PW = "Kriptografiya#2026"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_DATA_DIR", str(tmp_path))
    for var in ("APP_ENV", "OWNER_EMAIL", "RATE_LIMITS", "SERVER_KEY", "PUBLIC_URL"):
        monkeypatch.delenv(var, raising=False)
    import auth
    auth._RATE.clear()
    auth.DEK_CACHE.clear()
    from app import app
    c = TestClient(app)
    r = c.post("/api/auth/register", json={"username": "teacher", "email": "t@example.kz",
                                           "full_name": "Әділет Ерланұлы", "password": PW})
    assert r.status_code == 200
    return c


DOC = "Приказ № 17 о проведении экзамена по криптографии".encode()


def test_registry_sign_and_public_verify(client):
    digest = hashlib.sha256(DOC).hexdigest()
    r = client.post("/api/registry", json={"title": "Приказ № 17", "sha256": digest, "file_name": "prikaz.txt"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["valid"] and not d["revoked"] and len(d["id"]) == 8
    assert d["url"].endswith("/v/" + d["id"]) and d["qr_svg"].startswith("<")
    assert json.loads(d["payload"])["sha256"] == digest
    assert json.loads(d["payload"])["signer"] == "Әділет Ерланұлы"

    anon = TestClient(client.app)                      # без входа — как человек, отсканировавший QR
    p = anon.get(f"/api/registry/public/{d['id'].lower()}")
    assert p.status_code == 200 and p.json()["valid"] and p.json()["sha256"] == digest
    assert anon.get(f"/v/{d['id']}").status_code == 200
    assert anon.get("/api/registry/public/ZZZZZZZZ").status_code == 404
    assert anon.get("/api/registry/mine").status_code == 401

    assert [x["id"] for x in client.get("/api/registry/mine").json()["docs"]] == [d["id"]]


def test_registry_detects_database_tampering(client):
    import database as db
    d = client.post("/api/registry", json={"title": "Диплом", "sha256": "a" * 64}).json()
    forged = d["payload"].replace("a" * 64, "b" * 64)
    db.execute("UPDATE registry_docs SET payload=? WHERE id=?", (forged, d["id"]))
    assert client.get(f"/api/registry/public/{d['id']}").json()["valid"] is False


def test_registry_validation_and_revoke(client):
    assert client.post("/api/registry", json={"title": "x", "sha256": "123"}).status_code == 422
    assert client.post("/api/registry", json={"title": " ", "sha256": "a" * 64}).status_code == 422
    d = client.post("/api/registry", json={"title": "Справка", "sha256": "c" * 64}).json()
    other = TestClient(client.app)
    other.post("/api/auth/register", json={"username": "student", "email": "s@example.kz", "password": PW})
    assert other.post(f"/api/registry/{d['id']}/revoke", json={"reason": "хочу"}).status_code == 403
    r = client.post(f"/api/registry/{d['id']}/revoke", json={"reason": "выдана ошибочно"})
    assert r.status_code == 200 and r.json()["revoked"] and r.json()["valid"]
    assert r.json()["revoke_reason"] == "выдана ошибочно"


def test_audit_chain_detects_edit_and_delete(client):
    client.post("/api/auth/logout")
    client.post("/api/auth/login", json={"login": "teacher", "password": "wrong-password"})
    client.post("/api/auth/login", json={"login": "teacher", "password": PW})
    d = client.get("/api/admin/chain").json()
    assert d["verify"]["ok"] and d["verify"]["count"] >= 4
    target = d["records"][1]["id"]
    sim = client.post("/api/admin/chain/simulate", json={"id": target, "detail": "ничего не было"}).json()
    assert sim["verify"]["ok"] is False and sim["verify"]["broken_at"] == target and sim["verify"]["reason"] == "hash"
    assert sim["real"]["ok"], "симуляция не меняет базу"
    sim = client.post("/api/admin/chain/simulate", json={"id": target, "delete": True}).json()
    assert sim["verify"]["ok"] is False and sim["verify"]["reason"] == "link"

    import database as db                              # настоящая подделка прямо в базе
    db.execute("UPDATE audit_chain SET detail='подделка' WHERE id=?", (target,))
    v = client.get("/api/admin/chain").json()["verify"]
    assert v["ok"] is False and v["broken_at"] == target


def test_audit_chain_admin_only(client):
    other = TestClient(client.app)
    other.post("/api/auth/register", json={"username": "student", "email": "s@example.kz", "password": PW})
    assert other.get("/api/admin/chain").status_code == 403


def test_ecdh_shared_secret(client):
    d = client.post("/api/ecdh/demo", json={"message": "Сәлем, Боб!"}).json()
    assert d["equal"] and d["alice"]["shared"] == d["bob"]["shared"]
    assert d["alice"]["public"] != d["bob"]["public"] and len(d["alice"]["public"]) == 64
    assert d["decrypted"] == "Сәлем, Боб!" and d["eve"]["decrypt_ok"] is False
    assert d["eve"]["guess"] != d["alice"]["shared"]


def test_master_level_challenges_are_solvable(client):
    """Ответы не записаны в тест: они вычисляются так же, как их нашёл бы студент."""
    import features
    D = features.D
    dh = D["dh_eve"]
    a = next(x for x in range(1, dh["p"]) if pow(dh["g"], x, dh["p"]) == dh["A"])
    secret = pow(dh["B"], a, dh["p"])
    forged = next(r["n"] for r in D["chain"]
                  if hashlib.sha256((r["prev"] + "|" + r["text"]).encode()).hexdigest() != r["hash"])
    prefix = hashlib.sha1(D["kanon"]["password"].encode()).hexdigest()[:5]
    assert client.post("/api/ctf/dh_eve/submit", json={"answer": "1"}).json()["correct"] is False
    for cid, ans in (("dh_eve", str(secret)), ("chain_forgery", str(forged)), ("kanon", prefix.lower())):
        r = client.post(f"/api/ctf/{cid}/submit", json={"answer": ans}).json()
        assert r["correct"] and r["points"] == 250, cid
    d = client.get("/api/ctf/challenges").json()
    assert d["total"] == 15 and d["max"] == 2200 and d["username"] == "teacher"
    assert sum(1 for c in d["challenges"] if c["level"] == 4 and c["solved"]) == 3


def test_resend_verification_limits(client):
    for _ in range(2):
        r = client.post("/api/auth/resend_verification")
        assert r.status_code == 200 and r.json()["mail_mode"] == "demo"
    # регистрация уже отправила одно письмо → это четвёртое за 15 минут
    assert client.post("/api/auth/resend_verification").status_code == 429
