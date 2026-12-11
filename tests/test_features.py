"""
tests/test_features.py — криптоанализ, криптоквест, тест, записки, ведомость.
Автор: Әділет Ерланұлы, InfAI-24-1.

Ответы квеста здесь НЕ записаны: тесты вычисляют их инструментами самой лаборатории,
доказывая, что каждое такое задание решаемо.
"""

import base64
import re

import pytest
from fastapi.testclient import TestClient

import cryptanalysis as ca
from crypto_service import caesar_cipher, vigenere_cipher, sha256_hex, compare_hashes

PW = "Kriptografiya#2026"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_DATA_DIR", str(tmp_path))
    import auth
    auth.DEK_CACHE.clear()
    from app import app
    c = TestClient(app)
    r = c.post("/api/auth/register", json={"username": "teacher", "email": "t@example.kz", "password": PW})
    assert r.status_code == 200
    return c


# ─────────────── Криптоанализ ───────────────

@pytest.mark.parametrize("lang", ["ru", "en", "kk"])
def test_break_caesar_all_languages(lang):
    m = len(ca.LANGS[lang]["alphabet"])
    for shift in (1, 7, m // 2, m - 1):
        r = ca.break_caesar(caesar_cipher(ca.SAMPLES[lang], shift, True), lang)
        assert r["shift"] == shift
        assert r["plaintext"] == ca.SAMPLES[lang]


@pytest.mark.parametrize("lang,key", [("ru", "КОРКЫТ"), ("ru", "СЫРДАРЬЯ"), ("ru", "ҚҰПИЯ"), ("en", "LEMON"),
                                      ("en", "SECRETKEY"), ("kk", "КІЛТ"), ("kk", "ДОС")])
def test_break_vigenere(lang, key):
    r = ca.break_vigenere(vigenere_cipher(ca.SAMPLES[lang], key, True), lang)
    assert r["key"] == key and r["key_length"] == len(key)
    assert r["plaintext"] == ca.SAMPLES[lang]


def test_language_detection():
    assert ca.detect_language("Hello world") == "en"
    assert ca.detect_language("Привет мир") == "ru"


def test_cryptanalysis_api(client):
    text = caesar_cipher(ca.SAMPLES["ru"], 11, True)
    r = client.post("/api/cryptanalysis/caesar", json={"text": text, "lang": "ru"}).json()
    assert r["shift"] == 11
    r = client.post("/api/cryptanalysis/vigenere", json={"text": vigenere_cipher(ca.SAMPLES["en"], "ORACLE", True)}).json()
    assert r["key"] == "ORACLE" and r["lang"] == "en"
    assert client.post("/api/cryptanalysis/caesar", json={"text": "abc"}).status_code == 422


# ─────────────── Криптоквест ───────────────

def _ch(client, cid):
    return next(c for c in client.get("/api/ctf/challenges").json()["challenges"] if c["id"] == cid)


def test_ctf_answers_not_in_source():
    import features
    src = open(features.__file__, encoding="utf-8").read() + open(features.os.path.join(
        features.db.BASE_DIR, "ctf_data.json"), encoding="utf-8").read()
    assert "ЧАСТОТНЫЙ АНАЛИЗ" not in src and "FRIEDMAN" not in src  # в данных есть только шифротексты и хэши


def test_ctf_solvable_with_lab_tools(client):
    import features
    d = features.D
    # 1) лавинный эффект — вкладка SHA-256
    bits = compare_hashes(sha256_hex(b"CLOUD SYSTEM"), sha256_hex(b"CLOUD SYSTEM!"))["diff_bits"]
    # 2) Цезарь без ключа — вкладка «Криптоанализ»
    flag_ru = ca.break_caesar(d["caesar_ru"], "ru")["plaintext"].split("Флаг:")[1].strip()
    # 3) Виженер (рус.) — флаг = ключ
    key_ru = ca.break_vigenere(d["vigenere_ru"], "ru")["key"]
    # 4) Виженер (англ.) — последнее слово
    flag_en = re.findall(r"[A-Za-z]+", ca.break_vigenere(d["vigenere_en"], "en")["plaintext"])[-1]
    # 5) игрушечный RSA
    n, e, c = d["rsa_toy"]["n"], d["rsa_toy"]["e"], d["rsa_toy"]["c"]
    m = pow(c, pow(e, -1, 60 * 52), n)
    # 6) Base64
    b64 = base64.b64decode(d["base64"]).decode()[5:-1]
    # 7) Цезарь со сдвигом 3
    hello = caesar_cipher(d["caesar_hello"], 3, False)

    total = 0
    for cid, ans in [("avalanche", str(bits)), ("caesar_ru", flag_ru), ("vigenere_ru", key_ru.lower()),
                     ("vigenere_en", flag_en), ("rsa_toy", str(m)), ("base64", f"flag{{{b64}}}"), ("caesar_hello", hello)]:
        r = client.post(f"/api/ctf/{cid}/submit", json={"answer": ans}).json()
        assert r["correct"], cid
        total = r["total"]
    assert total == 50 + 100 + 200 + 100 + 200 + 50 + 50


def test_ctf_wrong_hint_rate_limit_and_leaderboard(client):
    assert client.post("/api/ctf/avalanche/submit", json={"answer": "1"}).json()["correct"] is False
    client.post("/api/ctf/rsa_toy/hint")
    assert _ch(client, "rsa_toy")["hint"]
    r = client.post("/api/ctf/rsa_toy/submit", json={"answer": str(pow(2943, 2753, 3233))}).json()
    assert r["correct"] and r["points"] == 140 and r["first_blood"]   # 70 % от 200
    for _ in range(9):
        client.post("/api/ctf/avalanche/submit", json={"answer": "0"})
    assert client.post("/api/ctf/avalanche/submit", json={"answer": "0"}).status_code == 429
    lb = client.get("/api/ctf/leaderboard").json()["leaders"]
    assert lb[0]["username"] == "teacher" and lb[0]["points"] == 140


# ─────────────── Тест ───────────────

def test_quiz_full_marks_and_no_leak(client):
    from quiz_bank import QUESTIONS
    right_text = {q["id"]: q["ru"]["o"][q["correct"]] for q in QUESTIONS}
    s = client.post("/api/quiz/start").json()
    assert len(s["questions"]) == 10
    assert "correct" not in str(s["questions"])            # ответы не уходят в браузер
    # варианты перемешаны: ищем правильный по тексту
    answers = {q["id"]: q["o"].index(right_text[q["id"]]) for q in s["questions"]}
    r = client.post("/api/quiz/submit", json={"attempt_id": s["attempt_id"], "answers": answers}).json()
    assert r["score"] == 10 and r["grade"] == "A" and r["percent"] == 100
    assert client.post("/api/quiz/submit", json={"attempt_id": s["attempt_id"], "answers": {}}).status_code == 409


def test_quiz_options_are_shuffled(client):
    from quiz_bank import QUESTIONS
    firsts = set()
    for _ in range(6):
        s = client.post("/api/quiz/start").json()
        firsts.add(tuple(q["o"][0] for q in s["questions"]))
        client.post("/api/quiz/submit", json={"attempt_id": s["attempt_id"], "answers": {}})
    assert len(firsts) > 1


def test_quiz_grade_scale_and_late(client, monkeypatch):
    from quiz_bank import letter_grade
    assert [letter_grade(p) for p in (100, 92, 80, 61, 50, 49)] == ["A", "A-", "B", "C-", "D", "F"]
    s = client.post("/api/quiz/start").json()
    import database
    real = database.now
    monkeypatch.setattr(database, "now", lambda: real() + 11 * 60)
    from quiz_bank import QUESTIONS
    r = client.post("/api/quiz/submit", json={"attempt_id": s["attempt_id"],
                                              "answers": {q["id"]: q["correct"] for q in QUESTIONS}}).json()
    assert r["late"] and r["score"] == 0


def test_gradebook_admin_only(client):
    assert client.get("/api/admin/gradebook").status_code == 200
    c2 = TestClient(client.app)
    c2.post("/api/auth/register", json={"username": "student", "email": "s@example.kz", "password": PW})
    assert c2.get("/api/admin/gradebook").status_code == 403


# ─────────────── Записки ───────────────

def test_note_burn_after_reading(client):
    ct = base64.b64encode(b"\x00" * 40).decode()
    iv = base64.b64encode(b"\x01" * 12).decode()
    nid = client.post("/api/notes", json={"ciphertext": ct, "iv": iv, "ttl": "1h", "label": "x"}).json()["id"]
    anon = TestClient(client.app)                       # получатель без аккаунта
    assert anon.get(f"/api/notes/public/{nid}").json()["exists"]   # просмотр метаданных не сжигает
    assert anon.get(f"/note/{nid}").status_code == 200
    assert anon.post(f"/api/notes/public/{nid}/open").json()["ciphertext"] == ct
    assert anon.post(f"/api/notes/public/{nid}/open").status_code == 404
    mine = client.get("/api/notes/mine").json()["notes"]
    assert mine[0]["status"] == "read"


def test_note_expires(client, monkeypatch):
    ct = base64.b64encode(b"x" * 20).decode()
    nid = client.post("/api/notes", json={"ciphertext": ct, "iv": ct, "ttl": "1h"}).json()["id"]
    import database
    real = database.now
    monkeypatch.setattr(database, "now", lambda: real() + 2 * 3600)
    assert client.post(f"/api/notes/public/{nid}/open").status_code == 404


def test_note_requires_login_to_create():
    from app import app
    assert TestClient(app).post("/api/notes", json={"ciphertext": "AA==", "iv": "AA=="}).status_code == 401
