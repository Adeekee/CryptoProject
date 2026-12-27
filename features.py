"""
features.py — криптоквест (CTF), тест с оценкой, самоуничтожающиеся записки, криптоанализ.
Автор: Әділет Ерланұлы, InfAI-24-1, вариант 6.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import secrets
import time
import unicodedata
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

import auth
import cryptanalysis as ca
import database as db
from quiz_bank import QUESTIONS, QUIZ_SECONDS, QUIZ_SIZE, letter_grade

router = APIRouter()

# ═════════════════════════════════════════════
#  1. КРИПТОКВЕСТ (CTF)
# ═════════════════════════════════════════════
# Ответы НЕ хранятся ни в коде, ни в базе: только SHA-256(соль + нормализованный ответ).
# Проверка — сравнение хэшей за постоянное время.

with open(os.path.join(db.BASE_DIR, "ctf_data.json"), encoding="utf-8") as _f:
    _CTF = json.load(_f)
D = _CTF["data"]
ANSWER_HASHES: Dict[str, str] = _CTF["hashes"]
CTF_SALT = "CryptoLab-CTF-v1|"
HINT_FACTOR = 0.7            # подсказка уменьшает награду до 70 %
WRONG_LIMIT = 10             # не больше 10 неверных попыток…
WRONG_WINDOW = 5 * 60        # …за 5 минут на одно задание

_hm = D["hmac"]["messages"]
CHALLENGES: List[Dict] = [
    {"id": "caesar_hello", "level": 1, "points": 50, "icon": "🏛️", "tool": "theory",
     "ru": {"title": "Привет от Цезаря",
            "text": f"Перехвачено сообщение: <code>{D['caesar_hello']}</code><br>Известно, что Цезарь любил сдвиг 3. Расшифруйте.",
            "hint": "Вкладка «Теория» → мини-демо шифра Цезаря, сдвиг 3, кнопка «Расшифровать»."},
     "kk": {"title": "Цезарьдан сәлем",
            "text": f"Ұсталған хабар: <code>{D['caesar_hello']}</code><br>Цезарь 3 жылжуын жақсы көрген. Шифрын ашыңыз.",
            "hint": "«Теория» беті → Цезарь шифрының мини-демосы, жылжу 3, «Шифрын ашу» батырмасы."}},
    {"id": "base64", "level": 1, "points": 50, "icon": "🔤", "tool": None,
     "ru": {"title": "Это вообще шифр?",
            "text": f"В конфиге нашли «зашифрованный» пароль: <code>{D['base64']}</code><br>Флаг — текст внутри фигурных скобок.",
            "hint": "Это Base64 — кодирование без ключа. В браузере нажмите F12 → Console и выполните atob('…')."},
     "kk": {"title": "Бұл шифр ма?",
            "text": f"Конфигтен «шифрланған» құпиясөз табылды: <code>{D['base64']}</code><br>Жалау — фигуралық жақшадағы мәтін.",
            "hint": "Бұл Base64 — кілтсіз кодтау. Браузерде F12 → Console ашып, atob('…') орындаңыз."}},
    {"id": "avalanche", "level": 1, "points": 50, "icon": "🌊", "tool": "sha",
     "ru": {"title": "Лавина",
            "text": "Сколько <b>бит</b> из 256 отличаются у SHA-256(«CLOUD SYSTEM») и SHA-256(«CLOUD SYSTEM!»)? Ответ — число.",
            "hint": "Вкладка «Отпечаток текста (SHA-256)» считает побитовую разницу автоматически."},
     "kk": {"title": "Көшкін",
            "text": "SHA-256(«CLOUD SYSTEM») мен SHA-256(«CLOUD SYSTEM!») арасында 256 биттің <b>қаншасы</b> өзгеше? Жауап — сан.",
            "hint": "«Мәтін ізі (SHA-256)» беті биттік айырмашылықты автоматты түрде есептейді."}},
    {"id": "caesar_ru", "level": 2, "points": 100, "icon": "📊", "tool": "cryptanalysis",
     "ru": {"title": "Цезарь без ключа",
            "text": f"Сдвиг неизвестен. Внутри — флаг после слова «Флаг:».<div class='ctf-cipher'>{D['caesar_ru']}</div>",
            "hint": "Вкладка «Криптоанализ» → «Взломать Цезаря». Язык — русский."},
     "kk": {"title": "Кілтсіз Цезарь",
            "text": f"Жылжу белгісіз. Ішінде «Флаг:» сөзінен кейін жалау бар.<div class='ctf-cipher'>{D['caesar_ru']}</div>",
            "hint": "«Криптоталдау» беті → «Цезарьды бұзу». Тілі — орыс."}},
    {"id": "vigenere_en", "level": 2, "points": 100, "icon": "🗝️", "tool": "cryptanalysis",
     "ru": {"title": "Виженер на английском",
            "text": f"Ключ неизвестен. Флаг — последнее слово открытого текста.<div class='ctf-cipher'>{D['vigenere_en']}</div>",
            "hint": "«Криптоанализ» → «Взломать Виженера». Программа найдёт длину ключа по индексу совпадений."},
     "kk": {"title": "Ағылшынша Виженер",
            "text": f"Кілт белгісіз. Жалау — ашық мәтіннің соңғы сөзі.<div class='ctf-cipher'>{D['vigenere_en']}</div>",
            "hint": "«Криптоталдау» → «Виженерді бұзу». Бағдарлама кілт ұзындығын сәйкестік индексі арқылы табады."}},
    {"id": "fernet", "level": 2, "points": 100, "icon": "🔒", "tool": "fernet",
     "ru": {"title": "Сейф Fernet",
            "text": f"Ключ: <code>{D['fernet']['key']}</code><br>Токен:<div class='ctf-cipher mono'>{D['fernet']['token']}</div>Флаг — после слова «Флаг:».",
            "hint": "Вкладка «Сейф с ключом (Fernet)» → блок расшифровки внешнего токена."},
     "kk": {"title": "Fernet сейфі",
            "text": f"Кілт: <code>{D['fernet']['key']}</code><br>Токен:<div class='ctf-cipher mono'>{D['fernet']['token']}</div>Жалау — «Флаг:» сөзінен кейін.",
            "hint": "«Кілтті сейф (Fernet)» беті → сыртқы токенді шифрдан шығару блогы."}},
    {"id": "hmac", "level": 2, "points": 100, "icon": "💸", "tool": "hmac",
     "ru": {"title": "Подлинный перевод",
            "text": (f"Банк получил три поручения. Общий ключ HMAC-SHA256: <code>{D['hmac']['key']}</code>. Подлинное только одно. "
                     "Ответ — его номер.<ol class='ctf-list'>" +
                     "".join(f"<li>{m['text']}<br><span class='mono'>MAC: {m['mac']}</span></li>" for m in _hm) + "</ol>"),
            "hint": "Вкладка «Общая печать (HMAC)»: посчитайте MAC каждого текста с этим ключом и сравните."},
     "kk": {"title": "Шынайы аударым",
            "text": (f"Банк үш тапсырма алды. Ортақ HMAC-SHA256 кілті: <code>{D['hmac']['key']}</code>. Тек біреуі шынайы. "
                     "Жауап — оның нөмірі.<ol class='ctf-list'>" +
                     "".join(f"<li>{m['text']}<br><span class='mono'>MAC: {m['mac']}</span></li>" for m in _hm) + "</ol>"),
            "hint": "«Ортақ мөр (HMAC)» беті: әр мәтіннің MAC мәнін осы кілтпен есептеп, салыстырыңыз."}},
    {"id": "hash_dict", "level": 2, "points": 100, "icon": "📖", "tool": "sha",
     "ru": {"title": "Атака по словарю",
            "text": (f"Из базы утёк хэш пароля без соли: <div class='ctf-cipher mono'>{D['hash_dict']['hash']}</div>"
                     f"Пароль — одно из слов: <code>{', '.join(D['hash_dict']['words'])}</code>. Какое?"),
            "hint": "Посчитайте SHA-256 каждого слова (строчными буквами) на вкладке SHA-256. Вот почему нужна соль и scrypt!"},
     "kk": {"title": "Сөздік шабуылы",
            "text": (f"Дерекқордан тұзсыз құпиясөз хэші тарап кетті: <div class='ctf-cipher mono'>{D['hash_dict']['hash']}</div>"
                     f"Құпиясөз — мына сөздердің бірі: <code>{', '.join(D['hash_dict']['words'])}</code>. Қайсысы?"),
            "hint": "SHA-256 бетінде әр сөздің (кіші әріптермен) хэшін есептеңіз. Сондықтан тұз бен scrypt қажет!"}},
    {"id": "vigenere_ru", "level": 3, "points": 200, "icon": "🕵️", "tool": "cryptanalysis",
     "ru": {"title": "Ключ Коркыта",
            "text": f"Русский текст зашифрован Виженером. <b>Флаг — сам ключ.</b><div class='ctf-cipher'>{D['vigenere_ru']}</div>",
            "hint": "«Криптоанализ» → Виженер, язык «Русский». Посмотрите на таблицу индекса совпадений."},
     "kk": {"title": "Қорқыт кілті",
            "text": f"Орысша мәтін Виженермен шифрланған. <b>Жалау — кілттің өзі.</b><div class='ctf-cipher'>{D['vigenere_ru']}</div>",
            "hint": "«Криптоталдау» → Виженер, тілі «Орыс». Сәйкестік индексі кестесіне қараңыз."}},
    {"id": "stego", "level": 3, "points": 200, "icon": "🖼️", "tool": "stego",
     "ru": {"title": "Открытка из Кызылорды",
            "text": (f"Обычная открытка? <a href='{D['stego']['file']}' download>⬇ Скачать postcard.png</a><br>"
                     f"Говорят, внутри что-то спрятано. Пароль: <code>{D['stego']['password']}</code>"),
            "hint": "Вкладка «Стеганография» → «Извлечь сообщение», загрузите картинку и введите пароль."},
     "kk": {"title": "Қызылордадан ашықхат",
            "text": (f"Қарапайым ашықхат па? <a href='{D['stego']['file']}' download>⬇ postcard.png жүктеу</a><br>"
                     f"Ішінде бірдеңе жасырылған дейді. Құпиясөз: <code>{D['stego']['password']}</code>"),
            "hint": "«Стеганография» беті → «Хабарды шығару», суретті жүктеп, құпиясөзді енгізіңіз."}},
    {"id": "rsa_toy", "level": 3, "points": 200, "icon": "🧮", "tool": None,
     "ru": {"title": "Игрушечный RSA",
            "text": (f"Открытый ключ: n = <b>{D['rsa_toy']['n']}</b>, e = <b>{D['rsa_toy']['e']}</b>. "
                     f"Шифротекст c = <b>{D['rsa_toy']['c']}</b>. Найдите исходное число m."),
            "hint": "n маленькое: 3233 = 61 · 53. φ(n) = 60 · 52, d = e⁻¹ mod φ(n), m = c^d mod n. В Python: pow(17, -1, 3120)."},
     "kk": {"title": "Ойыншық RSA",
            "text": (f"Ашық кілт: n = <b>{D['rsa_toy']['n']}</b>, e = <b>{D['rsa_toy']['e']}</b>. "
                     f"Шифрмәтін c = <b>{D['rsa_toy']['c']}</b>. Бастапқы m санын табыңыз."),
            "hint": "n кішкентай: 3233 = 61 · 53. φ(n) = 60 · 52, d = e⁻¹ mod φ(n), m = c^d mod n. Python-да: pow(17, -1, 3120)."}},
    {"id": "signature", "level": 3, "points": 200, "icon": "✍️", "tool": "verify",
     "ru": {"title": "Подделка приказа",
            "text": ("Декан подписал один приказ, но в сеть утекли три версии. Какая подлинная? Ответ — номер версии.<br>" +
                     " · ".join(f"<a href='{u}' download>⬇ версия {i + 1}</a>" for i, u in enumerate(D['signature']['files'])) +
                     f" · <a href='{D['signature']['sig']}' download>⬇ подпись .sig.json</a>"),
            "hint": "Вкладка «Проверить документ»: загрузите каждую версию вместе с одной и той же подписью."},
     "kk": {"title": "Бұйрықты қолдан жасау",
            "text": ("Декан бір бұйрыққа қол қойды, бірақ желіге үш нұсқасы тарады. Қайсысы шынайы? Жауап — нұсқа нөмірі.<br>" +
                     " · ".join(f"<a href='{u}' download>⬇ {i + 1}-нұсқа</a>" for i, u in enumerate(D['signature']['files'])) +
                     f" · <a href='{D['signature']['sig']}' download>⬇ қолтаңба .sig.json</a>"),
            "hint": "«Құжатты тексеру» беті: әр нұсқаны бір қолтаңбамен бірге жүктеңіз."}},
]

# ── Уровень «Мастер»: задания на нововведения версии 3.1 ──
_dh, _ch = D["dh_eve"], D["chain"]
_chain_html = "<ol class='ctf-chain'>" + "".join(
    f"<li><b>#{r['n']}</b> {r['text']}<span class='mono'>prev {r['prev'][:16]}… · hash {r['hash'][:16]}…</span></li>"
    for r in _ch) + "</ol>"
_chain_full = "<details class='ctf-raw'><summary>{}</summary><pre class='mono'>" + "\n".join(
    f"#{r['n']} prev={r['prev']}\n   text={r['text']}\n   hash={r['hash']}" for r in _ch) + "</pre></details>"
CHALLENGES += [
    {"id": "dh_eve", "level": 4, "points": 250, "icon": "⇄", "tool": "ecdh",
     "ru": {"title": "Ева подслушивает",
            "text": (f"Алиса и Боб договорились о ключе по Диффи–Хеллману: p = <b>{_dh['p']}</b>, g = <b>{_dh['g']}</b>. "
                     f"Ева перехватила A = <b>{_dh['A']}</b> и B = <b>{_dh['B']}</b>. Числа маленькие — помогите Еве. "
                     "Ответ — общий секрет."),
            "hint": f"Найдите a, при котором {_dh['g']}^a mod {_dh['p']} = {_dh['A']} (перебор a от 1 до 96). Секрет = B^a mod p. В Python: next(a for a in range(1, 97) if pow(5, a, 97) == {_dh['A']})."},
     "kk": {"title": "Ева тыңдап отыр",
            "text": (f"Алиса мен Боб Диффи–Хеллман бойынша кілт келісті: p = <b>{_dh['p']}</b>, g = <b>{_dh['g']}</b>. "
                     f"Ева A = <b>{_dh['A']}</b> және B = <b>{_dh['B']}</b> мәндерін ұстап алды. Сандар кішкентай — Еваға көмектесіңіз. "
                     "Жауап — ортақ құпия."),
            "hint": f"{_dh['g']}^a mod {_dh['p']} = {_dh['A']} болатын a-ны табыңыз (a-ны 1-ден 96-ға дейін іріктеу). Құпия = B^a mod p."}},
    {"id": "chain_forgery", "level": 4, "points": 250, "icon": "⛓", "tool": "sha",
     "ru": {"title": "Подчищенный журнал",
            "text": ("Журнал сервера — хэш-цепочка: hash = SHA-256(prev + \"|\" + text). Кто-то поправил одну запись, "
                     "но хэши оставил прежними. Какая запись подделана? Ответ — её номер." + _chain_html +
                     _chain_full.format("Полные хэши для проверки")),
            "hint": "Для каждой записи посчитайте SHA-256 строки prev|text (prev целиком, без пробелов вокруг |) на вкладке SHA-256 и сравните с hash. Так же работает «Неизменяемый журнал» в админ-панели."},
     "kk": {"title": "Тазаланған журнал",
            "text": ("Сервер журналы — хэш-тізбек: hash = SHA-256(prev + \"|\" + text). Біреу бір жазбаны түзеткен, "
                     "бірақ хэштерді өзгертпеген. Қай жазба жалған? Жауап — оның нөмірі." + _chain_html +
                     _chain_full.format("Тексеруге арналған толық хэштер")),
            "hint": "Әр жазба үшін SHA-256 бетінде prev|text жолының хэшін есептеп, hash-пен салыстырыңыз."}},
    {"id": "kanon", "level": 4, "points": 250, "icon": "⚠", "tool": "account",
     "ru": {"title": "Что уходит в сеть",
            "text": (f"Студент проверяет пароль <code>{D['kanon']['password']}</code> на утечку через Have I Been Pwned. "
                     "Какие символы браузер отправит в интернет? Ответ — эти символы."),
            "hint": "k-анонимность: в сеть уходят первые 5 символов SHA-1 пароля в верхнем регистре. Вкладка «Аккаунт» → «Не утёк ли ваш пароль?» показывает их на шаге 2."},
     "kk": {"title": "Желіге не кетеді",
            "text": (f"Студент <code>{D['kanon']['password']}</code> құпиясөзін Have I Been Pwned арқылы тексереді. "
                     "Браузер интернетке қандай таңбаларды жібереді? Жауап — сол таңбалар."),
            "hint": "k-анонимдік: желіге құпиясөздің SHA-1 мәнінің алғашқы 5 таңбасы (бас әріптермен) кетеді. «Аккаунт» → «Құпиясөзіңіз ағып кетпеді ме?» 2-қадамда көрсетеді."}},
]
CH_BY_ID = {c["id"]: c for c in CHALLENGES}
CTF_MAX = sum(c["points"] for c in CHALLENGES)


def normalize_answer(a: str) -> str:
    a = unicodedata.normalize("NFC", a or "").strip().upper()
    if a.startswith("FLAG{") and a.endswith("}"):
        a = a[5:-1]
    return " ".join(a.replace("Ё", "Е").split())


def answer_hash(a: str) -> str:
    return hashlib.sha256((CTF_SALT + normalize_answer(a)).encode()).hexdigest()


def ctf_points(user_id: int) -> int:
    r = db.query_one("SELECT COALESCE(SUM(points),0) AS p FROM ctf_solves WHERE user_id=?", (user_id,))
    return r["p"]


class FlagIn(BaseModel):
    answer: str


@router.get("/api/ctf/challenges")
def api_ctf_list(request: Request, lang: str = "ru"):
    u = auth.require_user(request)
    lang = lang if lang in ("ru", "kk") else "ru"
    solved = {r["challenge_id"]: r for r in db.query("SELECT challenge_id, points, ts FROM ctf_solves WHERE user_id=?", (u["id"],))}
    hints = {r["challenge_id"] for r in db.query("SELECT challenge_id FROM ctf_hints WHERE user_id=?", (u["id"],))}
    stats = {r["challenge_id"]: r["n"] for r in db.query("SELECT challenge_id, COUNT(*) AS n FROM ctf_solves GROUP BY challenge_id")}
    first = {r["challenge_id"]: r["username"] for r in db.query(
        "SELECT s.challenge_id, u.username FROM ctf_solves s JOIN users u ON u.id=s.user_id "
        "WHERE s.ts = (SELECT MIN(ts) FROM ctf_solves s2 WHERE s2.challenge_id = s.challenge_id)")}
    out = []
    for c in CHALLENGES:
        t = c[lang]
        out.append({
            "id": c["id"], "level": c["level"], "points": c["points"], "icon": c["icon"], "tool": c["tool"],
            "title": t["title"], "text": t["text"],
            "hint": t["hint"] if c["id"] in hints or c["id"] in solved else None,
            "hint_used": c["id"] in hints, "solved": c["id"] in solved,
            "earned": solved[c["id"]]["points"] if c["id"] in solved else 0,
            "solvers": stats.get(c["id"], 0), "first_blood": first.get(c["id"]),
        })
    return {"challenges": out, "points": ctf_points(u["id"]), "max": CTF_MAX, "username": u["username"],
            "solved": len(solved), "total": len(CHALLENGES)}


@router.post("/api/ctf/{cid}/hint")
def api_ctf_hint(cid: str, request: Request, lang: str = "ru"):
    u = auth.require_user(request)
    c = CH_BY_ID.get(cid)
    if not c:
        raise HTTPException(404, "err_not_found")
    db.execute("INSERT OR IGNORE INTO ctf_hints(user_id, challenge_id, ts) VALUES (?,?,?)", (u["id"], cid, db.now()))
    return {"hint": c[lang if lang in ("ru", "kk") else "ru"]["hint"]}


@router.post("/api/ctf/{cid}/submit")
def api_ctf_submit(cid: str, body: FlagIn, request: Request):
    u = auth.require_user(request)
    c = CH_BY_ID.get(cid)
    if not c:
        raise HTTPException(404, "err_not_found")
    if db.query_one("SELECT id FROM ctf_solves WHERE user_id=? AND challenge_id=?", (u["id"], cid)):
        return {"correct": True, "already": True}
    wrong = db.query_one("SELECT COUNT(*) AS n FROM ctf_attempts WHERE user_id=? AND challenge_id=? AND correct=0 AND ts>?",
                         (u["id"], cid, db.now() - WRONG_WINDOW))["n"]
    if wrong >= WRONG_LIMIT:
        raise HTTPException(429, "err_ctf_rate")
    ok = secrets.compare_digest(answer_hash(body.answer), ANSWER_HASHES[cid])
    db.execute("INSERT INTO ctf_attempts(user_id, challenge_id, ts, correct) VALUES (?,?,?,?)",
               (u["id"], cid, db.now(), int(ok)))
    if not ok:
        auth.log_activity(u, "ctf_wrong", c["ru"]["title"], "WRONG")
        return {"correct": False, "left": WRONG_LIMIT - wrong - 1}
    hint = db.query_one("SELECT 1 AS x FROM ctf_hints WHERE user_id=? AND challenge_id=?", (u["id"], cid))
    pts = int(c["points"] * (HINT_FACTOR if hint else 1))
    first = db.query_one("SELECT COUNT(*) AS n FROM ctf_solves WHERE challenge_id=?", (cid,))["n"] == 0
    db.execute("INSERT INTO ctf_solves(user_id, challenge_id, points, ts) VALUES (?,?,?,?)", (u["id"], cid, pts, db.now()))
    auth.log_activity(u, "ctf_solved", f"{c['ru']['title']} · +{pts}", "OK")
    return {"correct": True, "points": pts, "first_blood": first, "total": ctf_points(u["id"])}


@router.get("/api/ctf/leaderboard")
def api_ctf_leaderboard(request: Request):
    u = auth.require_user(request)
    rows = db.query(
        "SELECT u.id, u.username, u.full_name, COALESCE(SUM(s.points),0) AS points, COUNT(s.id) AS solved, "
        "MAX(s.ts) AS last_ts FROM users u LEFT JOIN ctf_solves s ON s.user_id=u.id "
        "GROUP BY u.id HAVING COUNT(s.id) > 0 ORDER BY points DESC, last_ts ASC LIMIT 50")
    for i, r in enumerate(rows):
        r["rank"] = i + 1
        r["me"] = r["id"] == u["id"]
    return {"leaders": rows, "max": CTF_MAX, "total": len(CHALLENGES)}


# ═════════════════════════════════════════════
#  2. ТЕСТ ПО КРИПТОГРАФИИ
# ═════════════════════════════════════════════
Q_BY_ID = {q["id"]: q for q in QUESTIONS}
QUIZ_GRACE = 30  # секунд на задержку сети


class QuizSubmit(BaseModel):
    attempt_id: int
    answers: Dict[str, int]


def _q_public(q: Dict, lang: str, order: List[int]) -> Dict:
    t = q[lang]
    return {"id": q["id"], "q": t["q"], "o": [t["o"][i] for i in order]}


@router.post("/api/quiz/start")
def api_quiz_start(request: Request, lang: str = "ru"):
    u = auth.require_user(request)
    lang = lang if lang in ("ru", "kk") else "ru"
    open_attempt = db.query_one("SELECT * FROM quiz_attempts WHERE user_id=? AND finished_at IS NULL AND deadline>?",
                                (u["id"], db.now()))
    if open_attempt:
        ids = json.loads(open_attempt["question_ids"])
        orders = json.loads(open_attempt["option_orders"])
        att_id, deadline = open_attempt["id"], open_attempt["deadline"]
    else:
        rnd = random.SystemRandom()   # криптографически стойкий генератор: порядок нельзя предсказать
        ids = [q["id"] for q in rnd.sample(QUESTIONS, QUIZ_SIZE)]
        orders = {i: rnd.sample(range(len(Q_BY_ID[i]["ru"]["o"])), len(Q_BY_ID[i]["ru"]["o"])) for i in ids}
        deadline = db.now() + QUIZ_SECONDS
        att_id = db.execute("INSERT INTO quiz_attempts(user_id, question_ids, option_orders, started_at, deadline) "
                            "VALUES (?,?,?,?,?)", (u["id"], json.dumps(ids), json.dumps(orders), db.now(), deadline))
    return {"attempt_id": att_id, "deadline": deadline, "server_now": db.now(), "seconds": QUIZ_SECONDS,
            "questions": [_q_public(Q_BY_ID[i], lang, orders[i]) for i in ids]}


@router.post("/api/quiz/submit")
def api_quiz_submit(body: QuizSubmit, request: Request, lang: str = "ru"):
    u = auth.require_user(request)
    lang = lang if lang in ("ru", "kk") else "ru"
    a = db.query_one("SELECT * FROM quiz_attempts WHERE id=? AND user_id=?", (body.attempt_id, u["id"]))
    if not a:
        raise HTTPException(404, "err_not_found")
    if a["finished_at"]:
        raise HTTPException(409, "err_quiz_finished")
    late = db.now() > a["deadline"] + QUIZ_GRACE
    ids = json.loads(a["question_ids"])
    orders = json.loads(a["option_orders"])
    review, score = [], 0
    for qid in ids:
        q, order = Q_BY_ID[qid], orders[qid]
        given = None if late else body.answers.get(qid)          # индекс в перемешанном порядке
        correct_shown = order.index(q["correct"])
        ok = given == correct_shown
        score += ok
        review.append({"id": qid, "q": q[lang]["q"], "o": [q[lang]["o"][i] for i in order], "given": given,
                       "correct": correct_shown, "ok": ok, "explain": q[lang]["e"]})
    percent = round(100 * score / len(ids), 1)
    grade = letter_grade(percent)
    db.execute("UPDATE quiz_attempts SET finished_at=?, answers=?, score=?, total=?, percent=?, grade=?, late=? WHERE id=?",
               (db.now(), json.dumps(body.answers), score, len(ids), percent, grade, int(late), a["id"]))
    auth.log_activity(u, "quiz_finished", f"{score}/{len(ids)} · {percent}% · {grade}", "LATE" if late else "OK")
    return {"score": score, "total": len(ids), "percent": percent, "grade": grade, "late": late, "review": review,
            "duration": round(db.now() - a["started_at"])}


@router.get("/api/quiz/history")
def api_quiz_history(request: Request):
    u = auth.require_user(request)
    rows = db.query("SELECT id, started_at, finished_at, score, total, percent, grade, late FROM quiz_attempts "
                    "WHERE user_id=? AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 20", (u["id"],))
    best = max((r["percent"] for r in rows), default=None)
    return {"attempts": rows, "best": best}


@router.get("/api/admin/gradebook")
def api_admin_gradebook(request: Request):
    """Ведомость: лучший результат теста и очки квеста для каждого пользователя."""
    auth.require_admin(request)
    rows = db.query(
        "SELECT u.id, u.username, u.full_name, u.role, "
        "(SELECT MAX(percent) FROM quiz_attempts q WHERE q.user_id=u.id AND q.finished_at IS NOT NULL) AS best_percent, "
        "(SELECT COUNT(*) FROM quiz_attempts q WHERE q.user_id=u.id AND q.finished_at IS NOT NULL) AS quiz_attempts, "
        "(SELECT MAX(finished_at) FROM quiz_attempts q WHERE q.user_id=u.id) AS last_quiz, "
        "(SELECT COALESCE(SUM(points),0) FROM ctf_solves s WHERE s.user_id=u.id) AS ctf_points, "
        "(SELECT COUNT(*) FROM ctf_solves s WHERE s.user_id=u.id) AS ctf_solved, "
        "(SELECT COUNT(*) FROM activity a WHERE a.user_id=u.id AND a.operation='report_run') AS reports "
        "FROM users u ORDER BY u.id")
    for r in rows:
        r["best_grade"] = letter_grade(r["best_percent"]) if r["best_percent"] is not None else None
    return {"rows": rows, "ctf_max": CTF_MAX, "ctf_total": len(CHALLENGES), "quiz_size": QUIZ_SIZE}


# ═════════════════════════════════════════════
#  3. САМОУНИЧТОЖАЮЩИЕСЯ ЗАПИСКИ
#  Шифрование AES-256-GCM выполняется в браузере. Ключ живёт только во фрагменте
#  ссылки (#…), который браузер не отправляет на сервер. Сервер хранит шифротекст
#  и удаляет его сразу после первого прочтения.
# ═════════════════════════════════════════════
NOTE_TTLS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
NOTE_MAX = 40_000


class NoteIn(BaseModel):
    ciphertext: str
    iv: str
    salt: Optional[str] = None
    has_password: bool = False
    ttl: str = "24h"
    label: str = ""


def _cleanup_notes() -> None:
    db.execute("UPDATE notes SET ciphertext=NULL, iv=NULL, salt=NULL WHERE expires_at<? AND ciphertext IS NOT NULL",
               (db.now(),))


def _b64ok(s: str) -> bool:
    try:
        base64.b64decode(s, validate=True)
        return True
    except Exception:
        return False


@router.post("/api/notes")
def api_note_create(body: NoteIn, request: Request):
    u = auth.require_user(request)
    auth.rate_limit(request, "note_create", 30, 3600)
    if len(body.ciphertext) > NOTE_MAX or not _b64ok(body.ciphertext) or not _b64ok(body.iv):
        raise HTTPException(422, "err_note_bad")
    ttl = NOTE_TTLS.get(body.ttl, 86400)
    nid = secrets.token_urlsafe(16)
    db.execute("INSERT INTO notes(id, user_id, ciphertext, iv, salt, has_password, label, created_at, expires_at) "
               "VALUES (?,?,?,?,?,?,?,?,?)",
               (nid, u["id"], body.ciphertext, body.iv, body.salt, int(body.has_password), body.label.strip()[:60],
                db.now(), db.now() + ttl))
    auth.log_activity(u, "note_created", f"{body.label.strip()[:40]} · {body.ttl}")
    return {"id": nid, "expires_at": db.now() + ttl}


@router.get("/api/notes/mine")
def api_notes_mine(request: Request):
    u = auth.require_user(request)
    _cleanup_notes()
    rows = db.query("SELECT id, label, has_password, created_at, expires_at, read_at, reader_ip, "
                    "length(ciphertext) AS size FROM notes WHERE user_id=? ORDER BY created_at DESC LIMIT 30", (u["id"],))
    for r in rows:
        r["status"] = "read" if r["read_at"] else ("expired" if r["expires_at"] < db.now() else "waiting")
        r["id_short"] = r["id"][:8] + "…"
    return {"notes": rows}


@router.delete("/api/notes/{nid}")
def api_note_delete(nid: str, request: Request):
    u = auth.require_user(request)
    db.execute("DELETE FROM notes WHERE id=? AND user_id=?", (nid, u["id"]))
    return {"ok": True}


@router.get("/api/notes/public/{nid}")
def api_note_meta(nid: str):
    """Только метаданные — записка при этом НЕ уничтожается (защита от предпросмотра ссылок в мессенджерах)."""
    _cleanup_notes()
    r = db.query_one("SELECT n.has_password, n.created_at, n.expires_at, n.read_at, n.ciphertext IS NOT NULL AS alive, "
                     "u.username FROM notes n JOIN users u ON u.id=n.user_id WHERE n.id=?", (nid,))
    if not r:
        raise HTTPException(404, "err_note_gone")
    return {"exists": bool(r["alive"]), "has_password": bool(r["has_password"]), "from": r["username"],
            "created_at": r["created_at"], "expires_at": r["expires_at"], "read_at": r["read_at"]}


@router.post("/api/notes/public/{nid}/open")
def api_note_open(nid: str, request: Request):
    auth.rate_limit(request, "note_open", 60, 600)
    _cleanup_notes()
    with db.connect() as c:
        r = c.execute("SELECT ciphertext, iv, salt, has_password FROM notes WHERE id=? AND ciphertext IS NOT NULL",
                      (nid,)).fetchone()
        if not r:
            raise HTTPException(404, "err_note_gone")
        # Стираем только если шифротекст ещё на месте: из двух одновременных открытий сработает одно
        cur = c.execute("UPDATE notes SET ciphertext=NULL, iv=NULL, salt=NULL, read_at=?, reader_ip=? "
                        "WHERE id=? AND ciphertext IS NOT NULL", (db.now(), auth.client_ip(request), nid))
        if cur.rowcount != 1:
            raise HTTPException(404, "err_note_gone")
    return {"ciphertext": r["ciphertext"], "iv": r["iv"], "salt": r["salt"], "has_password": bool(r["has_password"])}


# ═════════════════════════════════════════════
#  4. КРИПТОАНАЛИЗ
# ═════════════════════════════════════════════

class AnalyzeIn(BaseModel):
    text: str
    lang: Optional[str] = None
    force_length: Optional[int] = None


def _lang(body: AnalyzeIn) -> str:
    return body.lang if body.lang in ca.LANGS else ca.detect_language(body.text)


@router.post("/api/cryptanalysis/frequency")
def api_ca_frequency(body: AnalyzeIn, request: Request):
    lang = _lang(body)
    table = ca.frequency_table(body.text[:20000], lang)
    idx = ca.letters_of(body.text, ca.LANGS[lang]["alphabet"])
    auth.log_activity(getattr(request.state, "user", None), "ca_frequency", f"{lang} · {len(idx)} букв")
    return {"lang": lang, "letters": len(idx), "table": table,
            "ic": round(ca.index_of_coincidence(idx, len(ca.LANGS[lang]["alphabet"])), 4)}


@router.post("/api/cryptanalysis/caesar")
def api_ca_caesar(body: AnalyzeIn, request: Request):
    try:
        r = ca.break_caesar(body.text[:20000], _lang(body))
    except ValueError:
        raise HTTPException(422, "err_text_short")
    auth.log_activity(getattr(request.state, "user", None), "ca_caesar", f"{r['lang']} · сдвиг {r['shift']}")
    return r


@router.post("/api/cryptanalysis/vigenere")
def api_ca_vigenere(body: AnalyzeIn, request: Request):
    try:
        r = ca.break_vigenere(body.text[:20000], _lang(body), force_length=body.force_length)
    except ValueError:
        raise HTTPException(422, "err_text_short")
    auth.log_activity(getattr(request.state, "user", None), "ca_vigenere", f"{r['lang']} · ключ {r['key']}")
    return r


@router.get("/api/cryptanalysis/sample")
def api_ca_sample(lang: str = "ru", cipher: str = "caesar"):
    from crypto_service import caesar_cipher, vigenere_cipher
    lang = lang if lang in ca.SAMPLES else "ru"
    plain = ca.SAMPLES[lang]
    rnd = random.SystemRandom()
    if cipher == "vigenere":
        keys = {"ru": ["КОБЫЗ", "СЫРДАРЬЯ", "ШИФР", "ҚҰПИЯ", "АЛМАТЫ"], "kk": ["ДОМБЫРА", "КІЛТ", "АСТАНА", "ҚҰПИЯ"],
                "en": ["LEMON", "ORACLE", "CIPHER", "SECRET"]}[lang]
        return {"text": vigenere_cipher(plain, rnd.choice(keys), True), "lang": lang}
    m = len(ca.LANGS[lang]["alphabet"])
    return {"text": caesar_cipher(plain, rnd.randint(1, m - 1), True), "lang": lang}


# ═════════════════════════════════════════════
#  5. Журнал операций, которые выполняются в браузере (стеганография, записки)
# ═════════════════════════════════════════════
CLIENT_OPS = {"stego_embed", "stego_extract", "note_opened"}


class ClientOpIn(BaseModel):
    operation: str
    detail: str = ""


@router.post("/api/activity/client")
def api_client_op(body: ClientOpIn, request: Request):
    u = auth.require_user(request)
    if body.operation not in CLIENT_OPS:
        raise HTTPException(422, "err_not_found")
    auth.log_activity(u, body.operation, body.detail[:120])
    return {"ok": True}
