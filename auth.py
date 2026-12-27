"""
auth.py — аккаунты: регистрация, вход, 2FA, восстановление пароля, сессии,
личный сейф ключей, журнал безопасности и панель преподавателя.
Автор: Әділет Ерланұлы, InfAI-24-1, вариант 6.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

import config
import database as db
import ledger
import mailer
import security as sec

router = APIRouter()

# ─────────────────────────────────────────────
#  Настройки
# ─────────────────────────────────────────────
SESSION_COOKIE = "lab_session"
SESSION_TTL = 12 * 3600            # сессия живёт 12 часов
MAX_FAILED = 5                     # после 5 неверных попыток…
LOCK_SECONDS = 5 * 60              # …вход блокируется на 5 минут
RESET_TTL = 15 * 60                # ссылка сброса пароля живёт 15 минут
VERIFY_TTL = 24 * 3600
PENDING_2FA_TTL = 5 * 60
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")

# В оперативной памяти (никогда не пишется на диск):
DEK_CACHE: Dict[str, str] = {}              # хэш токена сессии → DEK личного сейфа
PENDING_2FA: Dict[str, Dict[str, Any]] = {} # временный токен → {user_id, dek, expires}
_lock = threading.Lock()


CODE_TTL = 10 * 60                 # 6-значный код из письма живёт 10 минут
CODE_MAX_ATTEMPTS = 5              # …и даёт 5 попыток ввода
ADMIN_ROLES = ("owner", "admin")


def smtp_configured() -> bool:
    """Настоящая почта подключена (Brevo / Resend / SMTP), а не учебный ящик."""
    return config.mail_provider() != "demo"


_server_key_cache: Dict[str, bytes] = {}


def server_key() -> bytes:
    """
    Ключ сервера (Fernet). На хостинге берётся из переменной SERVER_KEY — диск там может
    очищаться при каждом обновлении, а ключ должен оставаться прежним.
    Любая длинная случайная строка превращается в ключ через SHA-256.
    """
    secret = config.env("SERVER_KEY")
    if secret:
        return base64.urlsafe_b64encode(hashlib.sha256(b"cryptolab-server-key|" + secret.encode()).digest())
    path = os.path.join(db.data_dir(), "server.key")
    if path not in _server_key_cache:
        _server_key_cache[path] = sec.load_or_create_server_key(path)
    return _server_key_cache[path]


def server_fernet() -> Fernet:
    return Fernet(server_key())


def pepper() -> bytes:
    return hashlib.sha256(b"recovery-pepper|" + server_key()).digest()


# ─────────────────────────────────────────────
#  Вспомогательные функции
# ─────────────────────────────────────────────

def client_ip(request: Request) -> str:
    # За прокси хостинга настоящий адрес приходит в X-Forwarded-For (uvicorn --proxy-headers кладёт его в client.host)
    return request.client.host if request.client else "?"


_RATE: Dict[tuple, deque] = defaultdict(deque)
_rate_lock = threading.Lock()


def rate_limit(request: Request, bucket: str, limit: int, window: int) -> None:
    """Не больше limit запросов за window секунд с одного IP-адреса (защита от ботов и массового перебора)."""
    if not config.rate_limits_enabled():
        return
    key, t = (bucket, client_ip(request)), time.time()
    with _rate_lock:
        q = _RATE[key]
        while q and q[0] < t - window:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, f"err_rate_ip:{int(q[0] + window - t) + 1}")
        q.append(t)


def chain_key() -> bytes:
    """Ключ HMAC для хэш-цепочки журнала (выводится из ключа сервера)."""
    return hashlib.sha256(b"audit-chain|" + server_key()).digest()


def log_event(user_id: Optional[int], event: str, request: Optional[Request] = None, detail: str = "") -> None:
    ip = client_ip(request) if request else None
    db.execute(
        "INSERT INTO security_events(user_id, ts, event, ip, detail) VALUES (?,?,?,?,?)",
        (user_id, db.now(), event, ip, detail[:300]),
    )
    # Та же запись — в неизменяемый журнал (хэш-цепочку)
    ledger.append(chain_key(), f"user:{user_id}" if user_id else "system", event, ip, detail[:300])


def log_activity(user: Optional[Dict[str, Any]], operation: str, detail: str = "", status: str = "OK") -> None:
    if not user:
        return
    db.execute(
        "INSERT INTO activity(user_id, ts, operation, detail, status) VALUES (?,?,?,?,?)",
        (user["id"], db.now(), operation, detail[:300], status),
    )


def public_user(u: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": u["id"], "username": u["username"], "email": u["email"], "full_name": u["full_name"],
        "role": u["role"], "email_verified": bool(u["email_verified"]),
        "totp_enabled": bool(u["totp_enabled"]), "created_at": u["created_at"],
        "last_login_at": u["last_login_at"], "password_changed_at": u["password_changed_at"],
    }


def base_url(request: Request) -> str:
    return config.public_url() or str(request.base_url).rstrip("/")


def send_mail(to_email: str, subject: str, body: str, link: str = "", html_body: Optional[str] = None) -> str:
    """Письмо через настоящую почту (config.mail_provider) или в учебный ящик /mailbox."""
    mode = mailer.send(to_email, subject, body, html_body)
    if mode == "demo":
        db.execute("INSERT INTO outbox(ts, to_email, subject, body, link) VALUES (?,?,?,?,?)",
                   (db.now(), to_email, subject, body, link))
        try:
            print(f"\n[ДЕМО-ПОЧТА] → {to_email}\n  {subject}\n  {link}\n")
        except Exception:
            pass
    return mode


def safe_send(to_email: str, subject: str, body: str, link: str = "", html_body: Optional[str] = None) -> str:
    """То же, но ошибка почтового сервиса не роняет запрос: пишем её в лог сервера."""
    try:
        return send_mail(to_email, subject, body, link, html_body)
    except mailer.MailError as e:
        print(f"[ПОЧТА] не удалось отправить письмо на {to_email}: {e}")
        return "error"


def create_email_token(user_id: int, purpose: str, ttl: int) -> str:
    token = sec.new_token()
    db.execute(
        "INSERT INTO email_tokens(user_id, purpose, token_hash, created_at, expires_at) VALUES (?,?,?,?,?)",
        (user_id, purpose, sec.token_hash(token), db.now(), db.now() + ttl),
    )
    return token


def consume_email_token(token: str, purpose: str, mark_used: bool = True) -> Optional[Dict[str, Any]]:
    row = db.query_one(
        "SELECT * FROM email_tokens WHERE token_hash=? AND purpose=?", (sec.token_hash(token or ""), purpose))
    if not row or row["used_at"] or row["expires_at"] < db.now():
        return None
    if mark_used:
        db.execute("UPDATE email_tokens SET used_at=? WHERE id=?", (db.now(), row["id"]))
    return row


def send_verification(user: Dict[str, Any], request: Request) -> str:
    token = create_email_token(user["id"], "verify", VERIFY_TTL)
    link = f"{base_url(request)}/verify?token={token}"
    name = user['full_name'] or user['username']
    body = (f"Здравствуйте, {name}!\n\n"
            f"Подтвердите адрес почты для Лаборатории цифровой подписи:\n{link}\n\n"
            f"Ссылка действует 24 часа.")
    html_body = mailer.render_html("Подтвердите почту", f"Здравствуйте, {name}! Нажмите кнопку, чтобы подтвердить адрес почты.",
                                   link=link, link_text="Подтвердить почту", note="Ссылка действует 24 часа.")
    return safe_send(user["email"], "Подтверждение почты — CryptoLab", body, link, html_body)


def code_hash(user_id: int, code: str) -> str:
    """6-значный код хранится как HMAC-SHA256 с перцем сервера: из базы его не узнать."""
    return hmac.new(pepper(), f"reset-code|{user_id}|{code}".encode(), hashlib.sha256).hexdigest()


def promote_owner_if_needed(user_id: int, request: Optional[Request] = None) -> None:
    """Владелец сайта = OWNER_EMAIL. Права даются только после подтверждения почты,
    иначе любой зарегистрировался бы на чужой адрес и стал владельцем."""
    owner = config.owner_email()
    if not owner:
        return
    u = db.query_one("SELECT id, email, role, email_verified FROM users WHERE id=?", (user_id,))
    if u and u["email"] == owner and u["email_verified"] and u["role"] != "owner":
        db.execute("UPDATE users SET role='owner' WHERE id=?", (user_id,))
        log_event(user_id, "role_changed", request, f"{u['role']} → owner (OWNER_EMAIL)")


# ─────────────────────────────────────────────
#  Сессии
# ─────────────────────────────────────────────

def create_session(response: Response, request: Request, user_id: int, dek: Optional[str]) -> None:
    token = sec.new_token()
    th = sec.token_hash(token)
    t = db.now()
    db.execute(
        "INSERT INTO sessions(user_id, token_hash, created_at, last_seen_at, expires_at, ip, user_agent) "
        "VALUES (?,?,?,?,?,?,?)",
        (user_id, th, t, t, t + SESSION_TTL, client_ip(request), (request.headers.get("user-agent") or "")[:200]),
    )
    if dek:
        DEK_CACHE[th] = dek
    db.execute("UPDATE users SET last_login_at=?, failed_attempts=0, locked_until=0 WHERE id=?", (t, user_id))
    response.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_TTL, httponly=True, samesite="strict",
        secure=request.url.scheme == "https" or config.is_production(), path="/",
    )


def session_from_request(request: Request) -> Optional[Dict[str, Any]]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    th = sec.token_hash(token)
    row = db.query_one(
        "SELECT s.id AS sid, s.expires_at, s.last_seen_at, u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash=?", (th,))
    if not row:
        return None
    if row["expires_at"] < db.now():
        db.execute("DELETE FROM sessions WHERE id=?", (row["sid"],))
        DEK_CACHE.pop(th, None)
        return None
    if db.now() - row["last_seen_at"] > 60:
        db.execute("UPDATE sessions SET last_seen_at=? WHERE id=?", (db.now(), row["sid"]))
    row["_token_hash"] = th
    return row


def require_user(request: Request) -> Dict[str, Any]:
    user = getattr(request.state, "user", None) or session_from_request(request)
    if not user:
        raise HTTPException(status_code=401, detail="err_not_logged_in")
    return user


def require_admin(request: Request) -> Dict[str, Any]:
    user = require_user(request)
    if user["role"] not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail="err_forbidden")
    return user


def require_owner(request: Request) -> Dict[str, Any]:
    user = require_user(request)
    if user["role"] != "owner":
        raise HTTPException(status_code=403, detail="err_owner_only")
    return user


def drop_sessions(user_id: int, except_hash: Optional[str] = None) -> int:
    rows = db.query("SELECT id, token_hash FROM sessions WHERE user_id=?", (user_id,))
    n = 0
    for r in rows:
        if r["token_hash"] == except_hash:
            continue
        db.execute("DELETE FROM sessions WHERE id=?", (r["id"],))
        DEK_CACHE.pop(r["token_hash"], None)
        n += 1
    return n


# ─────────────────────────────────────────────
#  Модели запросов
# ─────────────────────────────────────────────

class RegisterIn(BaseModel):
    username: str
    email: str
    full_name: str = ""
    password: str


class LoginIn(BaseModel):
    login: str
    password: str


class TwoFaIn(BaseModel):
    pending: str
    code: str


class PasswordIn(BaseModel):
    password: str


class ForgotIn(BaseModel):
    login: str


class ResetIn(BaseModel):
    token: str
    password: str


class TokenIn(BaseModel):
    token: str


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str


class ProfileIn(BaseModel):
    full_name: str


class CodeIn(BaseModel):
    code: str


class Disable2faIn(BaseModel):
    password: str
    code: str


class VaultKeyIn(BaseModel):
    name: str
    private_pem: str


# ═════════════════════════════════════════════
#  Регистрация и вход
# ═════════════════════════════════════════════

@router.post("/api/auth/password_strength")
def api_password_strength(body: PasswordIn):
    """Оценка стойкости: энтропия и время перебора при быстром хэше и при scrypt."""
    bits = sec.password_entropy_bits(body.password)
    policy = sec.check_password_policy(body.password)
    if body.password.lower() in sec.COMMON_PASSWORDS:
        bits = min(bits, 10.0)
    guesses = 2 ** max(bits - 1, 0)          # в среднем нужно перебрать половину
    return {
        "entropy_bits": bits,
        "policy_error": policy,
        "seconds_fast_sha256": guesses / 1e10,  # ~10 млрд SHA-256/с на одной видеокарте
        "seconds_scrypt": guesses / 1e4,        # ~10 тыс. scrypt(N=2^15)/с — память душит GPU
        "score": 0 if bits < 28 else 1 if bits < 40 else 2 if bits < 60 else 3 if bits < 80 else 4,
    }


@router.post("/api/auth/register")
def api_register(body: RegisterIn, request: Request, response: Response):
    rate_limit(request, "register", 5, 3600)
    username = body.username.strip()
    email = body.email.strip().lower()
    if not USERNAME_RE.match(username):
        raise HTTPException(422, "err_username_format")
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "err_email_format")
    pe = sec.check_password_policy(body.password, username)
    if pe:
        raise HTTPException(422, pe)
    if db.query_one("SELECT id FROM users WHERE lower(username)=lower(?) OR email=?", (username, email)):
        raise HTTPException(409, "err_user_exists")

    vault = sec.vault_create(body.password)
    # Роль владельца: на хостинге — только по OWNER_EMAIL и только после подтверждения почты.
    # На ноутбуке (OWNER_EMAIL не задан) владельцем для удобства становится первый пользователь.
    is_first = db.query_one("SELECT COUNT(*) AS n FROM users")["n"] == 0
    role = "owner" if (is_first and not config.owner_email() and not config.is_production()) else "student"
    t = db.now()
    uid = db.execute(
        "INSERT INTO users(username, email, full_name, password_hash, role, vault_kek_salt, vault_wrapped_dek, "
        "created_at, password_changed_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (username, email, body.full_name.strip()[:80], sec.hash_password(body.password),
         role, vault["kek_salt"], vault["wrapped_dek"], t, t),
    )
    user = db.query_one("SELECT * FROM users WHERE id=?", (uid,))
    log_event(uid, "register", request, "Первый пользователь — владелец сайта" if role == "owner" else "")
    mail_mode = send_verification(user, request)
    create_session(response, request, uid, vault["dek"])
    log_event(uid, "login_ok", request, "после регистрации")
    return {"ok": True, "user": public_user(user), "mail_mode": mail_mode}


@router.post("/api/auth/login")
def api_login(body: LoginIn, request: Request, response: Response):
    rate_limit(request, "login", 30, 600)
    login = body.login.strip()
    user = db.query_one("SELECT * FROM users WHERE lower(username)=lower(?) OR email=?", (login, login.lower()))
    if not user:
        sec.dummy_verify(body.password)  # одинаковое время ответа → нельзя перебирать логины
        raise HTTPException(401, "err_bad_credentials")

    if user["locked_until"] > db.now():
        log_event(user["id"], "login_blocked", request)
        raise HTTPException(429, f"err_locked:{int(user['locked_until'] - db.now()) + 1}")

    if not sec.verify_password(body.password, user["password_hash"]):
        fails = user["failed_attempts"] + 1
        locked = db.now() + LOCK_SECONDS if fails >= MAX_FAILED else 0
        db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                   (0 if locked else fails, locked, user["id"]))
        log_event(user["id"], "login_fail", request, f"попытка {fails}/{MAX_FAILED}")
        if locked:
            log_event(user["id"], "account_locked", request, f"{LOCK_SECONDS // 60} мин")
            raise HTTPException(429, f"err_locked:{LOCK_SECONDS}")
        raise HTTPException(401, f"err_bad_credentials_left:{MAX_FAILED - fails}")

    dek = sec.vault_unwrap(body.password, user["vault_kek_salt"], user["vault_wrapped_dek"])

    if user["totp_enabled"]:
        pending = sec.new_token()
        with _lock:
            for k in [k for k, v in PENDING_2FA.items() if v["expires"] < time.time()]:
                PENDING_2FA.pop(k, None)
            PENDING_2FA[pending] = {"user_id": user["id"], "dek": dek, "expires": time.time() + PENDING_2FA_TTL,
                                    "tries": 0}
        log_event(user["id"], "login_password_ok_2fa_required", request)
        return {"ok": False, "need_2fa": True, "pending": pending}

    create_session(response, request, user["id"], dek)
    log_event(user["id"], "login_ok", request)
    return {"ok": True, "user": public_user(user)}


@router.post("/api/auth/login/2fa")
def api_login_2fa(body: TwoFaIn, request: Request, response: Response):
    rate_limit(request, "login2fa", 20, 600)
    with _lock:
        p = PENDING_2FA.get(body.pending)
    if not p or p["expires"] < time.time():
        PENDING_2FA.pop(body.pending, None)
        raise HTTPException(401, "err_2fa_expired")
    user = db.query_one("SELECT * FROM users WHERE id=?", (p["user_id"],))
    code = body.code.strip()
    ok, used_recovery = False, False

    if code.replace(" ", "").isdigit():
        secret = server_fernet().decrypt(user["totp_secret_enc"].encode()).decode()
        ok, counter = sec.totp_verify(secret, code, user["totp_last_counter"])
        if ok:
            db.execute("UPDATE users SET totp_last_counter=? WHERE id=?", (counter, user["id"]))
    else:
        h = sec.recovery_code_hash(code, pepper())
        rc = db.query_one("SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used_at IS NULL",
                          (user["id"], h))
        if rc:
            db.execute("UPDATE recovery_codes SET used_at=? WHERE id=?", (db.now(), rc["id"]))
            ok, used_recovery = True, True

    if not ok:
        p["tries"] += 1
        log_event(user["id"], "login_2fa_fail", request)
        if p["tries"] >= 5:
            PENDING_2FA.pop(body.pending, None)
            raise HTTPException(401, "err_2fa_expired")
        raise HTTPException(401, "err_2fa_bad_code")

    PENDING_2FA.pop(body.pending, None)
    create_session(response, request, user["id"], p["dek"])
    log_event(user["id"], "login_ok", request, "2FA: резервный код" if used_recovery else "2FA: TOTP")
    left = db.query_one("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id=? AND used_at IS NULL",
                        (user["id"],))["n"]
    return {"ok": True, "user": public_user(user), "used_recovery_code": used_recovery, "recovery_left": left}


@router.post("/api/auth/logout")
def api_logout(request: Request, response: Response):
    s = session_from_request(request)
    if s:
        db.execute("DELETE FROM sessions WHERE id=?", (s["sid"],))
        DEK_CACHE.pop(s["_token_hash"], None)
        log_event(s["id"], "logout", request)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


def can_claim_owner() -> bool:
    """Код владельца работает, только пока владельца на сайте нет."""
    return bool(config.owner_setup_code()) and not db.query_one("SELECT id FROM users WHERE role='owner'")


class ClaimIn(BaseModel):
    code: str


@router.post("/api/auth/claim_owner")
def api_claim_owner(body: ClaimIn, request: Request):
    """Стать владельцем по коду OWNER_SETUP_CODE из настроек хостинга (один раз, сравнение за постоянное время)."""
    rate_limit(request, "claim_owner", 5, 900)
    u = require_user(request)
    expected = config.owner_setup_code()
    if not can_claim_owner() or not hmac.compare_digest(body.code.strip().encode(), expected.encode()):
        log_event(u["id"], "owner_claim_fail", request)
        raise HTTPException(403, "err_owner_code")
    db.execute("UPDATE users SET role='owner' WHERE id=?", (u["id"],))
    log_event(u["id"], "role_changed", request, f"{u['role']} → owner (код владельца)")
    return {"ok": True, "role": "owner"}


@router.get("/api/auth/me")
def api_me(request: Request):
    u = require_user(request)
    out = public_user(u)
    out["vault_unlocked"] = u["_token_hash"] in DEK_CACHE
    out["mail_enabled"] = config.mail_enabled()
    out["can_claim_owner"] = can_claim_owner()
    out["recovery_left"] = db.query_one(
        "SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id=? AND used_at IS NULL", (u["id"],))["n"]
    return out


# ═════════════════════════════════════════════
#  Забыли пароль / подтверждение почты
# ═════════════════════════════════════════════

@router.post("/api/auth/forgot")
def api_forgot(body: ForgotIn, request: Request):
    """
    Отправляет письмо с 6-значным кодом и ссылкой. Ответ всегда одинаковый —
    по нему нельзя узнать, зарегистрирован ли адрес.
    """
    rate_limit(request, "forgot", 5, 900)
    if not config.mail_enabled():
        raise HTTPException(503, "err_mail_off")
    login = body.login.strip()
    user = db.query_one("SELECT * FROM users WHERE lower(username)=lower(?) OR email=?", (login, login.lower()))
    mode = config.mail_provider()
    if user:
        recent = db.query_one(
            "SELECT COUNT(*) AS n FROM email_tokens WHERE user_id=? AND purpose='reset' AND created_at>?",
            (user["id"], db.now() - 15 * 60))["n"]
        if recent < 3:  # не больше 3 писем за 15 минут на один аккаунт
            code = f"{secrets.randbelow(10 ** 6):06d}"
            token = create_email_token(user["id"], "reset", RESET_TTL)
            db.execute("UPDATE email_tokens SET code_hash=? WHERE token_hash=?",
                       (code_hash(user["id"], code), sec.token_hash(token)))
            link = f"{base_url(request)}/reset?token={token}"
            name = user['full_name'] or user['username']
            body_txt = (f"Здравствуйте, {name}!\n\nКод для сброса пароля: {code}\n"
                        f"Код действует 10 минут. Или откройте ссылку (15 минут, один раз):\n{link}\n\n"
                        f"Если это были не вы — просто проигнорируйте письмо, пароль не изменится.")
            html_body = mailer.render_html(
                "Код для сброса пароля", f"Здравствуйте, {name}! Введите этот код на странице восстановления пароля.",
                code=code, link=link, link_text="Или сбросить пароль по ссылке",
                note="Код действует 10 минут, ссылка — 15 минут. Если вы не запрашивали сброс, просто проигнорируйте письмо.")
            mode = safe_send(user["email"], f"{code} — код для сброса пароля CryptoLab", body_txt, link, html_body)
            log_event(user["id"], "password_reset_requested", request, "письмо не отправлено" if mode == "error" else "")
        else:
            log_event(user["id"], "password_reset_rate_limited", request)
    return {"ok": True, "mail_mode": "demo" if mode == "demo" else "email"}


def _apply_new_password(user: Dict[str, Any], password: str, request: Request, how: str) -> Dict[str, Any]:
    """Общая часть сброса по ссылке и по коду."""
    # Старый DEK был зашифрован старым паролем, которого мы не знаем → сейф невозможно открыть.
    wiped = db.query_one("SELECT COUNT(*) AS n FROM vault_keys WHERE user_id=?", (user["id"],))["n"]
    db.execute("DELETE FROM vault_keys WHERE user_id=?", (user["id"],))
    vault = sec.vault_create(password)
    db.execute(
        "UPDATE users SET password_hash=?, vault_kek_salt=?, vault_wrapped_dek=?, failed_attempts=0, locked_until=0, "
        "password_changed_at=?, email_verified=1 WHERE id=?",
        (sec.hash_password(password), vault["kek_salt"], vault["wrapped_dek"], db.now(), user["id"]),
    )
    db.execute("UPDATE email_tokens SET used_at=? WHERE user_id=? AND purpose='reset' AND used_at IS NULL",
               (db.now(), user["id"]))
    n = drop_sessions(user["id"])
    log_event(user["id"], "password_reset_done", request, f"{how}; сессий закрыто: {n}, ключей в сейфе удалено: {wiped}")
    promote_owner_if_needed(user["id"], request)   # сброс по почте доказывает владение адресом
    safe_send(user["email"], "Пароль изменён — CryptoLab",
              "Пароль вашей учётной записи только что был изменён через восстановление по почте.\n"
              "Все активные сеансы завершены. Если это были не вы — немедленно восстановите пароль.",
              html_body=mailer.render_html("Пароль изменён", "Пароль вашей учётной записи только что был изменён. "
                                           "Все активные сеансы завершены.",
                                           note="Если это были не вы — сразу восстановите пароль на странице входа."))
    return {"ok": True, "sessions_closed": n, "vault_keys_wiped": wiped}


@router.get("/api/auth/reset/check")
def api_reset_check(token: str):
    row = consume_email_token(token, "reset", mark_used=False)
    if not row:
        raise HTTPException(400, "err_link_invalid")
    u = db.query_one("SELECT username, totp_enabled FROM users WHERE id=?", (row["user_id"],))
    keys = db.query_one("SELECT COUNT(*) AS n FROM vault_keys WHERE user_id=?", (row["user_id"],))["n"]
    return {"ok": True, "username": u["username"], "expires_in": int(row["expires_at"] - db.now()),
            "vault_keys": keys}


@router.post("/api/auth/reset")
def api_reset(body: ResetIn, request: Request):
    row = consume_email_token(body.token, "reset", mark_used=False)
    if not row:
        raise HTTPException(400, "err_link_invalid")
    user = db.query_one("SELECT * FROM users WHERE id=?", (row["user_id"],))
    pe = sec.check_password_policy(body.password, user["username"])
    if pe:
        raise HTTPException(422, pe)
    return _apply_new_password(user, body.password, request, "по ссылке")


class ResetCodeIn(BaseModel):
    login: str
    code: str
    password: str


@router.post("/api/auth/reset_code")
def api_reset_code(body: ResetCodeIn, request: Request):
    """Сброс пароля 6-значным кодом из письма: 10 минут, 5 попыток, сравнение HMAC за постоянное время."""
    rate_limit(request, "reset_code", 10, 900)
    login = body.login.strip()
    user = db.query_one("SELECT * FROM users WHERE lower(username)=lower(?) OR email=?", (login, login.lower()))
    code = "".join(ch for ch in body.code if ch.isdigit())
    if not user or len(code) != 6:
        raise HTTPException(400, "err_code_invalid")
    row = db.query_one("SELECT * FROM email_tokens WHERE user_id=? AND purpose='reset' AND used_at IS NULL "
                       "AND code_hash IS NOT NULL ORDER BY id DESC LIMIT 1", (user["id"],))
    if not row or row["created_at"] + CODE_TTL < db.now() or row["attempts"] >= CODE_MAX_ATTEMPTS:
        raise HTTPException(400, "err_code_expired")
    if not hmac.compare_digest(row["code_hash"], code_hash(user["id"], code)):
        db.execute("UPDATE email_tokens SET attempts = attempts + 1 WHERE id=?", (row["id"],))
        left = CODE_MAX_ATTEMPTS - row["attempts"] - 1
        log_event(user["id"], "password_reset_code_fail", request, f"осталось попыток: {left}")
        raise HTTPException(400, f"err_code_wrong:{left}")
    pe = sec.check_password_policy(body.password, user["username"])
    if pe:
        raise HTTPException(422, pe)
    return _apply_new_password(user, body.password, request, "по коду из письма")


@router.post("/api/auth/verify_email")
def api_verify_email(body: TokenIn, request: Request):
    row = consume_email_token(body.token, "verify")
    if not row:
        raise HTTPException(400, "err_link_invalid")
    db.execute("UPDATE users SET email_verified=1 WHERE id=?", (row["user_id"],))
    log_event(row["user_id"], "email_verified", request)
    promote_owner_if_needed(row["user_id"], request)
    return {"ok": True}


@router.post("/api/auth/resend_verification")
def api_resend_verification(request: Request):
    u = require_user(request)
    if u["email_verified"]:
        return {"ok": True, "already": True}
    if not config.mail_enabled():
        raise HTTPException(503, "err_mail_off")
    rate_limit(request, "resend_verify", 10, 900)
    recent = db.query_one(
        "SELECT COUNT(*) AS n FROM email_tokens WHERE user_id=? AND purpose='verify' AND created_at>?",
        (u["id"], db.now() - 15 * 60))["n"]
    if recent >= 3:   # не больше 3 писем за 15 минут
        raise HTTPException(429, "err_verify_rate")
    mode = send_verification(u, request)
    if mode == "error":
        raise HTTPException(502, "err_mail_send")
    return {"ok": True, "mail_mode": mode, "email": u["email"]}


@router.get("/api/demo/mailbox")
def api_demo_mailbox():
    if not config.demo_mail_enabled():   # в боевом режиме учебного ящика нет
        raise HTTPException(404, "err_not_found")
    rows = db.query("SELECT id, ts, to_email, subject, body, link FROM outbox ORDER BY id DESC LIMIT 30")
    return {"enabled": True, "messages": rows}


@router.post("/api/demo/mailbox/clear")
def api_demo_mailbox_clear():
    if not config.demo_mail_enabled():
        raise HTTPException(404, "err_not_found")
    db.execute("DELETE FROM outbox")
    return {"ok": True}


# ═════════════════════════════════════════════
#  Аккаунт
# ═════════════════════════════════════════════

@router.post("/api/account/profile")
def api_profile(body: ProfileIn, request: Request):
    u = require_user(request)
    db.execute("UPDATE users SET full_name=? WHERE id=?", (body.full_name.strip()[:80], u["id"]))
    return {"ok": True}


@router.post("/api/account/password")
def api_change_password(body: ChangePasswordIn, request: Request):
    u = require_user(request)
    if not sec.verify_password(body.current_password, u["password_hash"]):
        log_event(u["id"], "password_change_fail", request)
        raise HTTPException(401, "err_current_password")
    pe = sec.check_password_policy(body.new_password, u["username"])
    if pe:
        raise HTTPException(422, pe)
    if body.new_password == body.current_password:
        raise HTTPException(422, "err_same_password")
    dek = sec.vault_unwrap(body.current_password, u["vault_kek_salt"], u["vault_wrapped_dek"])
    wrap = sec.vault_rewrap(dek, body.new_password)  # сейф сохраняется: перешифровываем только DEK
    db.execute("UPDATE users SET password_hash=?, vault_kek_salt=?, vault_wrapped_dek=?, password_changed_at=? "
               "WHERE id=?", (sec.hash_password(body.new_password), wrap["kek_salt"], wrap["wrapped_dek"],
                              db.now(), u["id"]))
    n = drop_sessions(u["id"], except_hash=u["_token_hash"])
    DEK_CACHE[u["_token_hash"]] = dek
    log_event(u["id"], "password_changed", request, f"другие сессии закрыты: {n}")
    send_mail(u["email"], "Пароль изменён — Лаборатория цифровой подписи",
              "Пароль вашей учётной записи был изменён из настроек аккаунта.")
    return {"ok": True, "other_sessions_closed": n}


@router.get("/api/account/sessions")
def api_sessions(request: Request):
    u = require_user(request)
    rows = db.query("SELECT id, created_at, last_seen_at, expires_at, ip, user_agent, token_hash FROM sessions "
                    "WHERE user_id=? ORDER BY last_seen_at DESC", (u["id"],))
    for r in rows:
        r["current"] = r["token_hash"] == u["_token_hash"]
        r["token_hash_short"] = r["token_hash"][:16] + "…"
        del r["token_hash"]
    return {"sessions": rows}


@router.post("/api/account/sessions/{sid}/revoke")
def api_revoke_session(sid: int, request: Request):
    u = require_user(request)
    r = db.query_one("SELECT token_hash FROM sessions WHERE id=? AND user_id=?", (sid, u["id"]))
    if not r:
        raise HTTPException(404, "err_not_found")
    db.execute("DELETE FROM sessions WHERE id=?", (sid,))
    DEK_CACHE.pop(r["token_hash"], None)
    log_event(u["id"], "session_revoked", request, f"#{sid}")
    return {"ok": True}


@router.post("/api/account/sessions/revoke_others")
def api_revoke_others(request: Request):
    u = require_user(request)
    n = drop_sessions(u["id"], except_hash=u["_token_hash"])
    log_event(u["id"], "sessions_revoked_all", request, f"закрыто: {n}")
    return {"ok": True, "closed": n}


@router.get("/api/account/events")
def api_events(request: Request):
    u = require_user(request)
    return {"events": db.query("SELECT ts, event, ip, detail FROM security_events WHERE user_id=? "
                               "ORDER BY id DESC LIMIT 60", (u["id"],))}


@router.get("/api/account/activity")
def api_activity(request: Request):
    u = require_user(request)
    rows = db.query("SELECT ts, operation, detail, status FROM activity WHERE user_id=? ORDER BY id DESC LIMIT 100",
                    (u["id"],))
    stats = db.query("SELECT operation, COUNT(*) AS n FROM activity WHERE user_id=? GROUP BY operation "
                     "ORDER BY n DESC", (u["id"],))
    return {"activity": rows, "stats": stats}


@router.get("/api/account/db_view")
def api_db_view(request: Request):
    """«Что увидит хакер, укравший базу»: сырая запись пользователя без расшифровки."""
    u = require_user(request)
    row = db.query_one("SELECT id, username, email, password_hash, totp_secret_enc, vault_kek_salt, "
                       "vault_wrapped_dek FROM users WHERE id=?", (u["id"],))
    sess = db.query("SELECT token_hash FROM sessions WHERE user_id=? LIMIT 3", (u["id"],))
    keys = db.query("SELECT name, algorithm, substr(private_enc,1,80) AS private_enc_prefix FROM vault_keys "
                    "WHERE user_id=? LIMIT 3", (u["id"],))
    rcs = db.query("SELECT code_hash FROM recovery_codes WHERE user_id=? LIMIT 2", (u["id"],))
    return {"user_row": row, "sessions": sess, "vault_keys": keys, "recovery_codes": rcs,
            "db_file": os.path.relpath(db.db_path(), db.BASE_DIR)}


@router.post("/api/account/delete")
def api_delete_account(body: PasswordIn, request: Request, response: Response):
    u = require_user(request)
    if not sec.verify_password(body.password, u["password_hash"]):
        raise HTTPException(401, "err_current_password")
    drop_sessions(u["id"])
    db.execute("DELETE FROM users WHERE id=?", (u["id"],))
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


# ═════════════════════════════════════════════
#  Двухфакторная аутентификация (TOTP)
# ═════════════════════════════════════════════

@router.post("/api/account/2fa/setup")
def api_2fa_setup(request: Request):
    u = require_user(request)
    if u["totp_enabled"]:
        raise HTTPException(409, "err_2fa_already")
    secret = sec.totp_new_secret()
    enc = server_fernet().encrypt(secret.encode()).decode()
    db.execute("UPDATE users SET totp_secret_enc=?, totp_last_counter=-1 WHERE id=?", (enc, u["id"]))
    uri = sec.totp_uri(secret, u["username"], "CryptoLab InfAI-24-1")
    return {"secret": secret, "uri": uri, "qr_svg": sec.qr_svg(uri), "current_code_demo": None}


@router.post("/api/account/2fa/enable")
def api_2fa_enable(body: CodeIn, request: Request):
    u = require_user(request)
    if not u["totp_secret_enc"]:
        raise HTTPException(400, "err_2fa_not_setup")
    secret = server_fernet().decrypt(u["totp_secret_enc"].encode()).decode()
    ok, counter = sec.totp_verify(secret, body.code, -1)
    if not ok:
        raise HTTPException(401, "err_2fa_bad_code")
    codes = sec.new_recovery_codes()
    db.execute("DELETE FROM recovery_codes WHERE user_id=?", (u["id"],))
    for c in codes:
        db.execute("INSERT INTO recovery_codes(user_id, code_hash) VALUES (?,?)",
                   (u["id"], sec.recovery_code_hash(c, pepper())))
    db.execute("UPDATE users SET totp_enabled=1, totp_last_counter=? WHERE id=?", (counter, u["id"]))
    log_event(u["id"], "2fa_enabled", request)
    return {"ok": True, "recovery_codes": codes}


@router.post("/api/account/2fa/disable")
def api_2fa_disable(body: Disable2faIn, request: Request):
    u = require_user(request)
    if not sec.verify_password(body.password, u["password_hash"]):
        raise HTTPException(401, "err_current_password")
    secret = server_fernet().decrypt(u["totp_secret_enc"].encode()).decode() if u["totp_secret_enc"] else ""
    ok, _ = sec.totp_verify(secret, body.code, -1) if secret else (False, -1)
    if not ok:
        raise HTTPException(401, "err_2fa_bad_code")
    db.execute("UPDATE users SET totp_enabled=0, totp_secret_enc=NULL, totp_last_counter=-1 WHERE id=?", (u["id"],))
    db.execute("DELETE FROM recovery_codes WHERE user_id=?", (u["id"],))
    log_event(u["id"], "2fa_disabled", request)
    return {"ok": True}


@router.post("/api/account/2fa/recovery_codes")
def api_2fa_new_codes(body: PasswordIn, request: Request):
    u = require_user(request)
    if not u["totp_enabled"]:
        raise HTTPException(400, "err_2fa_not_setup")
    if not sec.verify_password(body.password, u["password_hash"]):
        raise HTTPException(401, "err_current_password")
    codes = sec.new_recovery_codes()
    db.execute("DELETE FROM recovery_codes WHERE user_id=?", (u["id"],))
    for c in codes:
        db.execute("INSERT INTO recovery_codes(user_id, code_hash) VALUES (?,?)",
                   (u["id"], sec.recovery_code_hash(c, pepper())))
    log_event(u["id"], "recovery_codes_regenerated", request)
    return {"ok": True, "recovery_codes": codes}


# ═════════════════════════════════════════════
#  Личный сейф ключей подписи
# ═════════════════════════════════════════════

def _require_dek(u: Dict[str, Any]) -> str:
    dek = DEK_CACHE.get(u["_token_hash"])
    if not dek:
        raise HTTPException(423, "err_vault_locked")
    return dek


def _public_from_private(private_pem: str):
    key = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    if isinstance(key, Ed25519PrivateKey):
        algo = "Ed25519"
    elif isinstance(key, RSAPrivateKey):
        algo = "RSA-PSS"
    else:
        raise ValueError("unsupported")
    pub = key.public_key()
    pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return algo, pem, hashlib.sha256(der).hexdigest()


@router.post("/api/vault/unlock")
def api_vault_unlock(body: PasswordIn, request: Request):
    u = require_user(request)
    dek = sec.vault_unwrap(body.password, u["vault_kek_salt"], u["vault_wrapped_dek"])
    if not dek:
        log_event(u["id"], "vault_unlock_fail", request)
        raise HTTPException(401, "err_current_password")
    DEK_CACHE[u["_token_hash"]] = dek
    log_event(u["id"], "vault_unlocked", request)
    return {"ok": True}


@router.post("/api/vault/lock")
def api_vault_lock(request: Request):
    u = require_user(request)
    DEK_CACHE.pop(u["_token_hash"], None)
    return {"ok": True}


@router.get("/api/vault/keys")
def api_vault_list(request: Request):
    u = require_user(request)
    rows = db.query("SELECT id, name, algorithm, public_pem, fingerprint, created_at FROM vault_keys "
                    "WHERE user_id=? ORDER BY id DESC", (u["id"],))
    return {"keys": rows, "unlocked": u["_token_hash"] in DEK_CACHE}


@router.post("/api/vault/keys")
def api_vault_add(body: VaultKeyIn, request: Request):
    u = require_user(request)
    dek = _require_dek(u)
    try:
        algo, pub_pem, fp = _public_from_private(body.private_pem.strip())
    except Exception:
        raise HTTPException(422, "err_bad_key")
    if db.query_one("SELECT id FROM vault_keys WHERE user_id=? AND fingerprint=?", (u["id"], fp)):
        raise HTTPException(409, "err_key_exists")
    if db.query_one("SELECT COUNT(*) AS n FROM vault_keys WHERE user_id=?", (u["id"],))["n"] >= 20:
        raise HTTPException(422, "err_vault_full")
    kid = db.execute(
        "INSERT INTO vault_keys(user_id, name, algorithm, public_pem, fingerprint, private_enc, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (u["id"], (body.name.strip() or f"{algo} key")[:60], algo, pub_pem, fp,
         sec.vault_encrypt(dek, body.private_pem.strip()), db.now()))
    log_activity(u, "vault_add_key", f"{algo} · {fp[:16]}…")
    return {"ok": True, "id": kid, "algorithm": algo, "fingerprint": fp}


@router.get("/api/vault/keys/{kid}/private")
def api_vault_private(kid: int, request: Request):
    u = require_user(request)
    dek = _require_dek(u)
    r = db.query_one("SELECT * FROM vault_keys WHERE id=? AND user_id=?", (kid, u["id"]))
    if not r:
        raise HTTPException(404, "err_not_found")
    log_activity(u, "vault_use_key", f"{r['algorithm']} · {r['fingerprint'][:16]}…")
    return {"private_pem": sec.vault_decrypt(dek, r["private_enc"]), "algorithm": r["algorithm"],
            "public_pem": r["public_pem"], "fingerprint": r["fingerprint"]}


@router.delete("/api/vault/keys/{kid}")
def api_vault_delete(kid: int, request: Request):
    u = require_user(request)
    r = db.query_one("SELECT fingerprint FROM vault_keys WHERE id=? AND user_id=?", (kid, u["id"]))
    if not r:
        raise HTTPException(404, "err_not_found")
    db.execute("DELETE FROM vault_keys WHERE id=?", (kid,))
    log_activity(u, "vault_delete_key", r["fingerprint"][:16] + "…")
    return {"ok": True}


# ═════════════════════════════════════════════
#  Админ-панель (роли owner и admin)
# ═════════════════════════════════════════════

@router.get("/api/admin/users")
def api_admin_users(request: Request):
    require_admin(request)
    rows = db.query(
        "SELECT u.id, u.username, u.email, u.full_name, u.role, u.email_verified, u.totp_enabled, u.created_at, "
        "u.last_login_at, u.locked_until, u.failed_attempts, substr(u.password_hash,1,42) AS password_hash_prefix, "
        "(SELECT COUNT(*) FROM activity a WHERE a.user_id=u.id) AS ops, "
        "(SELECT COUNT(*) FROM activity a WHERE a.user_id=u.id AND a.operation='report_run') AS reports, "
        "(SELECT COUNT(*) FROM vault_keys k WHERE k.user_id=u.id) AS keys, "
        "(SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id AND s.expires_at>?) AS sessions "
        "FROM users u ORDER BY u.id", (db.now(),))
    for r in rows:
        r["locked"] = r["locked_until"] > db.now()
    totals = {
        "users": len(rows),
        "with_2fa": sum(1 for r in rows if r["totp_enabled"]),
        "events_24h": db.query_one("SELECT COUNT(*) AS n FROM security_events WHERE ts>?",
                                   (db.now() - 86400,))["n"],
        "failed_24h": db.query_one("SELECT COUNT(*) AS n FROM security_events WHERE event='login_fail' AND ts>?",
                                   (db.now() - 86400,))["n"],
    }
    return {"users": rows, "totals": totals}


@router.get("/api/admin/users/{uid}/activity")
def api_admin_user_activity(uid: int, request: Request):
    require_admin(request)
    return {"activity": db.query("SELECT ts, operation, detail, status FROM activity WHERE user_id=? "
                                 "ORDER BY id DESC LIMIT 50", (uid,))}


@router.post("/api/admin/users/{uid}/unlock")
def api_admin_unlock(uid: int, request: Request):
    a = require_admin(request)
    db.execute("UPDATE users SET locked_until=0, failed_attempts=0 WHERE id=?", (uid,))
    log_event(uid, "unlocked_by_admin", request, a["username"])
    return {"ok": True}


def _set_role(uid: int, new_role: str, owner: Dict[str, Any], request: Request) -> Dict[str, Any]:
    u = db.query_one("SELECT id, username, role FROM users WHERE id=?", (uid,))
    if not u:
        raise HTTPException(404, "err_not_found")
    if u["role"] == "owner" or uid == owner["id"]:
        raise HTTPException(422, "err_owner_protected")      # владельца нельзя понизить
    if u["role"] != new_role:
        db.execute("UPDATE users SET role=? WHERE id=?", (new_role, uid))
        log_event(uid, "role_changed", request, f"{u['role']} → {new_role} (выдал {owner['username']})")
        if new_role != "admin":   # снятые права действуют сразу: закрываем сеансы
            drop_sessions(uid)
    return {"ok": True, "id": uid, "username": u["username"], "role": new_role}


@router.post("/api/admin/users/{uid}/role")
def api_admin_role(uid: int, request: Request):
    """Только владелец: переключает пользователя между «администратор» и «студент»."""
    o = require_owner(request)
    u = db.query_one("SELECT role FROM users WHERE id=?", (uid,))
    if not u:
        raise HTTPException(404, "err_not_found")
    return _set_role(uid, "student" if u["role"] == "admin" else "admin", o, request)


class AdminEmailIn(BaseModel):
    email: str


@router.get("/api/admin/admins")
def api_admin_list(request: Request):
    require_admin(request)
    return {"admins": db.query("SELECT id, username, full_name, email, role, last_login_at FROM users "
                               "WHERE role IN ('owner','admin') ORDER BY CASE role WHEN 'owner' THEN 0 ELSE 1 END, id")}


@router.post("/api/admin/admins")
def api_admin_add(body: AdminEmailIn, request: Request):
    """Только владелец: выдать права администратора зарегистрированному пользователю по e-mail или логину."""
    o = require_owner(request)
    login = body.email.strip()
    u = db.query_one("SELECT id FROM users WHERE email=? OR lower(username)=lower(?)", (login.lower(), login))
    if not u:
        raise HTTPException(404, "err_admin_no_user")
    return _set_role(u["id"], "admin", o, request)


@router.delete("/api/admin/admins/{uid}")
def api_admin_remove(uid: int, request: Request):
    o = require_owner(request)
    return _set_role(uid, "student", o, request)
