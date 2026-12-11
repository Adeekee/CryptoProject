"""
security.py — криптография системы аккаунтов.
Автор: Әділет Ерланұлы, InfAI-24-1, вариант 6.

Только стандартные проверенные примитивы (hashlib, hmac, secrets, cryptography):
  • scrypt (RFC 7914)      — медленный хэш пароля с солью (защита от перебора)
  • HMAC-SHA256 (RFC 2104) — «перец» сервера для резервных кодов
  • SHA-256                — хранение токенов сессий и ссылок сброса (в БД только хэш)
  • TOTP (RFC 6238)        — одноразовые коды для двухфакторной аутентификации
  • Fernet (AES-128-CBC + HMAC-SHA256) — конвертное шифрование личного сейфа ключей
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import os
import secrets
import struct
import time
from typing import Dict, Optional, Tuple
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken

# ─────────────────────────────────────────────
#  Параметры scrypt (OWASP Password Storage Cheat Sheet)
#  N = 2^15, r = 8, p = 1  →  ~32 МБ памяти на одну проверку
# ─────────────────────────────────────────────
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024
SALT_BYTES = 16


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _scrypt(password: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
        dklen=SCRYPT_DKLEN, maxmem=SCRYPT_MAXMEM,
    )


# ═════════════════════════════════════════════
#  1. Хэширование паролей
# ═════════════════════════════════════════════

def hash_password(password: str) -> str:
    """Возвращает строку вида  scrypt$N$r$p$<соль>$<хэш>  (сам пароль не хранится)."""
    salt = secrets.token_bytes(SALT_BYTES)
    dk = _scrypt(password, salt)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64e(salt)}${_b64e(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """Пересчитывает scrypt с той же солью и сравнивает за постоянное время."""
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        dk = _scrypt(password, _b64d(salt_b64), int(n), int(r), int(p))
        return hmac.compare_digest(dk, _b64d(hash_b64))
    except Exception:
        return False


# Фиктивный хэш: при входе с несуществующим логином всё равно считаем scrypt,
# чтобы по времени ответа нельзя было узнать, есть ли такой пользователь.
_DUMMY_HASH: Optional[str] = None


def dummy_verify(password: str) -> None:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("dummy-password-for-timing")
    verify_password(password, _DUMMY_HASH)


# ═════════════════════════════════════════════
#  2. Оценка стойкости пароля
# ═════════════════════════════════════════════

COMMON_PASSWORDS = {
    "123456", "12345678", "123456789", "1234567890", "qwerty", "qwerty123", "password",
    "password1", "11111111", "00000000", "iloveyou", "admin123", "abc12345", "qwertyuiop",
    "1q2w3e4r", "1qaz2wsx", "zaq12wsx", "йцукенгш", "пароль123", "123qweasd", "football",
    "monkey123", "dragon123", "letmein1", "welcome1", "sunshine", "princess", "baseball",
    "qazwsxedc", "asdfghjk", "passw0rd", "p@ssw0rd", "kazakhstan", "astana2024", "almaty123",
}


def password_entropy_bits(password: str) -> float:
    """Грубая оценка энтропии: длина × log2(размер алфавита)."""
    pool = 0
    if any(c.islower() and c.isascii() for c in password):
        pool += 26
    if any(c.isupper() and c.isascii() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any((not c.isalnum()) and c.isascii() for c in password):
        pool += 33
    if any(not c.isascii() for c in password):
        pool += 74  # кириллица + казахские буквы
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 1)


def check_password_policy(password: str, username: str = "") -> Optional[str]:
    """Возвращает код ошибки или None, если пароль подходит."""
    if len(password) < 8:
        return "pw_too_short"
    if len(password) > 128:
        return "pw_too_long"
    if password.lower() in COMMON_PASSWORDS:
        return "pw_common"
    if username and username.lower() in password.lower():
        return "pw_contains_username"
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    if classes < 3 and len(password) < 14:
        return "pw_weak"
    return None


# ═════════════════════════════════════════════
#  3. Токены (сессии, ссылки сброса пароля, подтверждение почты)
# ═════════════════════════════════════════════

def new_token() -> str:
    """256 бит из криптографически стойкого генератора ОС."""
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    """В базе хранится только SHA-256 токена: утечка БД не даёт войти чужой сессией."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ═════════════════════════════════════════════
#  4. TOTP — двухфакторная аутентификация (RFC 4226 / RFC 6238)
# ═════════════════════════════════════════════

TOTP_STEP = 30
TOTP_DIGITS = 6


def totp_new_secret() -> str:
    """160-битный секрет в Base32 (как ожидают Google Authenticator / Microsoft Authenticator)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _b32decode(secret: str) -> bytes:
    s = secret.upper().replace(" ", "")
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = TOTP_DIGITS, digest=hashlib.sha1) -> str:
    """HOTP = Truncate(HMAC(K, C)) mod 10^d   (RFC 4226, раздел 5.3)."""
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp_now(secret: str, at: Optional[float] = None) -> str:
    t = int((time.time() if at is None else at) // TOTP_STEP)
    return hotp(_b32decode(secret), t)


def totp_verify(secret: str, code: str, last_counter: int = -1, window: int = 1,
                at: Optional[float] = None) -> Tuple[bool, int]:
    """
    Проверяет код в окне ±window шагов (допуск рассинхронизации часов).
    Возвращает (успех, использованный счётчик). Код с уже использованным
    счётчиком отклоняется — защита от повторного воспроизведения (replay).
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != TOTP_DIGITS:
        return False, last_counter
    key = _b32decode(secret)
    now = int((time.time() if at is None else at) // TOTP_STEP)
    for c in range(now - window, now + window + 1):
        if c <= last_counter:
            continue
        if hmac.compare_digest(hotp(key, c), code):
            return True, c
    return False, last_counter


def totp_uri(secret: str, account: str, issuer: str = "CryptoLab") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


def qr_svg(data: str) -> Optional[str]:
    """SVG с QR-кодом (библиотека qrcode). Если её нет — None, интерфейс покажет секрет текстом."""
    try:
        import qrcode
        import qrcode.image.svg
        img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
        svg = img.to_string(encoding="unicode")
        return svg if isinstance(svg, str) else svg.decode("utf-8")
    except Exception:
        return None


# ═════════════════════════════════════════════
#  5. Резервные коды (если потерян телефон с 2FA)
# ═════════════════════════════════════════════

_RC_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # без похожих символов 0/o, 1/l/i


def new_recovery_codes(count: int = 8) -> list:
    return ["".join(secrets.choice(_RC_ALPHABET) for _ in range(5)) + "-" +
            "".join(secrets.choice(_RC_ALPHABET) for _ in range(5)) for _ in range(count)]


def recovery_code_hash(code: str, pepper: bytes) -> str:
    """HMAC-SHA256 с секретным «перцем» сервера: без файла ключа сервера хэши бесполезны."""
    norm = code.strip().lower().replace(" ", "")
    if "-" not in norm and len(norm) == 10:
        norm = norm[:5] + "-" + norm[5:]
    return hmac.new(pepper, norm.encode("utf-8"), hashlib.sha256).hexdigest()


# ═════════════════════════════════════════════
#  6. Личный сейф ключей — конвертное шифрование (envelope encryption)
#
#   пароль ──scrypt(соль_KEK)──► KEK ──Fernet──► обёрнутый DEK (хранится в БД)
#   DEK (случайный ключ Fernet) ──Fernet──► зашифрованные приватные ключи (в БД)
#
#  Сервер НЕ хранит ни пароль, ни KEK, ни DEK. DEK живёт только в оперативной
#  памяти на время сессии. Смена пароля = перешифровка одного DEK.
#  Сброс пароля через почту = старый DEK невозможно восстановить → сейф очищается.
# ═════════════════════════════════════════════

def derive_kek(password: str, salt: bytes) -> bytes:
    """Ключ шифрования ключа (Key Encryption Key) из пароля, в формате ключа Fernet."""
    return base64.urlsafe_b64encode(_scrypt(password, salt))


def vault_create(password: str) -> Dict[str, str]:
    """Создаёт новый сейф: случайный DEK, обёрнутый ключом из пароля."""
    kek_salt = secrets.token_bytes(SALT_BYTES)
    dek = Fernet.generate_key()
    wrapped = Fernet(derive_kek(password, kek_salt)).encrypt(dek)
    return {"kek_salt": _b64e(kek_salt), "wrapped_dek": wrapped.decode("ascii"), "dek": dek.decode("ascii")}


def vault_unwrap(password: str, kek_salt_b64: str, wrapped_dek: str) -> Optional[str]:
    try:
        kek = derive_kek(password, _b64d(kek_salt_b64))
        return Fernet(kek).decrypt(wrapped_dek.encode("ascii")).decode("ascii")
    except (InvalidToken, ValueError):
        return None


def vault_rewrap(dek: str, new_password: str) -> Dict[str, str]:
    kek_salt = secrets.token_bytes(SALT_BYTES)
    wrapped = Fernet(derive_kek(new_password, kek_salt)).encrypt(dek.encode("ascii"))
    return {"kek_salt": _b64e(kek_salt), "wrapped_dek": wrapped.decode("ascii")}


def vault_encrypt(dek: str, plaintext: str) -> str:
    return Fernet(dek.encode("ascii")).encrypt(plaintext.encode("utf-8")).decode("ascii")


def vault_decrypt(dek: str, token: str) -> str:
    return Fernet(dek.encode("ascii")).decrypt(token.encode("ascii")).decode("utf-8")


# ═════════════════════════════════════════════
#  7. Ключ сервера (для шифрования TOTP-секретов «в покое» и перца)
# ═════════════════════════════════════════════

def load_or_create_server_key(path: str) -> bytes:
    """Ключ хранится в отдельном файле (не в базе): кража одной БД не раскрывает TOTP-секреты."""
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read().strip()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key = Fernet.generate_key()
    with open(path, "wb") as f:
        f.write(key)
    return key
