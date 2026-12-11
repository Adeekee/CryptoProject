"""
crypto_service.py — все криптографические операции проекта.
Автор: Әділет Ерланұлы, группа InfAI-24-1, вариант 6 (CLOUD SYSTEM).
Никакой самописной криптографии: только cryptography, hashlib, hmac, secrets.
"""

import hashlib
import hmac as hmac_module
import base64
import json
import time
import os
import sys
import platform
import secrets
from datetime import datetime, timezone
from typing import Tuple, Optional, Dict, Any, List

import cryptography
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


# ─────────────────────────────────────────────
#  Caesar / Vigenere (Latin, Russian, Kazakh)
# ─────────────────────────────────────────────

# Казахский кириллический алфавит (42 буквы, включает в себя все 33 русские буквы)
KZ_LOWER = "аәбвгғдеёжзийкқлмнңоөпрстуұүфхһцчшщъыіьэюя"
KZ_UPPER = "АӘБВГҒДЕЁЖЗИЙКҚЛМНҢОӨПРСТУҰҮФХҺЦЧШЩЪЫІЬЭЮЯ"
LATIN_LOWER = "abcdefghijklmnopqrstuvwxyz"
LATIN_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def caesar_cipher(text: str, shift: int, encrypt: bool = True) -> str:
    """
    Шифр Цезаря с поддержкой латиницы, русского и казахского алфавитов.
    Двусторонняя честная работа: encrypt=True / encrypt=False.
    """
    if not encrypt:
        shift = -shift
    result = []
    for ch in text:
        if ch in LATIN_LOWER:
            idx = LATIN_LOWER.index(ch)
            result.append(LATIN_LOWER[(idx + shift) % len(LATIN_LOWER)])
        elif ch in LATIN_UPPER:
            idx = LATIN_UPPER.index(ch)
            result.append(LATIN_UPPER[(idx + shift) % len(LATIN_UPPER)])
        elif ch in KZ_LOWER:
            idx = KZ_LOWER.index(ch)
            result.append(KZ_LOWER[(idx + shift) % len(KZ_LOWER)])
        elif ch in KZ_UPPER:
            idx = KZ_UPPER.index(ch)
            result.append(KZ_UPPER[(idx + shift) % len(KZ_UPPER)])
        else:
            result.append(ch)
    return "".join(result)


def vigenere_cipher(text: str, key: str, encrypt: bool = True) -> str:
    """
    Шифр Вижинера с поддержкой латиницы, русского и казахского алфавитов.
    Двусторонняя честная работа: encrypt=True / encrypt=False.
    """
    if not key:
        return text
    
    # Фильтруем символы ключа
    valid_key_chars = []
    for k in key:
        if k in LATIN_LOWER or k in LATIN_UPPER or k in KZ_LOWER or k in KZ_UPPER:
            valid_key_chars.append(k)
    if not valid_key_chars:
        return text

    result = []
    ki = 0
    for ch in text:
        k_char = valid_key_chars[ki % len(valid_key_chars)]
        
        if ch in LATIN_LOWER:
            k_shift = (LATIN_LOWER.index(k_char.lower()) if k_char.lower() in LATIN_LOWER 
                       else KZ_LOWER.index(k_char.lower()) % 26)
            shift = k_shift if encrypt else -k_shift
            idx = LATIN_LOWER.index(ch)
            result.append(LATIN_LOWER[(idx + shift) % len(LATIN_LOWER)])
            ki += 1
        elif ch in LATIN_UPPER:
            k_shift = (LATIN_LOWER.index(k_char.lower()) if k_char.lower() in LATIN_LOWER 
                       else KZ_LOWER.index(k_char.lower()) % 26)
            shift = k_shift if encrypt else -k_shift
            idx = LATIN_UPPER.index(ch)
            result.append(LATIN_UPPER[(idx + shift) % len(LATIN_UPPER)])
            ki += 1
        elif ch in KZ_LOWER:
            k_shift = (KZ_LOWER.index(k_char.lower()) if k_char.lower() in KZ_LOWER 
                       else LATIN_LOWER.index(k_char.lower()) % len(KZ_LOWER))
            shift = k_shift if encrypt else -k_shift
            idx = KZ_LOWER.index(ch)
            result.append(KZ_LOWER[(idx + shift) % len(KZ_LOWER)])
            ki += 1
        elif ch in KZ_UPPER:
            k_shift = (KZ_LOWER.index(k_char.lower()) if k_char.lower() in KZ_LOWER 
                       else LATIN_LOWER.index(k_char.lower()) % len(KZ_LOWER))
            shift = k_shift if encrypt else -k_shift
            idx = KZ_UPPER.index(ch)
            result.append(KZ_UPPER[(idx + shift) % len(KZ_UPPER)])
            ki += 1
        else:
            result.append(ch)
    return "".join(result)


# ─────────────────────────────────────────────
#  SHA-256 helpers
# ─────────────────────────────────────────────

def sha256_hex(data: bytes) -> str:
    """Вычисляет SHA-256 хэш через hashlib.sha256."""
    return hashlib.sha256(data).hexdigest()


def compare_hashes(h1: str, h2: str) -> Dict[str, Any]:
    """
    Посимвольное (hex) и побитовое сравнение двух 64-значных хэшей SHA-256.
    """
    h1 = h1.strip().replace(" ", "").lower()
    h2 = h2.strip().replace(" ", "").lower()
    if len(h1) != 64 or len(h2) != 64:
        raise ValueError("Ожидаются два хэша SHA-256 в hex (64 символа).")
    
    diff_hex = sum(c1 != c2 for c1, c2 in zip(h1, h2))
    pct_hex = round(diff_hex / 64 * 100, 2)

    b1 = bin(int(h1, 16))[2:].zfill(256)
    b2 = bin(int(h2, 16))[2:].zfill(256)
    diff_bits = sum(c1 != c2 for c1, c2 in zip(b1, b2))
    pct_bits = round(diff_bits / 256 * 100, 2)

    diff_positions = [i for i, (c1, c2) in enumerate(zip(h1, h2)) if c1 != c2]

    return {
        "diff_hex_chars": diff_hex,
        "pct_hex": pct_hex,
        "diff_bits": diff_bits,
        "pct_bits": pct_bits,
        "diff_positions": diff_positions,
    }


# Демонстрационный словарь для попытки обратного подбора SHA-256
SAMPLE_DICTIONARY = [
    "123456", "password", "admin", "qwerty", "hello", "crypto", "secret",
    "CLOUD SYSTEM", "CLOUD SYSTEM!", "INFORMATIKA", "INFORMATIKA!",
    "DATA SECURITY", "SMART EDUCATION", "NETWORK PROTECTION", "ARTIFICIAL INTELLIGENCE",
    "document", "test", "pass123", "root", "user", "guest"
]


def sha256_reverse_demo(target_hash: str) -> Dict[str, Any]:
    """
    Демонстрация необратимости хэш-функции.
    Пытается найти прообраз методом перебора словаря (brute force).
    Показывает, что обратной математической формулы не существует.
    """
    cleaned = target_hash.strip().replace(" ", "").lower()
    for word in SAMPLE_DICTIONARY:
        h = hashlib.sha256(word.encode("utf-8")).hexdigest()
        if h == cleaned:
            return {
                "found": True,
                "preimage": word,
                "dictionary_size": len(SAMPLE_DICTIONARY),
                "message": f"Слово «{word}» найдено методом перебора по словарю! Но это угадывание, а не математическая расшифровка."
            }
    return {
        "found": False,
        "preimage": None,
        "dictionary_size": len(SAMPLE_DICTIONARY),
        "message": "Восстановить текст можно только угадыванием (перебором), обратной математической функции не существует!"
    }


# ─────────────────────────────────────────────
#  Fernet helpers (AES-128-CBC + HMAC-SHA256)
# ─────────────────────────────────────────────

def fernet_generate_key() -> str:
    """Генерация криптографически стойкого 256-битного ключа Fernet."""
    return Fernet.generate_key().decode()


def fernet_encrypt(message: str, key: str) -> Dict[str, Any]:
    """
    Шифрует сообщение дважды одним ключом.
    Демонстрирует, что token_1 != token_2 из-за случайного 128-битного IV и timestamp.
    """
    key_clean = key.strip()
    f = Fernet(key_clean.encode())
    msg_bytes = message.encode("utf-8")
    token1 = f.encrypt(msg_bytes).decode()
    token2 = f.encrypt(msg_bytes).decode()
    return {
        "token_1": token1,
        "token_2": token2,
        "tokens_equal": token1 == token2,  # Всегда False!
    }


def fernet_decrypt(token: str, key: str) -> Dict[str, Any]:
    """
    Честная расшифровка любого валидного Fernet токена (в том числе созданного вне сайта).
    При неверном ключе или повреждении токена ловит InvalidToken.
    """
    try:
        f = Fernet(key.strip().encode())
        decrypted_bytes = f.decrypt(token.strip().encode())
        decrypted = decrypted_bytes.decode("utf-8")
        return {"success": True, "decrypted": decrypted}
    except InvalidToken:
        return {"success": False, "error": "InvalidToken (неверный ключ или шифртекст был изменён)"}
    except Exception as e:
        return {"success": False, "error": f"Ошибка: {str(e)}"}


def fernet_tamper_token(token: str) -> str:
    """
    Инвертирует 1 бит в теле шифртекста Fernet.
    Благодаря встроенному HMAC в стандарте Fernet (AEAD), изменение гарантированно обнаруживается.
    """
    raw = base64.urlsafe_b64decode(token.strip() + "==")
    idx = len(raw) - 10
    ba = bytearray(raw)
    ba[idx] = ba[idx] ^ 1
    return base64.urlsafe_b64encode(bytes(ba)).decode().rstrip("=")


# ─────────────────────────────────────────────
#  HMAC helpers
# ─────────────────────────────────────────────

def hmac_compute(data: bytes, key: str) -> str:
    """Вычисляет HMAC-SHA256 с общим секретным ключом."""
    return hmac_module.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()


def hmac_verify(data: bytes, key: str, expected_mac: str) -> bool:
    """
    Проверяет HMAC с постоянным временем выполнения (constant-time)
    для предотвращения атак по времени (timing attacks).
    """
    cleaned_expected = expected_mac.strip().replace(" ", "").lower()
    computed = hmac_module.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()
    return hmac_module.compare_digest(computed, cleaned_expected)


# ─────────────────────────────────────────────
#  Digital Signature (Ed25519 & RSA-PSS 2048)
# ─────────────────────────────────────────────

def generate_keypair(algorithm: str = "Ed25519") -> Dict[str, str]:
    """
    Генерирует криптографическую пару ключей (Ed25519 или RSA-PSS 2048).
    Приватный ключ возвращается пользователю и НЕ хранится на сервере.
    """
    if algorithm == "Ed25519":
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        pub_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        pub_der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        fingerprint = hashlib.sha256(pub_der).hexdigest()

        return {
            "algorithm": "Ed25519",
            "private_pem": priv_pem,
            "public_pem": pub_pem,
            "fingerprint": fingerprint,
        }

    elif algorithm == "RSA-PSS":
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend(),
        )
        public_key = private_key.public_key()

        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        pub_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        pub_der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        fingerprint = hashlib.sha256(pub_der).hexdigest()

        return {
            "algorithm": "RSA-PSS",
            "private_pem": priv_pem,
            "public_pem": pub_pem,
            "fingerprint": fingerprint,
        }
    else:
        raise ValueError(f"Неизвестный алгоритм: {algorithm}")


def sign_document(
    file_bytes: bytes,
    filename: str,
    private_pem: str,
    algorithm: str = "Ed25519",
) -> Dict[str, Any]:
    """
    Подписывает исходные байты документа в соответствии со стандартом OpenSSL:
    - Ed25519 подписывает сообщение напрямую (PureEdDSA)
    - RSA-PSS подписывает сообщение с хэшированием SHA-256 и маской MGF1
    В пакете подписи дополнительно сохраняется SHA-256 файла для удобства проверки.
    """
    doc_hash = sha256_hex(file_bytes)
    private_key = serialization.load_pem_private_key(
        private_pem.strip().encode("utf-8"),
        password=None,
        backend=default_backend()
    )

    if algorithm == "Ed25519":
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("Ключ не соответствует алгоритму Ed25519")
        signature = private_key.sign(file_bytes)
        pub_key = private_key.public_key()
    elif algorithm == "RSA-PSS":
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError("Ключ не соответствует алгоритму RSA")
        signature = private_key.sign(
            file_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        pub_key = private_key.public_key()
    else:
        raise ValueError(f"Неизвестный алгоритм: {algorithm}")

    pub_pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    pub_der = pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint = hashlib.sha256(pub_der).hexdigest()
    sig_b64 = base64.b64encode(signature).decode("utf-8")
    signed_at = datetime.now(timezone.utc).isoformat()

    return {
        "filename": filename,
        "sha256": doc_hash,
        "file_size": len(file_bytes),
        "algorithm": algorithm,
        "signature_b64": sig_b64,
        "public_key_pem": pub_pem,
        "fingerprint": fingerprint,
        "signed_at": signed_at,
    }


def verify_document(
    file_bytes: bytes,
    sig_package: Dict[str, Any],
    trusted_fingerprint: Optional[str] = None,
    custom_public_pem: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Пошаговая честная верификация подлинности документа:
    Шаг 1: Проверка целостности (хэш документа совпадает с хэшем из пакета подписи)
    Шаг 2: Проверка математической подлинности цифровой подписи открытым ключом
    Шаг 3: Проверка принадлежности ключа доверенному отпечатку (если указан)
    """
    computed_hash = sha256_hex(file_bytes)
    expected_hash = (sig_package.get("sha256") or "").strip().replace(" ", "").lower()
    algorithm = sig_package.get("algorithm", "Ed25519")

    result = {
        "step1_hash_match": None,
        "step2_sig_valid": None,
        "step3_fingerprint_match": None,
        "verdict": None,
        "verdict_title": None,
        "verdict_desc": None,
        "computed_hash": computed_hash,
        "expected_hash": expected_hash,
        "algorithm": algorithm,
        "fingerprint": sig_package.get("fingerprint"),
    }

    # Шаг 1: Целостность (хэш)
    if expected_hash:
        result["step1_hash_match"] = (computed_hash == expected_hash)
        if not result["step1_hash_match"]:
            result["verdict"] = "DOCUMENT_TAMPERED"
            result["verdict_title"] = "Документ изменён после подписания"
            result["verdict_desc"] = "Хэш загруженного документа не совпадает с зафиксированным в пакете подписи."
            return result
    else:
        result["step1_hash_match"] = True

    # Шаг 2: Криптографическая проверка подписи
    try:
        pub_pem_str = (custom_public_pem or sig_package.get("public_key_pem", "")).strip()
        if not pub_pem_str:
            raise ValueError("Отсутствует открытый ключ (public_key_pem)")

        sig_b64_str = sig_package.get("signature_b64", "").strip()
        if not sig_b64_str:
            raise ValueError("Отсутствует подпись (signature_b64)")

        sig_bytes = base64.b64decode(sig_b64_str)
        public_key = serialization.load_pem_public_key(
            pub_pem_str.encode("utf-8"),
            backend=default_backend()
        )

        if algorithm == "Ed25519":
            if not isinstance(public_key, Ed25519PublicKey):
                raise ValueError("Открытый ключ не является Ed25519")
            public_key.verify(sig_bytes, file_bytes)
        elif algorithm == "RSA-PSS":
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise ValueError("Открытый ключ не является RSA")
            public_key.verify(
                sig_bytes,
                file_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        else:
            raise ValueError(f"Неподдерживаемый алгоритм: {algorithm}")

        result["step2_sig_valid"] = True
    except InvalidSignature:
        result["step2_sig_valid"] = False
        result["verdict"] = "SIGNATURE_INVALID"
        result["verdict_title"] = "Подпись не подходит к этому ключу или повреждена"
        result["verdict_desc"] = "Криптографическая проверка подписи не прошла. Ключ чужой или подпись была повреждена."
        return result
    except Exception as e:
        result["step2_sig_valid"] = False
        result["verdict"] = "SIGNATURE_INVALID"
        result["verdict_title"] = "Ошибка проверки подписи"
        result["verdict_desc"] = str(e)
        return result

    # Шаг 3: Проверка отпечатка открытого ключа
    if trusted_fingerprint and trusted_fingerprint.strip():
        trusted_clean = trusted_fingerprint.strip().replace(" ", "").lower()
        actual_fp = (sig_package.get("fingerprint") or "").strip().replace(" ", "").lower()
        result["step3_fingerprint_match"] = (trusted_clean == actual_fp)
        if not result["step3_fingerprint_match"]:
            result["verdict"] = "UNKNOWN_SIGNER"
            result["verdict_title"] = "Неизвестный подписант"
            result["verdict_desc"] = "Подпись верна математически, но открытый ключ не совпадает с вашим доверенным отпечатком."
            return result
    else:
        result["step3_fingerprint_match"] = None  # Не проверялся

    result["verdict"] = "AUTHENTIC"
    result["verdict_title"] = "Документ настоящий и не менялся"
    result["verdict_desc"] = "Хэш совпадает, цифровая подпись корректна, подлинность документа подтверждена."
    return result


# ─────────────────────────────────────────────
#  System & Library Inspection
# ─────────────────────────────────────────────

def get_crypto_environment_info() -> Dict[str, Any]:
    """Возвращает реальные версии используемых криптографических библиотек в рантайме."""
    return {
        "python_version": sys.version.split()[0],
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cryptography_version": getattr(cryptography, "__version__", "unknown"),
        "hashlib_backend": getattr(hashlib, "openssl_md_meth_names", "Built-in / OpenSSL"),
        "openssl_version": getattr(hashlib, "OPENSSL_VERSION", "Standard OpenSSL"),
        "available_hashes": sorted([h for h in ["sha256", "sha512", "md5", "sha1"] if hasattr(hashlib, h)]),
    }
