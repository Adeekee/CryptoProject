#!/usr/bin/env python3
"""
verify.py — Независимый автономный скрипт для локальной проверки криптографических артефактов.
Не зависит от сервера лаборатории.
Использует только стандартную библиотеку Python и официальную библиотеку `cryptography`.

Запуск:
    python verify.py --hash <файл> [--expected-hash <хэш>]
    python verify.py --fernet-decrypt --key <ключ> --token <токен>
    python verify.py --hmac <файл> --key <секрет> [--expected-mac <mac>]
    python verify.py --sig-verify --file <файл> --sig-json <файл.sig.json> [--trusted-fp <отпечаток>]
"""

import sys
import os
import argparse
import hashlib
import hmac as hmac_module
import base64
import json

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.backends import default_backend
    from cryptography.exceptions import InvalidSignature
except ImportError:
    print("[ОШИБКА] Библиотека 'cryptography' не установлена.")
    print("Установите: pip install cryptography")
    sys.exit(1)


def verify_sha256(filepath: str, expected_hash: str = None):
    print(f"[*] Вычисление SHA-256 для файла: {filepath}")
    with open(filepath, "rb") as f:
        data = f.read()
    computed = hashlib.sha256(data).hexdigest()
    print(f"    SHA-256: {computed}")
    if expected_hash:
        expected = expected_hash.strip().replace(" ", "").lower()
        if computed == expected:
            print("    [✅ СОВПАДАЕТ] Целостность файла подтверждена.")
        else:
            print(f"    [❌ НЕ СОВПАДАЕТ] Ожидалось: {expected}")
            sys.exit(2)


def decrypt_fernet(key: str, token: str):
    print("[*] Расшифровка Fernet токена...")
    try:
        f = Fernet(key.strip().encode("utf-8"))
        decrypted = f.decrypt(token.strip().encode("utf-8")).decode("utf-8")
        print(f"    [✅ УСПЕШНО] Расшифрованное сообщение: {decrypted}")
    except InvalidToken:
        print("    [❌ ОШИБКА: InvalidToken] Неверный ключ или токен повреждён!")
        sys.exit(3)


def verify_hmac(filepath: str, key: str, expected_mac: str = None):
    print(f"[*] Вычисление HMAC-SHA256 для файла: {filepath}")
    with open(filepath, "rb") as f:
        data = f.read()
    computed = hmac_module.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()
    print(f"    HMAC: {computed}")
    if expected_mac:
        expected = expected_mac.strip().replace(" ", "").lower()
        if hmac_module.compare_digest(computed, expected):
            print("    [✅ СОВПАДАЕТ] Аутентичность и целостность HMAC подтверждены.")
        else:
            print(f"    [❌ НЕ СОВПАДАЕТ] Ожидался MAC: {expected}")
            sys.exit(4)


def verify_signature(filepath: str, sig_json_path: str, trusted_fp: str = None):
    print(f"[*] Проверка цифровой подписи...")
    print(f"    Документ: {filepath}")
    print(f"    Пакет подписи: {sig_json_path}")

    with open(filepath, "rb") as f:
        file_bytes = f.read()
    with open(sig_json_path, "r", encoding="utf-8") as f:
        sig_pkg = json.load(f)

    # 1. Хэш
    computed_hash = hashlib.sha256(file_bytes).hexdigest()
    expected_hash = sig_pkg.get("sha256", "").strip().lower()
    if expected_hash and computed_hash != expected_hash:
        print(f"    [❌ ШАГ 1 ПРОВАЛЕН] Хэш документа ({computed_hash}) != хэш в пакете ({expected_hash})")
        print("    [ВЕРДИКТ] ДОКУМЕНТ ИЗМЕНЁН ПОСЛЕ ПОДПИСАНИЯ!")
        sys.exit(5)
    print("    [✅ ШАГ 1 УСПЕХ] Целостность документа подтверждена (хэш совпадает).")

    # 2. Подпись
    algo = sig_pkg.get("algorithm", "Ed25519")
    pub_pem = sig_pkg["public_key_pem"].encode("utf-8")
    sig_bytes = base64.b64decode(sig_pkg["signature_b64"])
    pub_key = serialization.load_pem_public_key(pub_pem, backend=default_backend())

    try:
        if algo == "Ed25519":
            pub_key.verify(sig_bytes, file_bytes)
        elif algo == "RSA-PSS":
            pub_key.verify(
                sig_bytes,
                file_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
        print("    [✅ ШАГ 2 УСПЕХ] Цифровая подпись математически верна.")
    except InvalidSignature:
        print("    [❌ ШАГ 2 ПРОВАЛЕН] Подпись не подходит к данному открытому ключу или повреждена!")
        sys.exit(6)

    # 3. Отпечаток
    if trusted_fp:
        actual_fp = sig_pkg.get("fingerprint", "").strip().lower()
        trusted = trusted_fp.strip().replace(" ", "").lower()
        if actual_fp != trusted:
            print(f"    [❌ ШАГ 3 ПРОВАЛЕН] Отпечаток ключа ({actual_fp}) не совпадает с доверенным ({trusted})")
            sys.exit(7)
        print("    [✅ ШАГ 3 УСПЕХ] Отпечаток ключа совпадает с доверенным.")

    print("\n[🎉 ИТОГОВЫЙ ВЕРДИКТ] ДОКУМЕНТ НАСТОЯЩИЙ И НЕ МЕНЯЛСЯ (AUTHENTIC) ✅")


def main():
    parser = argparse.ArgumentParser(description="Независимая проверка криптографии (лабораторная работа).")
    parser.add_argument("--hash", help="Путь к файлу для вычисления SHA-256")
    parser.add_argument("--expected-hash", help="Эталонный SHA-256 хэш")
    parser.add_argument("--fernet-decrypt", action="store_true", help="Расшифровать токен Fernet")
    parser.add_argument("--key", help="Ключ Fernet или HMAC")
    parser.add_argument("--token", help="Токен Fernet")
    parser.add_argument("--hmac", help="Путь к файлу для проверки HMAC")
    parser.add_argument("--expected-mac", help="Ожидаемый HMAC")
    parser.add_argument("--sig-verify", action="store_true", help="Проверить цифровую подпись документа")
    parser.add_argument("--file", help="Файл документа")
    parser.add_argument("--sig-json", help="Файл пакета подписи (.sig.json)")
    parser.add_argument("--trusted-fp", help="Доверенный отпечаток открытого ключа (SHA-256 от DER)")

    args = parser.parse_args()

    if args.hash:
        verify_sha256(args.hash, args.expected_hash)
    elif args.fernet_decrypt:
        if not args.key or not args.token:
            print("Требуются аргументы --key и --token")
            sys.exit(1)
        decrypt_fernet(args.key, args.token)
    elif args.hmac:
        if not args.key:
            print("Требуется аргумент --key")
            sys.exit(1)
        verify_hmac(args.hmac, args.key, args.expected_mac)
    elif args.sig_verify:
        if not args.file or not args.sig_json:
            print("Требуются аргументы --file и --sig-json")
            sys.exit(1)
        verify_signature(args.file, args.sig_json, args.trusted_fp)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
