"""
app.py — FastAPI backend.
Автор: Әділет Ерланұлы, InfAI-24-1, вариант 6 (CLOUD SYSTEM).
Запуск: python app.py
"""

import hashlib
import io
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

import uvicorn
from fastapi import FastAPI, File, Form, HTTPException, UploadFile, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from crypto_service import (
    caesar_cipher,
    vigenere_cipher,
    sha256_hex,
    compare_hashes,
    sha256_reverse_demo,
    fernet_generate_key,
    fernet_encrypt,
    fernet_decrypt,
    fernet_tamper_token,
    hmac_compute,
    hmac_verify,
    generate_keypair,
    sign_document,
    verify_document,
    get_crypto_environment_info,
)
from i18n import TRANSLATIONS
import auth
import config
import database
import features
import module3

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 МБ

app = FastAPI(
    docs_url=None if config.is_production() else "/docs",
    redoc_url=None if config.is_production() else "/redoc",
    title="Лаборатория цифровой подписи",
    description="Учебный проект: SHA-256, Fernet, HMAC, цифровая подпись. InfAI-24-1",
    version="3.0.0",
)
if config.is_production():
    # Подсказки в логах хостинга, если что-то забыли настроить
    if not config.env("SERVER_KEY"):
        print("[CryptoLab] ВНИМАНИЕ: SERVER_KEY не задан — после перезапуска 2FA и коды восстановления перестанут работать")
    if config.mail_provider() == "demo":
        print("[CryptoLab] Почта не настроена (BREVO_API_KEY): восстановление пароля по почте выключено")
    if not database.is_postgres():
        print("[CryptoLab] ВНИМАНИЕ: DATABASE_URL не задан — SQLite на хостинге стирается при каждом перезапуске")
def _ensure_owner_in_dev() -> None:
    """Старая база (до ролей): на ноутбуке без OWNER_EMAIL первый администратор становится владельцем."""
    if config.owner_email() or database.query_one("SELECT id FROM users WHERE role='owner'"):
        return
    first = database.query_one("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1")
    if first:
        database.execute("UPDATE users SET role='owner' WHERE id=?", (first["id"],))


app.include_router(auth.router)
app.include_router(features.router)
app.include_router(module3.router)
database.init_db()
_ensure_owner_in_dev()


# ── Доступ только после входа ───────────────────────────────────────
PUBLIC_PAGES = {"/login", "/register", "/forgot", "/reset", "/verify", "/mailbox"}
PUBLIC_PREFIXES = ("/static/", "/api/auth/", "/api/i18n/", "/api/demo/mailbox", "/docs", "/redoc", "/healthz",
                   "/openapi.json", "/favicon", "/note/", "/api/notes/public/", "/v/", "/api/registry/public/")

# Операции, которые записываются в историю пользователя автоматически (только метаданные)
ACTIVITY_LABELS = {
    "/api/caesar": "caesar", "/api/vigenere": "vigenere",
    "/api/hash/compute": "sha256_text", "/api/hash/reverse_demo": "sha256_bruteforce_demo",
    "/api/hash/verify": "sha256_file_verify", "/api/hash/tamper": "sha256_tamper_demo",
    "/api/fernet/keygen": "fernet_keygen", "/api/fernet/encrypt": "fernet_encrypt",
    "/api/fernet/decrypt": "fernet_decrypt", "/api/fernet/wrong-key": "fernet_wrong_key",
    "/api/fernet/tamper": "fernet_tamper", "/api/hmac/compute": "hmac_compute",
    "/api/hmac/verify": "hmac_verify", "/api/sign/keygen": "sign_keygen",
    "/api/demo/one_minute": "demo_one_minute", "/api/demo/interactive": "demo_interactive",
    "/api/selftest": "selftest",
}


def _is_public(path: str) -> bool:
    return path in PUBLIC_PAGES or path.startswith(PUBLIC_PREFIXES)


@app.middleware("http")
async def auth_and_security_middleware(request: Request, call_next):
    path = request.url.path
    request.state.user = None
    if not _is_public(path):
        user = auth.session_from_request(request)
        if not user:
            if path.startswith("/api/"):
                return JSONResponse({"detail": "err_not_logged_in"}, status_code=401)
            return RedirectResponse("/login", status_code=303)
        request.state.user = user

    response = await call_next(request)

    if request.state.user and request.method == "POST" and path in ACTIVITY_LABELS:
        auth.log_activity(request.state.user, ACTIVITY_LABELS[path], "",
                          "OK" if response.status_code < 400 else f"HTTP {response.status_code}")

    # Заголовки безопасности (OWASP Secure Headers)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"  # токен сброса из URL не утечёт через Referer
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if config.is_production():   # браузер будет открывать сайт только по HTTPS
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not path.startswith(("/docs", "/redoc")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; "
            "connect-src 'self' https://api.pwnedpasswords.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
    if path.startswith("/static") or not path.startswith("/api/") or path.startswith(("/api/auth", "/api/account", "/api/vault")):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
    return response

# ── Статические файлы и шаблоны ──────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")


# ── Журнал операций (последние 50 вызовов, БЕЗ приватных ключей) ────
CALL_LOG: List[Dict[str, Any]] = []


def record_call(operation: str, in_len: int, out_len: int, status: str = "OK"):
    """Записывает метаданные вызова (длины, статус, время). Секреты НЕ сохраняются."""
    CALL_LOG.append({
        "time": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        "operation": operation,
        "in_len": in_len,
        "out_len": out_len,
        "status": status,
    })
    if len(CALL_LOG) > 50:
        CALL_LOG.pop(0)


# ─────────────────────────────────────────────
#  Pages & System Info
# ─────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    user = request.state.user
    return templates.TemplateResponse("index.html", {
        "request": request, "version": int(time.time()),
        "user": auth.public_user(user), "demo_mail": config.demo_mail_enabled(), "mail_on": config.mail_enabled(),
    })


def _auth_page(request: Request, mode: str):
    if mode in ("login", "register") and auth.session_from_request(request):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse("auth.html", {
        "request": request, "version": int(time.time()), "mode": mode,
        "demo_mail": config.demo_mail_enabled(),
    })


@app.get("/login", response_class=HTMLResponse)
async def page_login(request: Request):
    return _auth_page(request, "login")


@app.get("/register", response_class=HTMLResponse)
async def page_register(request: Request):
    return _auth_page(request, "register")


@app.get("/forgot", response_class=HTMLResponse)
async def page_forgot(request: Request):
    return _auth_page(request, "forgot")


@app.get("/reset", response_class=HTMLResponse)
async def page_reset(request: Request):
    return _auth_page(request, "reset")


@app.get("/verify", response_class=HTMLResponse)
async def page_verify(request: Request):
    return _auth_page(request, "verify")


@app.get("/note/{nid}", response_class=HTMLResponse)
async def page_note(request: Request, nid: str):
    """Страница самоуничтожающейся записки — доступна без входа (её открывает получатель)."""
    return templates.TemplateResponse("note.html", {"request": request, "version": int(time.time())})


@app.get("/v/{doc_id}", response_class=HTMLResponse)
async def page_registry_verify(request: Request, doc_id: str):
    """Публичная проверка документа из реестра — сюда ведёт QR-код на сертификате."""
    return templates.TemplateResponse("registry.html", {"request": request, "version": int(time.time())})


@app.get("/mailbox", response_class=HTMLResponse)
async def page_mailbox(request: Request):
    if not config.demo_mail_enabled():
        return RedirectResponse("/login", status_code=303)
    return _auth_page(request, "mailbox")


@app.get("/healthz")
async def healthz():
    """Проверка для хостинга: сервер жив и база отвечает."""
    database.query_one("SELECT 1 AS ok")
    return {"ok": True, "db": database.backend_name(), "mail": config.mail_provider(), "env": "production" if config.is_production() else "dev"}


@app.get("/api/i18n/{lang}")
async def get_translations(lang: str):
    if lang not in TRANSLATIONS:
        raise HTTPException(status_code=404, detail="Язык не найден")
    return TRANSLATIONS[lang]


@app.get("/api/system/info")
async def api_system_info():
    """Возвращает реальные версии библиотек рантайма."""
    record_call("system_info", 0, 128, "OK")
    return get_crypto_environment_info()


@app.get("/api/system/call_log")
async def api_system_call_log():
    """Возвращает журнал последних 50 криптографических вызовов."""
    return {"calls": list(reversed(CALL_LOG))}


@app.get("/api/system/verify_script")
async def api_download_verify_script():
    """Скачать независимый Python-скрипт проверки."""
    filepath = os.path.join(BASE_DIR, "verify.py")
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail="Файл verify.py не найден")
    record_call("download_verify_py", 0, os.path.getsize(filepath), "OK")
    return FileResponse(
        filepath,
        filename="verify.py",
        media_type="text/x-python",
    )


@app.get("/api/system/colab_notebook")
async def api_download_colab_notebook():
    """Скачать готовый Jupyter/Colab ноутбук для варианта 6."""
    filepath = os.path.join(BASE_DIR, "lab_cryptography_variant6.ipynb")
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail="Файл блокнота не найден")
    record_call("download_colab_ipynb", 0, os.path.getsize(filepath), "OK")
    return FileResponse(
        filepath,
        filename="lab_cryptography_variant6.ipynb",
        media_type="application/x-ipynb+json",
    )


# ─────────────────────────────────────────────
#  Caesar / Vigenere (двусторонняя работа)
# ─────────────────────────────────────────────

@app.post("/api/caesar")
async def api_caesar(
    text: str = Form(...),
    shift: int = Form(...),
    encrypt: bool = Form(True),
):
    if not (1 <= shift <= 42):
        raise HTTPException(status_code=422, detail="Сдвиг должен быть от 1 до 42")
    result = caesar_cipher(text, shift, encrypt)
    record_call(f"caesar_{'enc' if encrypt else 'dec'}", len(text), len(result), "OK")
    return {"result": result}


@app.post("/api/vigenere")
async def api_vigenere(
    text: str = Form(...),
    key: str = Form(...),
    encrypt: bool = Form(True),
):
    if not key.strip():
        raise HTTPException(status_code=422, detail="Ключ не может быть пустым")
    result = vigenere_cipher(text, key, encrypt)
    record_call(f"vigenere_{'enc' if encrypt else 'dec'}", len(text), len(result), "OK")
    return {"result": result}


# ─────────────────────────────────────────────
#  SHA-256
# ─────────────────────────────────────────────

@app.post("/api/hash/compute")
async def api_hash_compute(
    text1: str = Form(...),
    text2: str = Form(...),
):
    h1 = sha256_hex(text1.encode("utf-8"))
    h2 = sha256_hex(text2.encode("utf-8"))
    diff = compare_hashes(h1, h2)
    record_call("sha256_compute_texts", len(text1) + len(text2), 128, "OK")
    return {"hash1": h1, "hash2": h2, **diff}


@app.post("/api/hash/reverse_demo")
async def api_hash_reverse_demo(target_hash: str = Form(...)):
    """Демо перебора словаря (brute-force) для демонстрации необратимости SHA-256."""
    res = sha256_reverse_demo(target_hash)
    record_call("sha256_reverse_demo", len(target_hash), len(res["message"]), "OK")
    return res


@app.post("/api/hash/file")
async def api_hash_file(request: Request, file: UploadFile = File(...)):
    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        record_call("sha256_file", len(content), 0, "413_FILE_TOO_LARGE")
        raise HTTPException(status_code=413, detail="Файл слишком большой (макс. 10 МБ)")
    h = sha256_hex(content)
    record_call("sha256_file", len(content), 64, "OK")
    auth.log_activity(request.state.user, "sha256_file", f"{file.filename} · {len(content)} Б · {h[:16]}…")
    return {
        "filename": file.filename,
        "sha256": h,
        "size_bytes": len(content),
    }


@app.post("/api/hash/verify")
async def api_hash_verify(
    file: UploadFile = File(...),
    reference_hash: str = Form(...),
):
    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Файл слишком большой (макс. 10 МБ)")
    computed = sha256_hex(content)
    ref_cleaned = reference_hash.strip().replace(" ", "").lower()
    match = (computed.lower() == ref_cleaned)
    record_call("sha256_verify_file", len(content), 1, "MATCH" if match else "MISMATCH")
    return {"computed": computed, "reference": ref_cleaned, "match": match}


@app.post("/api/hash/tamper")
async def api_hash_tamper(file: UploadFile = File(...)):
    """Возвращает хэш файла с изменённым 1 байтом в памяти."""
    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Файл слишком большой (макс. 10 МБ)")
    original_hash = sha256_hex(content)
    tampered = bytearray(content)
    if len(tampered) > 0:
        tampered[0] = tampered[0] ^ 1
    else:
        tampered = bytearray(b"X")
    tampered_hash = sha256_hex(bytes(tampered))
    diff = compare_hashes(original_hash, tampered_hash)
    record_call("sha256_tamper_file", len(content), 128, "OK")
    return {
        "original_hash": original_hash,
        "tampered_hash": tampered_hash,
        **diff,
    }


# ─────────────────────────────────────────────
#  Fernet
# ─────────────────────────────────────────────

@app.post("/api/fernet/keygen")
async def api_fernet_keygen():
    key = fernet_generate_key()
    record_call("fernet_keygen", 0, len(key), "OK")
    return {"key": key}


@app.post("/api/fernet/encrypt")
async def api_fernet_encrypt(
    message: str = Form(...),
    key: str = Form(...),
):
    try:
        result = fernet_encrypt(message, key)
        record_call("fernet_encrypt_twice", len(message), len(result["token_1"]) * 2, "OK")
        return result
    except Exception as e:
        record_call("fernet_encrypt", len(message), 0, "ERROR")
        raise HTTPException(status_code=422, detail=f"Ошибка шифрования: {e}")


@app.post("/api/fernet/decrypt")
async def api_fernet_decrypt(
    token: str = Form(...),
    key: str = Form(...),
):
    res = fernet_decrypt(token, key)
    record_call("fernet_decrypt", len(token), len(res.get("decrypted", "")), "OK" if res["success"] else "FAIL")
    return res


@app.post("/api/fernet/wrong-key")
async def api_fernet_wrong_key(token: str = Form(...)):
    wrong_key = fernet_generate_key()
    result = fernet_decrypt(token, wrong_key)
    record_call("fernet_wrong_key_test", len(token), 0, "INVALID_TOKEN")
    return {"wrong_key": wrong_key, **result}


@app.post("/api/fernet/tamper")
async def api_fernet_tamper(
    token: str = Form(...),
    key: str = Form(...),
):
    try:
        tampered = fernet_tamper_token(token)
        result = fernet_decrypt(tampered, key)
        record_call("fernet_tamper_test", len(token), 0, "TAMPER_DETECTED")
        return {"tampered_token": tampered, **result}
    except Exception as e:
        return {"tampered_token": token, "success": False, "error": str(e)}


# ─────────────────────────────────────────────
#  HMAC
# ─────────────────────────────────────────────

@app.post("/api/hmac/compute")
async def api_hmac_compute(
    key: str = Form(...),
    text: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
):
    if file and file.filename:
        data = await file.read()
        if len(data) > MAX_FILE_SIZE:
            raise HTTPException(status_code=413, detail="Файл слишком большой")
        source = "file"
        source_info = file.filename
    elif text is not None:
        data = text.encode("utf-8")
        source = "text"
        source_info = text[:80]
    else:
        raise HTTPException(status_code=422, detail="Укажите текст или загрузите файл")

    mac = hmac_compute(data, key)
    record_call("hmac_compute", len(data), len(mac), "OK")
    return {"mac": mac, "source": source, "source_info": source_info}


@app.post("/api/hmac/verify")
async def api_hmac_verify(
    key: str = Form(...),
    expected_mac: str = Form(...),
    text: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
):
    if file and file.filename:
        data = await file.read()
        if len(data) > MAX_FILE_SIZE:
            raise HTTPException(status_code=413, detail="Файл слишком большой")
    elif text is not None:
        data = text.encode("utf-8")
    else:
        raise HTTPException(status_code=422, detail="Укажите текст или загрузите файл")

    valid = hmac_verify(data, key, expected_mac)
    record_call("hmac_verify", len(data), 1, "VALID" if valid else "INVALID")
    return {"valid": valid}


# ─────────────────────────────────────────────
#  Digital Signature (Ed25519 / RSA-PSS)
# ─────────────────────────────────────────────

@app.post("/api/sign/keygen")
async def api_sign_keygen(algorithm: str = Form("Ed25519")):
    if algorithm not in ("Ed25519", "RSA-PSS"):
        raise HTTPException(status_code=422, detail="Поддерживаются: Ed25519, RSA-PSS")
    kp = generate_keypair(algorithm)
    # Приватный ключ возвращается клиенту и НЕ логируется
    record_call(f"sign_keygen_{algorithm}", 0, len(kp["public_pem"]), "OK")
    return kp


@app.post("/api/sign/sign")
async def api_sign_sign(
    request: Request,
    file: UploadFile = File(...),
    private_pem: str = Form(...),
    algorithm: str = Form("Ed25519"),
):
    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Файл слишком большой")
    try:
        package = sign_document(content, file.filename or "document.txt", private_pem, algorithm)
        # Очищаем секрет из локальной области видимости
        del private_pem
        record_call(f"sign_document_{algorithm}", len(content), len(package["signature_b64"]), "OK")
        auth.log_activity(request.state.user, "sign_document",
                          f"{file.filename} · {algorithm} · {str(package.get('fingerprint', ''))[:16]}…")
        return package
    except Exception as e:
        record_call(f"sign_document_{algorithm}", len(content), 0, "ERROR")
        raise HTTPException(status_code=422, detail=f"Ошибка подписи: {e}")


@app.post("/api/sign/verify")
async def api_sign_verify(
    request: Request,
    file: UploadFile = File(...),
    sig_json: str = Form(...),
    trusted_fingerprint: Optional[str] = Form(None),
    custom_public_pem: Optional[str] = Form(None),
):
    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Файл слишком большой")
    try:
        package = json.loads(sig_json)
    except json.JSONDecodeError:
        raise HTTPException(status_code=422, detail="Некорректный JSON пакет подписи")
    try:
        result = verify_document(content, package, trusted_fingerprint, custom_public_pem)
        record_call("sign_verify_document", len(content), 32, result["verdict"])
        auth.log_activity(request.state.user, "verify_document", f"{file.filename}", str(result["verdict"]))
        return result
    except Exception as e:
        record_call("sign_verify_document", len(content), 0, "ERROR")
        raise HTTPException(status_code=422, detail=f"Ошибка проверки: {e}")


# ─────────────────────────────────────────────
#  One-Minute Demo & Interactive Test
# ─────────────────────────────────────────────

@app.post("/api/demo/one_minute")
async def api_demo_one_minute():
    """
    «Показать за 1 минуту»:
    1. Генерирует пару Ed25519
    2. Подписывает пример-документ
    3. Проверяет подлинность -> «Документ настоящий и не менялся» (зелёный)
    4. Меняет один символ в тексте и снова проверяет -> «Документ изменён» (красный)
    Возвращает реальные значения каждого шага.
    """
    keys = generate_keypair("Ed25519")
    text_orig = "CLOUD SYSTEM — пример защищённого документа."
    bytes_orig = text_orig.encode("utf-8")
    
    # Подписание
    sig_pkg = sign_document(bytes_orig, "example.txt", keys["private_pem"], "Ed25519")
    
    # Честная проверка оригинала
    res_orig = verify_document(bytes_orig, sig_pkg, keys["fingerprint"])
    
    # Изменение 1 символа
    text_tampered = text_orig.replace(".", "!")
    bytes_tampered = text_tampered.encode("utf-8")
    res_tampered = verify_document(bytes_tampered, sig_pkg, keys["fingerprint"])
    
    record_call("demo_one_minute", len(bytes_orig), 256, "OK")
    return {
        "original_text": text_orig,
        "tampered_text": text_tampered,
        "algorithm": "Ed25519",
        "fingerprint": keys["fingerprint"],
        "signature_b64": sig_pkg["signature_b64"],
        "step_orig": res_orig,
        "step_tampered": res_tampered,
    }


@app.post("/api/demo/interactive")
async def api_demo_interactive(text: str = Form(...)):
    """
    Тест «Сделай сам» для преподавателя:
    Принимает любой текст и динамически выполняет:
    1. SHA-256
    2. Fernet: генерация ключа, двойное шифрование (разные токены!), расшифровка
    3. Цифровая подпись Ed25519: генерация ключей, подписание, проверка (УСПЕХ)
    4. Модификация текста (1 байт) и проверка подписи (ПРОВАЛ)
    Все ключи и токены случайны при каждом запуске!
    """
    if not text.strip():
        text = "CLOUD SYSTEM"
    
    data = text.encode("utf-8")
    
    # 1. SHA-256
    h = sha256_hex(data)
    
    # 2. Fernet
    f_key = fernet_generate_key()
    f_enc = fernet_encrypt(text, f_key)
    f_dec = fernet_decrypt(f_enc["token_1"], f_key)
    
    # 3. Ed25519
    keys = generate_keypair("Ed25519")
    pkg = sign_document(data, "teacher_test.txt", keys["private_pem"], "Ed25519")
    v_authentic = verify_document(data, pkg, keys["fingerprint"])
    
    # 4. Tamper 1 char
    tampered_data = bytearray(data)
    if len(tampered_data) > 0:
        tampered_data[-1] ^= 1
    else:
        tampered_data = bytearray(b"!")
    v_tampered = verify_document(bytes(tampered_data), pkg, keys["fingerprint"])
    
    record_call("demo_interactive_teacher", len(data), 512, "OK")
    return {
        "input_text": text,
        "sha256": h,
        "fernet_key": f_key,
        "token_1": f_enc["token_1"],
        "token_2": f_enc["token_2"],
        "tokens_equal": f_enc["tokens_equal"],
        "fernet_decrypted": f_dec.get("decrypted"),
        "fingerprint": keys["fingerprint"],
        "signature_b64": pkg["signature_b64"],
        "verdict_authentic": v_authentic,
        "verdict_tampered": v_tampered,
    }


# ─────────────────────────────────────────────
#  Self-test suite (Запуск самотеста на сайте)
# ─────────────────────────────────────────────

@app.post("/api/selftest")
async def api_selftest():
    """
    Выполняет все требуемые самотесты и возвращает таблицу:
    [ { test, expected, received, passed } ]
    """
    results = []

    # 1. Fernet round-trip
    k = fernet_generate_key()
    msg = "CLOUD SYSTEM"
    enc = fernet_encrypt(msg, k)
    dec = fernet_decrypt(enc["token_1"], k)
    results.append({
        "test": "Fernet: раунд-трип шифрования/расшифровки",
        "expected": msg,
        "received": dec.get("decrypted"),
        "passed": dec.get("decrypted") == msg,
    })

    # 2. Fernet: token_1 != token_2
    results.append({
        "test": "Fernet: два шифртекста одного текста разные (IV + timestamp)",
        "expected": "False (токены не равны)",
        "received": f"{enc['tokens_equal']} (token_1 != token_2)",
        "passed": enc["tokens_equal"] is False,
    })

    # 3. Fernet: неверный ключ -> InvalidToken
    k_wrong = fernet_generate_key()
    dec_wrong = fernet_decrypt(enc["token_1"], k_wrong)
    results.append({
        "test": "Fernet: расшифровка неверным ключом",
        "expected": "InvalidToken (ошибка)",
        "received": dec_wrong.get("error", "OK"),
        "passed": "InvalidToken" in dec_wrong.get("error", ""),
    })

    # 4. Fernet: изменённый токен -> InvalidToken
    t_tampered = fernet_tamper_token(enc["token_1"])
    dec_tamper = fernet_decrypt(t_tampered, k)
    results.append({
        "test": "Fernet: изменение 1 байта шифртекста",
        "expected": "InvalidToken (HMAC не совпал)",
        "received": dec_tamper.get("error", "OK"),
        "passed": "InvalidToken" in dec_tamper.get("error", ""),
    })

    # 5. SHA-256: Пустая строка
    empty_h = sha256_hex(b"")
    empty_exp = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    results.append({
        "test": "SHA-256: пустая строка (RFC эталон)",
        "expected": empty_exp[:20] + "...",
        "received": empty_h[:20] + "...",
        "passed": empty_h == empty_exp,
    })

    # 6. SHA-256: Вариант 6 (CLOUD SYSTEM)
    cs_h = sha256_hex(b"CLOUD SYSTEM")
    cs_exp = "777ab4ccfb8bc75d17889f5d95d52384e3f6ce1dda7edacc7ebc141a6255d4f4"
    results.append({
        "test": "SHA-256: Вариант 6 «CLOUD SYSTEM»",
        "expected": cs_exp[:20] + "...",
        "received": cs_h[:20] + "...",
        "passed": cs_h == cs_exp,
    })

    # 7. HMAC RFC 4231 case 1
    rfc_key = (b"\x0b" * 20).decode("latin-1")
    rfc_data = b"Hi There"
    rfc_expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    rfc_actual = hmac_compute(rfc_data, rfc_key)
    results.append({
        "test": "HMAC-SHA256: RFC 4231 Case 1",
        "expected": rfc_expected[:20] + "...",
        "received": rfc_actual[:20] + "...",
        "passed": rfc_actual == rfc_expected,
    })

    # 8. Ed25519: sign & verify
    ed_keys = generate_keypair("Ed25519")
    ed_doc = b"CLOUD SYSTEM test"
    ed_pkg = sign_document(ed_doc, "test.txt", ed_keys["private_pem"], "Ed25519")
    ed_ver = verify_document(ed_doc, ed_pkg, ed_keys["fingerprint"])
    results.append({
        "test": "Цифровая подпись Ed25519: подписание и проверка",
        "expected": "AUTHENTIC (Документ настоящий)",
        "received": ed_ver["verdict"],
        "passed": ed_ver["verdict"] == "AUTHENTIC",
    })

    # 9. Ed25519: детерминированность vs RSA-PSS вероятностность
    ed_pkg2 = sign_document(ed_doc, "test.txt", ed_keys["private_pem"], "Ed25519")
    rsa_keys = generate_keypair("RSA-PSS")
    rsa_pkg1 = sign_document(ed_doc, "test.txt", rsa_keys["private_pem"], "RSA-PSS")
    rsa_pkg2 = sign_document(ed_doc, "test.txt", rsa_keys["private_pem"], "RSA-PSS")
    is_ed_det = (ed_pkg["signature_b64"] == ed_pkg2["signature_b64"])
    is_rsa_prob = (rsa_pkg1["signature_b64"] != rsa_pkg2["signature_b64"])
    results.append({
        "test": "Свойства подписей: Ed25519 детерминирован, RSA-PSS с солью",
        "expected": "Ed25519: одинаковы | RSA-PSS: разные",
        "received": f"Ed25519={is_ed_det} | RSA-PSS={is_rsa_prob}",
        "passed": is_ed_det and is_rsa_prob,
    })

    record_call("self_test_suite", 0, len(results), "ALL_PASS" if all(r["passed"] for r in results) else "FAIL")
    return {"results": results, "all_passed": all(r["passed"] for r in results)}


# ─────────────────────────────────────────────
#  Individual variant (Report tab)
# ─────────────────────────────────────────────

VARIANT_TEXTS = {
    0: "DATA SECURITY",
    1: "DATA SECURITY",
    2: "SMART EDUCATION",
    3: "SMART EDUCATION",
    4: "NETWORK PROTECTION",
    5: "NETWORK PROTECTION",
    6: "CLOUD SYSTEM",
    7: "CLOUD SYSTEM",
    8: "ARTIFICIAL INTELLIGENCE",
    9: "ARTIFICIAL INTELLIGENCE",
}


@app.post("/api/report/run")
async def api_report_run(request: Request, digit: int = Form(6)):
    """Выполняет все 5 экспериментов индивидуального варианта."""
    if not (0 <= digit <= 9):
        raise HTTPException(status_code=422, detail="Цифра должна быть от 0 до 9")

    text1 = VARIANT_TEXTS[digit]
    text2 = text1 + "!"

    # 1. SHA-256 двух текстов
    h1 = sha256_hex(text1.encode("utf-8"))
    h2 = sha256_hex(text2.encode("utf-8"))
    diff = compare_hashes(h1, h2)

    # 2. Fernet — генерация ключа, шифрование дважды
    fernet_key = fernet_generate_key()
    enc_result = fernet_encrypt(text1, fernet_key)
    token1 = enc_result["token_1"]

    # 3. Расшифровка правильным ключом
    dec_result = fernet_decrypt(token1, fernet_key)

    # 4. Неверный ключ
    wrong_key = fernet_generate_key()
    wrong_result = fernet_decrypt(token1, wrong_key)

    # 5. Изменённый токен
    try:
        tampered_token = fernet_tamper_token(token1)
        tamper_result = fernet_decrypt(tampered_token, fernet_key)
    except Exception:
        tamper_result = {"success": False, "error": "InvalidToken"}

    # Сравнение с Цезарем и Вижинером
    caesar_enc = caesar_cipher(text1, 3, True)
    vigenere_enc = vigenere_cipher(text1, "KEY", True)

    record_call(f"report_run_variant_{digit}", len(text1), 512, "OK")
    auth.log_activity(request.state.user, "report_run", f"Вариант {digit}: {text1}")

    return {
        "variant": digit,
        "text1": text1,
        "text2": text2,
        "hash1": h1,
        "hash2": h2,
        "diff_hex_chars": diff["diff_hex_chars"],
        "diff_pct_hex": diff["pct_hex"],
        "diff_bits": diff["diff_bits"],
        "diff_pct_bits": diff["pct_bits"],
        "fernet_key": fernet_key,
        "token1": token1,
        "token2": enc_result["token_2"],
        "tokens_equal": enc_result["tokens_equal"],
        "decrypted": dec_result.get("decrypted", ""),
        "decrypted_match": dec_result.get("decrypted", "") == text1,
        "wrong_key_result": "InvalidToken" if not wrong_result["success"] else wrong_result.get("decrypted"),
        "tamper_result": "InvalidToken" if not tamper_result["success"] else tamper_result.get("decrypted"),
        "caesar_enc": caesar_enc,
        "caesar_dec": caesar_cipher(caesar_enc, 3, False),
        "vigenere_enc": vigenere_enc,
        "vigenere_dec": vigenere_cipher(vigenere_enc, "KEY", False),
    }


if __name__ == "__main__":
    import io
    if hasattr(sys.stdout, 'buffer'):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    print("=" * 60)
    print("  Laboratoriya tsifrovoy podpisi -- InfAI-24-1")
    print("  Avtor: Adilet Erlanuly, variant 6 (CLOUD SYSTEM)")
    print("=" * 60)
    print("  Zapusk: http://127.0.0.1:8000")
    print("  API docs: http://127.0.0.1:8000/docs")
    print("=" * 60)
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
