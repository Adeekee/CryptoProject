"""
module3.py — нововведения третьего модуля.

1. Реестр документов: сервер подписывает отпечаток документа своим ключом Ed25519
   и выдаёт сертификат с QR-кодом. Любой человек по QR открывает /v/<номер>
   и проверяет подпись и сам файл — без входа на сайт.
2. Неизменяемый журнал: админ-панель проверяет хэш-цепочку (ledger.py)
   и показывает, что будет, если злоумышленник изменит или удалит запись.
3. Обмен ключами X25519 (ECDH): две стороны получают общий секрет,
   передавая друг другу только открытые ключи.

Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
"""
import base64
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

import auth
import database as db
import ledger
import security as sec

router = APIRouter()

ID_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"   # без 0/O и 1/I — номер удобно диктовать
HEX64 = re.compile(r"^[0-9a-f]{64}$")


# ═════════════════════════════════════════════
#  Ключ подписи сервера (Ed25519)
# ═════════════════════════════════════════════

def registry_key() -> Ed25519PrivateKey:
    """Ключ выводится из ключа сервера, поэтому одинаков после перезапусков и на хостинге."""
    seed = hashlib.sha256(b"registry-ed25519|" + auth.server_key()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def registry_public_hex() -> str:
    raw = registry_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw.hex()


def key_fingerprint(pub_hex: str) -> str:
    """Короткий отпечаток ключа для глаз: первые 16 символов SHA-256, группами по 4."""
    fp = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16].upper()
    return " ".join(fp[i:i + 4] for i in range(0, 16, 4))


def canonical(payload: Dict[str, Any]) -> bytes:
    """Подписывается всегда одна и та же байтовая строка: ключи по алфавиту, без пробелов."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def new_doc_id() -> str:
    while True:
        i = "".join(secrets.choice(ID_ALPHABET) for _ in range(8))
        if not db.query_one("SELECT id FROM registry_docs WHERE id=?", (i,)):
            return i


def verify_doc(row: Dict[str, Any]) -> bool:
    try:
        registry_key().public_key().verify(base64.b64decode(row["signature"]), row["payload"].encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def doc_public(row: Dict[str, Any], request: Request) -> Dict[str, Any]:
    url = f"{auth.base_url(request)}/v/{row['id']}"
    pub = registry_public_hex()
    return {
        "id": row["id"], "title": row["title"], "file_name": row["file_name"], "sha256": row["sha256"],
        "signer": row["signer"], "issued_at": row["issued_at"], "payload": row["payload"],
        "signature": row["signature"], "public_key": pub, "fingerprint": key_fingerprint(pub),
        "valid": verify_doc(row), "revoked": bool(row["revoked_at"]), "revoked_at": row["revoked_at"],
        "revoke_reason": row["revoke_reason"], "url": url, "qr_svg": sec.qr_svg(url),
    }


# ═════════════════════════════════════════════
#  Реестр документов
# ═════════════════════════════════════════════

class RegistryIn(BaseModel):
    title: str
    sha256: str
    file_name: Optional[str] = None


@router.post("/api/registry")
def api_registry_sign(body: RegistryIn, request: Request):
    """Подписать отпечаток документа. Сам файл остаётся у пользователя: браузер считает SHA-256 сам."""
    u = auth.require_user(request)
    auth.rate_limit(request, "registry", 30, 3600)
    title = body.title.strip()[:120]
    digest = body.sha256.strip().lower()
    if not title:
        raise HTTPException(422, "err_reg_title")
    if not HEX64.match(digest):
        raise HTTPException(422, "err_reg_hash")
    doc_id = new_doc_id()
    issued = datetime.now(timezone.utc).replace(microsecond=0)
    signer = (u.get("full_name") or u["username"]).strip()
    payload = {
        "v": 1, "id": doc_id, "title": title, "file": (body.file_name or "")[:160], "sha256": digest,
        "signer": signer, "issued": issued.isoformat().replace("+00:00", "Z"), "issuer": "CryptoLab",
    }
    raw = canonical(payload)
    signature = base64.b64encode(registry_key().sign(raw)).decode()
    db.execute(
        "INSERT INTO registry_docs(id, user_id, title, file_name, sha256, signer, issued_at, payload, signature) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (doc_id, u["id"], title, payload["file"] or None, digest, signer, issued.timestamp(), raw.decode("utf-8"), signature),
    )
    auth.log_activity(u, "Реестр: подписан документ", f"{doc_id} · {title}")
    auth.log_event(u["id"], "registry_signed", request, f"{doc_id} · sha256 {digest[:16]}…")
    return doc_public(db.query_one("SELECT * FROM registry_docs WHERE id=?", (doc_id,)), request)


@router.get("/api/registry/mine")
def api_registry_mine(request: Request):
    u = auth.require_user(request)
    rows = db.query("SELECT * FROM registry_docs WHERE user_id=? ORDER BY issued_at DESC LIMIT 50", (u["id"],))
    pub = registry_public_hex()
    return {"docs": [doc_public(r, request) for r in rows], "public_key": pub, "fingerprint": key_fingerprint(pub)}


class RevokeIn(BaseModel):
    reason: str = ""


@router.post("/api/registry/{doc_id}/revoke")
def api_registry_revoke(doc_id: str, body: RevokeIn, request: Request):
    """Отзыв: подпись остаётся математически верной, но реестр сообщает, что документ недействителен."""
    u = auth.require_user(request)
    row = db.query_one("SELECT * FROM registry_docs WHERE id=?", (doc_id.upper(),))
    if not row:
        raise HTTPException(404, "err_not_found")
    if row["user_id"] != u["id"] and u["role"] not in auth.ADMIN_ROLES:
        raise HTTPException(403, "err_forbidden")
    if not row["revoked_at"]:
        db.execute("UPDATE registry_docs SET revoked_at=?, revoke_reason=? WHERE id=?",
                   (db.now(), body.reason.strip()[:200], row["id"]))
        auth.log_event(u["id"], "registry_revoked", request, f"{row['id']} · {body.reason.strip()[:100]}")
    return doc_public(db.query_one("SELECT * FROM registry_docs WHERE id=?", (row["id"],)), request)


@router.get("/api/registry/public/{doc_id}")
def api_registry_public(doc_id: str, request: Request):
    """Публичная проверка по номеру из QR-кода (без входа)."""
    auth.rate_limit(request, "registry_public", 120, 600)
    row = db.query_one("SELECT * FROM registry_docs WHERE id=?", (doc_id.strip().upper()[:16],))
    if not row:
        raise HTTPException(404, "err_reg_not_found")
    return doc_public(row, request)


# ═════════════════════════════════════════════
#  Неизменяемый журнал (админ-панель)
# ═════════════════════════════════════════════

def _chain_rows(limit: int):
    rows = db.query("SELECT c.*, u.username FROM audit_chain c "
                    "LEFT JOIN users u ON c.actor = 'user:' || CAST(u.id AS TEXT) "
                    "ORDER BY c.id DESC LIMIT ?", (limit,))
    return list(reversed(rows))


@router.get("/api/admin/chain")
def api_chain(request: Request):
    auth.require_admin(request)
    result = ledger.verify(auth.chain_key())
    return {"verify": result, "records": _chain_rows(8)}


class SimulateIn(BaseModel):
    id: int
    detail: Optional[str] = None
    delete: bool = False


@router.post("/api/admin/chain/simulate")
def api_chain_simulate(body: SimulateIn, request: Request):
    """«Что если злоумышленник изменит запись?» — проверка с подменой в памяти. База не меняется."""
    auth.require_admin(request)
    if not db.query_one("SELECT id FROM audit_chain WHERE id=?", (body.id,)):
        raise HTTPException(404, "err_not_found")
    override = {"id": body.id, "delete": True} if body.delete else {"id": body.id, "detail": body.detail or ""}
    return {"verify": ledger.verify(auth.chain_key(), override), "real": ledger.verify(auth.chain_key())}


# ═════════════════════════════════════════════
#  Обмен ключами X25519 (ECDH)
# ═════════════════════════════════════════════

def _raw_pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _raw_priv(priv: X25519PrivateKey) -> bytes:
    return priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def _aes_key(shared: bytes) -> bytes:
    """Из общего секрета получаем ключ AES-256 через HKDF-SHA256."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"CryptoLab ECDH demo").derive(shared)


class EcdhIn(BaseModel):
    message: str = ""


@router.post("/api/ecdh/demo")
def api_ecdh(body: EcdhIn, request: Request):
    u = auth.require_user(request)
    message = (body.message or "Встречаемся в 15:00 у библиотеки").strip()[:500]
    alice, bob, eve = X25519PrivateKey.generate(), X25519PrivateKey.generate(), X25519PrivateKey.generate()
    a_pub, b_pub = _raw_pub(alice), _raw_pub(bob)
    s_alice = alice.exchange(bob.public_key())          # Алиса: свой приватный × открытый Боба
    s_bob = bob.exchange(alice.public_key())            # Боб: свой приватный × открытый Алисы
    k_alice, k_bob = _aes_key(s_alice), _aes_key(s_bob)
    nonce = os.urandom(12)
    ct = AESGCM(k_alice).encrypt(nonce, message.encode("utf-8"), None)
    plain = AESGCM(k_bob).decrypt(nonce, ct, None).decode("utf-8")
    # Ева перехватила оба открытых ключа, но у неё нет ни одного приватного
    s_eve = eve.exchange(alice.public_key())
    try:
        AESGCM(_aes_key(s_eve)).decrypt(nonce, ct, None)
        eve_ok = True
    except InvalidTag:
        eve_ok = False
    auth.log_activity(u, "ECDH: обмен ключами X25519", f"секрет {s_alice.hex()[:12]}…")
    return {
        "alice": {"private": _raw_priv(alice).hex(), "public": a_pub.hex(), "shared": s_alice.hex(), "aes_key": k_alice.hex()},
        "bob": {"private": _raw_priv(bob).hex(), "public": b_pub.hex(), "shared": s_bob.hex(), "aes_key": k_bob.hex()},
        "eve": {"guess": s_eve.hex(), "decrypt_ok": eve_ok},
        "equal": s_alice == s_bob,
        "message": message, "nonce": nonce.hex(), "ciphertext": ct.hex(), "decrypted": plain,
    }
