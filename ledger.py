"""
ledger.py — журнал безопасности в виде хэш-цепочки (как в блокчейне).

Каждая запись хранит отпечаток предыдущей:
    hash_n = HMAC-SHA256(ключ_сервера, hash_{n-1} | время | кто | событие | IP | подробности)

Если изменить или удалить любую запись, её отпечаток перестанет совпадать,
а вместе с ним «порвётся» вся цепочка после неё. HMAC (а не простой SHA-256)
нужен, чтобы человек с доступом к базе не смог пересчитать цепочку заново:
для этого нужен секретный ключ сервера.

Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
"""
import hashlib
import hmac
import threading
import time
from typing import Any, Dict, List, Optional

import database as db

GENESIS = "0" * 64          # «нулевой блок»: предыдущий хэш для самой первой записи
_lock = threading.Lock()    # записи добавляются строго по одной, чтобы цепочка не разветвилась


def record_hash(key: bytes, prev_hash: str, ts: str, actor: str, event: str, ip: str, detail: str) -> str:
    msg = "\x1f".join([prev_hash, ts, actor or "", event, ip or "", detail or ""]).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def append(key: bytes, actor: str, event: str, ip: Optional[str] = None, detail: str = "") -> str:
    """Добавляет запись в конец цепочки и возвращает её хэш."""
    ts = f"{time.time():.6f}"
    with _lock:
        last = db.query_one("SELECT hash FROM audit_chain ORDER BY id DESC LIMIT 1")
        prev = last["hash"] if last else GENESIS
        h = record_hash(key, prev, ts, actor, event, ip or "", detail)
        db.execute("INSERT INTO audit_chain(ts, actor, event, ip, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                   (ts, actor, event, ip or "", detail, prev, h))
    return h


def verify(key: bytes, override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Проходит всю цепочку и пересчитывает каждый хэш.
    override — «что если»: {"id": N, "detail": "…"} подменяет текст записи N,
    {"id": N, "delete": True} убирает её. В базе при этом ничего не меняется.
    """
    rows: List[Dict[str, Any]] = db.query("SELECT * FROM audit_chain ORDER BY id")
    if override:
        oid = int(override.get("id", 0))
        if override.get("delete"):
            rows = [r for r in rows if r["id"] != oid]
        else:
            rows = [dict(r, detail=override.get("detail", r["detail"])) if r["id"] == oid else r for r in rows]
    prev = GENESIS
    broken_at, reason = None, ""
    for r in rows:
        if r["prev_hash"] != prev:
            broken_at, reason = r["id"], "link"        # ссылка на предыдущую запись не совпала (запись удалена)
            break
        if not hmac.compare_digest(record_hash(key, prev, r["ts"], r["actor"], r["event"], r["ip"], r["detail"]), r["hash"]):
            broken_at, reason = r["id"], "hash"        # содержимое записи изменено
            break
        prev = r["hash"]
    after = sum(1 for r in rows if broken_at is not None and r["id"] >= broken_at)
    return {"ok": broken_at is None, "count": len(rows), "broken_at": broken_at, "reason": reason,
            "affected": after, "head": rows[-1]["hash"] if rows else GENESIS}
