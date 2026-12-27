"""
database.py — база данных: SQLite на ноутбуке (файл data/lab.db) или PostgreSQL в облаке.
Автор: Әділет Ерланұлы, InfAI-24-1.

Если задана переменная окружения DATABASE_URL (postgres://…, например бесплатная база Neon),
используется PostgreSQL. Иначе — SQLite, установка сервера БД не нужна.
Весь остальной код пишет запросы в стиле SQLite (параметры «?»), а этот модуль
переводит их для PostgreSQL.

В базе НИКОГДА не хранятся: пароли, токены сессий, ссылки сброса в открытом виде,
приватные ключи в открытом виде, TOTP-секреты в открытом виде.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def data_dir() -> str:
    return os.environ.get("LAB_DATA_DIR") or os.path.join(BASE_DIR, "data")


def db_path() -> str:
    return os.path.join(data_dir(), "lab.db")


def database_url() -> str:
    return os.environ.get("DATABASE_URL", "").strip()


def is_postgres() -> bool:
    return database_url().startswith(("postgres://", "postgresql://"))


def backend_name() -> str:
    return "PostgreSQL" if is_postgres() else "SQLite"


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email            TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name        TEXT NOT NULL DEFAULT '',
    password_hash    TEXT NOT NULL,              -- scrypt$N$r$p$соль$хэш
    role             TEXT NOT NULL DEFAULT 'student',
    email_verified   INTEGER NOT NULL DEFAULT 0,
    totp_secret_enc  TEXT,                       -- TOTP-секрет, зашифрованный ключом сервера
    totp_enabled     INTEGER NOT NULL DEFAULT 0,
    totp_last_counter INTEGER NOT NULL DEFAULT -1,
    vault_kek_salt   TEXT NOT NULL,              -- соль для KEK = scrypt(пароль)
    vault_wrapped_dek TEXT NOT NULL,             -- DEK, зашифрованный KEK (Fernet)
    failed_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until     REAL NOT NULL DEFAULT 0,
    created_at       REAL NOT NULL,
    last_login_at    REAL,
    password_changed_at REAL
);

CREATE TABLE IF NOT EXISTS sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,          -- SHA-256 от cookie, сам токен не хранится
    created_at    REAL NOT NULL,
    last_seen_at  REAL NOT NULL,
    expires_at    REAL NOT NULL,
    ip            TEXT,
    user_agent    TEXT
);

CREATE TABLE IF NOT EXISTS email_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL,                   -- 'reset' | 'verify'
    token_hash  TEXT NOT NULL UNIQUE,            -- SHA-256 токена из ссылки
    code_hash   TEXT,                            -- HMAC 6-значного кода из письма
    attempts    INTEGER NOT NULL DEFAULT 0,      -- неверные попытки ввода кода
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    used_at     REAL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,                    -- HMAC-SHA256(перец сервера, код)
    used_at    REAL
);

CREATE TABLE IF NOT EXISTS vault_keys (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    algorithm      TEXT NOT NULL,
    public_pem     TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,
    private_enc    TEXT NOT NULL,                -- приватный PEM, зашифрованный DEK (Fernet)
    created_at     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER REFERENCES users(id) ON DELETE CASCADE,
    ts        REAL NOT NULL,
    event     TEXT NOT NULL,
    ip        TEXT,
    detail    TEXT
);

CREATE TABLE IF NOT EXISTS activity (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ts         REAL NOT NULL,
    operation  TEXT NOT NULL,
    detail     TEXT,
    status     TEXT
);

CREATE TABLE IF NOT EXISTS outbox (                -- демо-почта (если SMTP не настроен)
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    to_email   TEXT NOT NULL,
    subject    TEXT NOT NULL,
    body       TEXT NOT NULL,
    link       TEXT
);

CREATE TABLE IF NOT EXISTS ctf_solves (              -- криптоквест: решённые задания
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    challenge_id  TEXT NOT NULL,
    points        INTEGER NOT NULL,
    ts            REAL NOT NULL,
    UNIQUE(user_id, challenge_id)
);

CREATE TABLE IF NOT EXISTS ctf_attempts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    challenge_id  TEXT NOT NULL,
    ts            REAL NOT NULL,
    correct       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ctf_hints (
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    challenge_id  TEXT NOT NULL,
    ts            REAL NOT NULL,
    PRIMARY KEY(user_id, challenge_id)
);

CREATE TABLE IF NOT EXISTS quiz_attempts (            -- тест: попытки и оценки
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    question_ids  TEXT NOT NULL,                       -- JSON со списком вопросов
    option_orders TEXT,                                -- JSON: перестановка вариантов ответа для каждой попытки
    started_at    REAL NOT NULL,
    deadline      REAL NOT NULL,
    finished_at   REAL,
    answers       TEXT,
    score         INTEGER,
    total         INTEGER,
    percent       REAL,
    grade         TEXT,
    late          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS notes (                     -- самоуничтожающиеся записки
    id            TEXT PRIMARY KEY,                    -- 128-битный случайный идентификатор
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext    TEXT,                                -- AES-256-GCM; ключа на сервере НЕТ
    iv            TEXT,
    salt          TEXT,                                -- если есть дополнительный пароль
    has_password  INTEGER NOT NULL DEFAULT 0,
    label         TEXT,
    created_at    REAL NOT NULL,
    expires_at    REAL NOT NULL,
    read_at       REAL,
    reader_ip     TEXT
);

CREATE TABLE IF NOT EXISTS registry_docs (              -- реестр документов, подписанных ключом сервера
    id            TEXT PRIMARY KEY,                    -- короткий номер для QR-ссылки /v/<id>
    user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    title         TEXT NOT NULL,
    file_name     TEXT,
    sha256        TEXT NOT NULL,                       -- отпечаток файла (сам файл на сервер не отправляется)
    signer        TEXT NOT NULL,
    issued_at     REAL NOT NULL,
    payload       TEXT NOT NULL,                       -- канонический JSON, который подписан
    signature     TEXT NOT NULL,                       -- Ed25519, base64
    revoked_at    REAL,
    revoke_reason TEXT
);

CREATE TABLE IF NOT EXISTS audit_chain (                -- журнал безопасности в виде хэш-цепочки
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,                          -- время строкой: хэш считается от точного текста
    actor      TEXT,
    event      TEXT NOT NULL,
    ip         TEXT,
    detail     TEXT,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_events_user ON security_events(user_id, ts);
CREATE INDEX IF NOT EXISTS idx_activity_user ON activity(user_id, ts);
CREATE INDEX IF NOT EXISTS idx_registry_user ON registry_docs(user_id, issued_at);
"""

# Регистронезависимый логин: «Adilet» и «adilet» — один пользователь (работает в обеих СУБД)
EXTRA_SQL = """
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_username_lower ON users(lower(username));
CREATE INDEX IF NOT EXISTS idx_email_tokens_user ON email_tokens(user_id, purpose);
"""

# Новые столбцы для баз, созданных старыми версиями программы: (таблица, столбец, тип)
MIGRATIONS = [
    ("email_tokens", "code_hash", "TEXT"),
    ("email_tokens", "attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("quiz_attempts", "option_orders", "TEXT"),
]


def _pg_schema(sql: str) -> str:
    sql = re.sub(r"--[^\n]*", "", sql)   # комментарии могут содержать «;» — убираем их до разбиения
    return (sql.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
               .replace(" REAL", " DOUBLE PRECISION").replace("COLLATE NOCASE", ""))


def _pg_sql(sql: str) -> str:
    out = sql.replace("%", "%%").replace("?", "%s")
    if "INSERT OR IGNORE" in out:
        out = out.replace("INSERT OR IGNORE", "INSERT") + " ON CONFLICT DO NOTHING"
    return out


class _Cursor:
    def __init__(self, cur):
        self._cur = cur

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    @property
    def lastrowid(self):
        return getattr(self._cur, "lastrowid", None)

    def fetchone(self):
        r = self._cur.fetchone()
        return dict(r) if r is not None else None

    def fetchall(self):
        return [dict(r) for r in self._cur.fetchall()]


class _Conn:
    """Одинаковый интерфейс для sqlite3 и psycopg: execute(sql с «?», params) → курсор со словарями."""

    def __init__(self, raw, pg: bool):
        self.raw, self.pg = raw, pg

    def execute(self, sql: str, params: tuple = ()):
        if self.pg:
            return _Cursor(self.raw.execute(_pg_sql(sql), params))
        return _Cursor(self.raw.execute(sql, params))


_initialized_for: Optional[str] = None
_pool = None
_pool_lock = threading.Lock()


def _get_pool():
    global _pool
    with _pool_lock:
        if _pool is None:
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
            _pool = ConnectionPool(database_url(), min_size=1, max_size=int(os.environ.get("DB_POOL_SIZE", "5")),
                                   kwargs={"row_factory": dict_row, "autocommit": False}, open=True, timeout=20,
                                   # Neon усыпляет бесплатную базу: перед выдачей проверяем соединение,
                                   # а простаивающие закрываем через 5 минут
                                   check=ConnectionPool.check_connection, max_idle=300)
        return _pool


def _columns(conn: "_Conn", table: str) -> set:
    if conn.pg:
        rows = conn.execute("SELECT column_name AS name FROM information_schema.columns WHERE table_name = ?", (table,)).fetchall()
    else:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {r["name"] for r in rows}


def init_db() -> None:
    global _initialized_for
    key = database_url() if is_postgres() else db_path()
    if is_postgres():
        with _get_pool().connection() as raw:
            conn = _Conn(raw, True)
            for stmt in (_pg_schema(SCHEMA) + EXTRA_SQL).split(";"):
                if stmt.strip():
                    conn.execute(stmt)
            for table, col, ddl in MIGRATIONS:
                if col not in _columns(conn, table):
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
            raw.commit()
    else:
        os.makedirs(os.path.dirname(db_path()), exist_ok=True)
        raw = sqlite3.connect(db_path())
        raw.row_factory = sqlite3.Row
        try:
            raw.executescript(SCHEMA)
            conn = _Conn(raw, False)
            for table, col, ddl in MIGRATIONS:
                if col not in _columns(conn, table):
                    raw.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
            raw.executescript(EXTRA_SQL)
            raw.commit()
        finally:
            raw.close()
    _initialized_for = key


@contextmanager
def connect() -> Iterator[_Conn]:
    """Одна транзакция: всё внутри with либо сохраняется целиком, либо откатывается."""
    key = database_url() if is_postgres() else db_path()
    if _initialized_for != key:
        init_db()
    if is_postgres():
        with _get_pool().connection() as raw:   # пул сам делает commit/rollback
            yield _Conn(raw, True)
        return
    raw = sqlite3.connect(db_path(), timeout=10)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA foreign_keys = ON")
    try:
        yield _Conn(raw, False)
        raw.commit()
    except Exception:
        raw.rollback()
        raise
    finally:
        raw.close()


def query(sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
    with connect() as c:
        return c.execute(sql, params).fetchall()


def query_one(sql: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
    with connect() as c:
        return c.execute(sql, params).fetchone()


_NO_ID_TABLES = {"ctf_hints"}
_INSERT_RE = re.compile(r"^\s*INSERT\s+(?:OR\s+IGNORE\s+)?INTO\s+(\w+)", re.I)


def execute(sql: str, params: tuple = ()) -> int:
    """Выполняет запрос. Для INSERT возвращает id новой строки (в PostgreSQL — через RETURNING id)."""
    with connect() as c:
        m = _INSERT_RE.match(sql)
        if c.pg and m and m.group(1) not in _NO_ID_TABLES and "OR IGNORE" not in sql.upper():
            row = c.execute(sql.rstrip().rstrip(";") + " RETURNING id", params).fetchone()
            return row["id"] if row else None
        cur = c.execute(sql, params)
        return cur.lastrowid if not c.pg else cur.rowcount


def now() -> float:
    return time.time()
