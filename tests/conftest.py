"""
Общие настройки тестов.
По умолчанию тесты идут на SQLite во временной папке.
Чтобы прогнать их на PostgreSQL (как на хостинге), задайте TEST_DATABASE_URL —
перед каждым тестом схема public в этой базе очищается.
"""
import os

import pytest

import database as db


@pytest.fixture(autouse=True)
def _database(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        monkeypatch.setenv("DATABASE_URL", url)
        with db._get_pool().connection() as raw:
            raw.execute("DROP SCHEMA public CASCADE")
            raw.execute("CREATE SCHEMA public")
    else:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    db._initialized_for = None
    yield
