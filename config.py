"""
config.py — все настройки сайта из переменных окружения (или файла .env).
Автор: Әділет Ерланұлы, InfAI-24-1.

На ноутбуке ничего настраивать не нужно: работает SQLite и учебный почтовый ящик.
На хостинге задайте переменные из файла .env.example (раздел «Хостинг»).
"""

from __future__ import annotations

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_env_file() -> None:
    """Простой разбор файла .env (если он есть). Переменные окружения хостинга важнее файла."""
    path = os.path.join(BASE_DIR, ".env")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_env_file()


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def flag(name: str, default: bool = False) -> bool:
    v = env(name)
    return default if not v else v.lower() in ("1", "true", "yes", "on")


def is_production() -> bool:
    """Боевой режим: APP_ENV=production. Включает защищённые cookie, HSTS, лимиты по IP, отключает демо-почту."""
    return env("APP_ENV").lower() in ("production", "prod")


def owner_email() -> str:
    """E-mail владельца сайта. Только он получает права владельца — после подтверждения почты."""
    return env("OWNER_EMAIL").lower()


def public_url() -> str:
    """Адрес сайта для ссылок в письмах, например https://cryptolab.onrender.com"""
    return env("PUBLIC_URL").rstrip("/")


def mail_provider() -> str:
    """brevo | resend | smtp | demo. По умолчанию выбирается по заданным ключам."""
    p = env("MAIL_PROVIDER").lower()
    if p:
        return p
    if env("BREVO_API_KEY"):
        return "brevo"
    if env("RESEND_API_KEY"):
        return "resend"
    if env("SMTP_HOST") and env("SMTP_USER"):
        return "smtp"
    return "demo"


def mail_enabled() -> bool:
    """Письма реально уходят (или в учебный ящик на ноутбуке). False — хостинг без почтового сервиса."""
    return mail_provider() != "demo" or not is_production()


def owner_setup_code() -> str:
    """Одноразовый код владельца (переменная OWNER_SETUP_CODE): нужен, когда почта на хостинге не настроена."""
    return env("OWNER_SETUP_CODE")


def demo_mail_enabled() -> bool:
    """Учебный почтовый ящик /mailbox. В боевом режиме выключен всегда: иначе любой прочитал бы чужие коды."""
    return mail_provider() == "demo" and not is_production()


def mail_from() -> str:
    return env("MAIL_FROM") or env("SMTP_FROM") or env("SMTP_USER")


def mail_from_name() -> str:
    return env("MAIL_FROM_NAME", "CryptoLab")


def rate_limits_enabled() -> bool:
    return flag("RATE_LIMITS", default=is_production())
