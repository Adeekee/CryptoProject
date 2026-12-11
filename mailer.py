"""
mailer.py — отправка писем: Brevo (HTTP API), Resend (HTTP API), SMTP или учебный ящик.
Автор: Әділет Ерланұлы, InfAI-24-1.

Почему HTTP API, а не SMTP: бесплатные хостинги (например Render с сентября 2025 года)
блокируют исходящие SMTP-порты 25, 465 и 587. HTTP-запрос на порт 443 проходит всегда.
Используется только стандартная библиотека Python (urllib, smtplib) — без лишних зависимостей.
"""

from __future__ import annotations

import html
import json
import smtplib
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Optional

import config


class MailError(Exception):
    pass


def _post_json(url: str, payload: dict, headers: dict) -> None:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            if r.status >= 300:
                raise MailError(f"HTTP {r.status}")
    except urllib.error.HTTPError as e:
        raise MailError(f"HTTP {e.code}: {e.read()[:300].decode('utf-8', 'replace')}") from e
    except urllib.error.URLError as e:
        raise MailError(str(e.reason)) from e


def render_html(title: str, intro: str, code: Optional[str] = None, link: Optional[str] = None,
                link_text: str = "Открыть", note: str = "") -> str:
    """Простое письмо, которое одинаково выглядит в Gmail, Mail.ru и Outlook (табличная вёрстка, встроенные стили)."""
    code_block = (f'<div style="font:600 32px/1 Consolas,Menlo,monospace;letter-spacing:10px;color:#14213d;'
                  f'background:#eef1f6;border-radius:10px;padding:18px 0;text-align:center;margin:20px 0">{html.escape(code)}</div>'
                  if code else "")
    btn = (f'<a href="{html.escape(link)}" style="display:inline-block;background:#2f5bea;color:#ffffff;text-decoration:none;'
           f'font-weight:600;padding:12px 22px;border-radius:8px;margin:8px 0 4px">{html.escape(link_text)}</a>' if link else "")
    return f"""<!DOCTYPE html><html><body style="margin:0;background:#f5f7fa;font-family:Segoe UI,Arial,sans-serif;color:#14213d">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" style="max-width:520px;background:#ffffff;border:1px solid #dde2ea;border-radius:14px">
<tr><td style="padding:22px 28px;border-bottom:1px solid #dde2ea;font-weight:700;font-size:16px">CryptoLab · Лаборатория цифровой подписи</td></tr>
<tr><td style="padding:24px 28px;font-size:15px;line-height:1.55">
<h1 style="font-size:20px;margin:0 0 10px">{html.escape(title)}</h1>
<p style="margin:0">{intro}</p>{code_block}{btn}
<p style="margin:18px 0 0;font-size:13px;color:#7f8aa3">{note}</p>
</td></tr></table>
<p style="font-size:12px;color:#7f8aa3;margin:14px 0 0">Письмо отправлено автоматически, отвечать на него не нужно.</p>
</td></tr></table></body></html>"""


def send(to_email: str, subject: str, text: str, html_body: Optional[str] = None) -> str:
    """Отправляет письмо и возвращает способ отправки. При ошибке провайдера бросает MailError."""
    provider = config.mail_provider()
    sender, name = config.mail_from(), config.mail_from_name()

    if provider == "brevo":
        if not config.env("BREVO_API_KEY") or not sender:
            raise MailError("BREVO_API_KEY и MAIL_FROM должны быть заданы")
        payload = {"sender": {"name": name, "email": sender}, "to": [{"email": to_email}],
                   "subject": subject, "textContent": text}
        if html_body:
            payload["htmlContent"] = html_body
        _post_json("https://api.brevo.com/v3/smtp/email", payload, {"api-key": config.env("BREVO_API_KEY")})
        return "brevo"

    if provider == "resend":
        if not config.env("RESEND_API_KEY") or not sender:
            raise MailError("RESEND_API_KEY и MAIL_FROM должны быть заданы")
        payload = {"from": f"{name} <{sender}>", "to": [to_email], "subject": subject, "text": text}
        if html_body:
            payload["html"] = html_body
        _post_json("https://api.resend.com/emails", payload, {"Authorization": f"Bearer {config.env('RESEND_API_KEY')}"})
        return "resend"

    if provider == "smtp":
        msg = EmailMessage()
        msg["From"] = f"{name} <{sender}>"
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.set_content(text)
        if html_body:
            msg.add_alternative(html_body, subtype="html")
        try:
            with smtplib.SMTP(config.env("SMTP_HOST"), int(config.env("SMTP_PORT", "587")), timeout=15) as s:
                s.starttls()
                s.login(config.env("SMTP_USER"), config.env("SMTP_PASSWORD"))
                s.send_message(msg)
        except (OSError, smtplib.SMTPException) as e:
            raise MailError(str(e)) from e
        return "smtp"

    return "demo"
