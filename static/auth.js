/**
 * auth.js — вход, регистрация, 2FA, восстановление пароля, демо-почта.
 * Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
 */
'use strict';

let LANG = 'ru';
try { LANG = localStorage.getItem('lang') || 'ru'; } catch (e) {}
let TR = {};
const MODE = document.body.dataset.mode;
const DEMO_MAIL = document.body.dataset.demoMail === '1';
let pending2fa = null;

// ─────────────── i18n ───────────────
function tr(key, fallback) { return TR[key] || fallback || key; }

async function loadLang(lang) {
  try {
    TR = await (await fetch(`/api/i18n/${lang}`)).json();
    LANG = lang;
    try { localStorage.setItem('lang', lang); } catch (e) {}
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const v = TR[el.dataset.i18n];
      if (v) el.textContent = v;
    });
    document.querySelectorAll('.lang-btn').forEach(b => b.classList.toggle('active', b.dataset.lang === lang));
    document.title = `${tr('auth_page_title', 'Вход')} — ${tr('app_title', 'Лаборатория цифровой подписи')}`;
  } catch (e) { console.error(e); }
}

// ─────────────── Тема ───────────────
function setTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  try { localStorage.setItem('theme', theme); } catch (e) {}
  document.getElementById('themeToggle').textContent = theme === 'dark' ? '☀️' : '🌙';
}

// ─────────────── Сообщения и ошибки ───────────────
function showMsg(type, html) {
  const el = document.getElementById('authMsg');
  el.className = `auth-msg ${type}`;
  el.innerHTML = html;
  el.style.display = 'block';
}
function hideMsg() { document.getElementById('authMsg').style.display = 'none'; }

function fmtSeconds(s) {
  if (s < 60) return `${Math.ceil(s)} ${tr('u_sec', 'сек')}`;
  return `${Math.ceil(s / 60)} ${tr('u_min', 'мин')}`;
}

function errorText(detail) {
  if (!detail) return tr('err_generic', 'Ошибка сервера');
  if (typeof detail !== 'string') {
    if (Array.isArray(detail)) return tr('err_fill_fields', 'Заполните все поля');
    return tr('err_generic', 'Ошибка сервера');
  }
  const [code, param] = detail.split(':');
  let text = tr(code, detail);
  if (code === 'err_locked') text = text.replace('{t}', fmtSeconds(+param));
  if (code === 'err_bad_credentials_left' || code === 'err_code_wrong') text = text.replace('{n}', param);
  if (code === 'err_rate_ip') text = text.replace('{t}', fmtSeconds(+param));
  return text;
}

async function api(path, body, method = 'POST') {
  const opt = { method, headers: {} };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (!r.ok) throw new Error(errorText(data.detail));
  return data;
}

function busy(form, on) {
  const b = form.querySelector('.auth-submit');
  if (!b) return;
  if (on) { b.dataset.label = b.textContent; b.disabled = true; b.innerHTML = '<span class="spinner"></span>'; }
  else { b.disabled = false; b.textContent = b.dataset.label || b.textContent; }
}

function showView(id) {
  document.querySelectorAll('.auth-view').forEach(v => v.classList.toggle('active', v.id === `view-${id}`));
  const first = document.querySelector(`#view-${id} input`);
  if (first) setTimeout(() => first.focus(), 50);
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const mailboxLink = () => DEMO_MAIL ? ` <a href="/mailbox">${tr('mailbox_open_short', 'Открыть ящик →')}</a>` : '';

// ─────────────── Индикатор стойкости пароля ───────────────
function humanTime(sec) {
  const units = [
    [3.154e7 * 1e9, tr('t_eons', 'млрд лет')], [3.154e7 * 1e6, tr('t_myears', 'млн лет')],
    [3.154e7 * 1000, tr('t_kyears', 'тыс. лет')], [3.154e7, tr('t_years', 'лет')],
    [86400, tr('t_days', 'дн.')], [3600, tr('t_hours', 'ч')], [60, tr('t_minutes', 'мин')], [1, tr('t_seconds', 'сек')],
  ];
  if (sec < 1) return tr('t_instant', 'мгновенно');
  if (sec > 3.154e7 * 1e12) return tr('t_forever', 'дольше возраста Вселенной');
  for (const [d, name] of units) if (sec >= d) return `≈ ${Math.round(sec / d).toLocaleString()} ${name}`;
  return tr('t_instant', 'мгновенно');
}

// Проверка по базе утечек Have I Been Pwned: в сеть уходят только 5 символов SHA-1 (k-анонимность)
async function leakCount(password) {
  if (!window.crypto || !crypto.subtle) return null;
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password));
  const h = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const r = await fetch('https://api.pwnedpasswords.com/range/' + h.slice(0, 5), { headers: { 'Add-Padding': 'true' } });
  if (!r.ok) return null;
  const line = (await r.text()).split('\n').find(l => l.startsWith(h.slice(5)));
  return line ? +line.split(':')[1] : 0;
}

function attachLeakHint(input, meter) {
  let hint = document.createElement('div');
  hint.className = 'pw-hint';
  meter.after(hint);
  let t = null;
  const run = () => {
    clearTimeout(t);
    if (input.value.length < 4) { hint.textContent = ''; return; }
    t = setTimeout(async () => {
      try {
        const n = await leakCount(input.value);
        if (n === null) { hint.textContent = ''; return; }
        hint.className = 'pw-hint ' + (n ? 'bad' : 'good');
        hint.textContent = n
          ? tr('pw_leak_reg_bad', 'Этот пароль есть в базах утечек ({n} раз). Придумайте другой.').replace('{n}', n.toLocaleString('ru-RU'))
          : tr('pw_leak_reg_good', 'В известных утечках не найден (проверено по 5 символам SHA-1)');
      } catch (e) { hint.textContent = ''; }
    }, 700);
  };
  input.addEventListener('input', run);
}

function attachMeter(inputId, meterId) {
  const input = document.getElementById(inputId);
  const meter = document.getElementById(meterId);
  if (!input || !meter) return;
  attachLeakHint(input, meter);
  let timer = null;
  input.addEventListener('input', () => {
    clearTimeout(timer);
    if (!input.value) { meter.classList.remove('show'); return; }
    timer = setTimeout(async () => {
      try {
        const d = await api('/api/auth/password_strength', { password: input.value });
        meter.dataset.score = d.score;
        meter.classList.add('show');
        meter.innerHTML = `
          <div class="pw-bars"><span></span><span></span><span></span><span></span><span></span></div>
          <div class="pw-stats">
            <span>${tr('pw_entropy', 'Энтропия')}:</span><b>${d.entropy_bits} ${tr('bits', 'бит')}</b>
            <span>${tr('crack_fast', 'Перебор, если бы хранили SHA-256')}:</span><b>${humanTime(d.seconds_fast_sha256)}</b>
            <span>${tr('crack_scrypt', 'Перебор при нашем scrypt')}:</span><b>${humanTime(d.seconds_scrypt)}</b>
          </div>
          ${d.policy_error ? `<div class="pw-policy">✗ ${tr(d.policy_error)}</div>` : ''}`;
      } catch (e) {}
    }, 220);
  });
}

// ─────────────── Формы ───────────────
function initLogin() {
  const f = document.getElementById('view-login');
  f.addEventListener('submit', async e => {
    e.preventDefault(); hideMsg(); busy(f, true);
    try {
      const d = await api('/api/auth/login', {
        login: document.getElementById('loginLogin').value,
        password: document.getElementById('loginPassword').value,
      });
      if (d.need_2fa) { pending2fa = d.pending; showView('2fa'); startOtpTimer(); return; }
      location.href = '/';
    } catch (err) { showMsg('error', esc(err.message)); }
    finally { busy(f, false); }
  });

  const f2 = document.getElementById('view-2fa');
  f2.addEventListener('submit', async e => {
    e.preventDefault(); hideMsg(); busy(f2, true);
    try {
      const d = await api('/api/auth/login/2fa', { pending: pending2fa, code: document.getElementById('twofaCode').value });
      if (d.used_recovery_code) {
        try { sessionStorage.setItem('flash', tr('recovery_used_left', 'Использован резервный код. Осталось: {n}').replace('{n}', d.recovery_left)); } catch (e) {}
      }
      location.href = '/';
    } catch (err) {
      showMsg('error', esc(err.message));
      if (err.message === tr('err_2fa_expired')) setTimeout(() => location.href = '/login', 1500);
    } finally { busy(f2, false); }
  });
}

function startOtpTimer() {
  const bar = document.getElementById('otpTimerBar');
  const tick = () => { bar.style.width = `${(1 - (Date.now() / 1000 % 30) / 30) * 100}%`; };
  tick(); setInterval(tick, 1000);
}

function initRegister() {
  attachMeter('regPassword', 'regMeter');
  const f = document.getElementById('view-register');
  f.addEventListener('submit', async e => {
    e.preventDefault(); hideMsg();
    const p1 = document.getElementById('regPassword').value;
    if (p1 !== document.getElementById('regPassword2').value) { showMsg('error', tr('pw_mismatch', 'Пароли не совпадают')); return; }
    busy(f, true);
    try {
      await api('/api/auth/register', {
        username: document.getElementById('regUsername').value,
        email: document.getElementById('regEmail').value,
        full_name: document.getElementById('regFullname').value,
        password: p1,
      });
      try { sessionStorage.setItem('flash', tr('welcome_verify', 'Аккаунт создан! Мы отправили письмо для подтверждения почты.')); } catch (e) {}
      location.href = '/';
    } catch (err) { showMsg('error', esc(err.message)); }
    finally { busy(f, false); }
  });
}

function initForgot() {
  const f = document.getElementById('view-forgot');
  const step2 = document.getElementById('forgotStep2');
  const submit = document.getElementById('forgotSubmit');
  const loginInp = document.getElementById('forgotLogin');
  attachMeter('forgotPassword', 'forgotMeter');

  async function sendCode() {
    await api('/api/auth/forgot', { login: loginInp.value });
    showMsg('success', esc(tr('forgot_sent', 'Если такой аккаунт существует, мы отправили на его почту код и ссылку.')) + mailboxLink());
    step2.hidden = false;
    document.getElementById('forgotResendRow').hidden = false;
    loginInp.readOnly = true;
    submit.textContent = tr('btn_reset_with_code', 'Сменить пароль');
    submit.dataset.label = submit.textContent;
    document.getElementById('forgotCode').focus();
  }

  document.getElementById('forgotResend').addEventListener('click', async e => {
    e.preventDefault(); hideMsg();
    try { await sendCode(); } catch (err) { showMsg('error', esc(err.message)); }
  });

  f.addEventListener('submit', async e => {
    e.preventDefault(); hideMsg();
    if (step2.hidden) {
      busy(f, true);
      try { await sendCode(); } catch (err) { showMsg('error', esc(err.message)); }
      finally { busy(f, false); if (!step2.hidden) submit.textContent = tr('btn_reset_with_code', 'Сменить пароль'); }
      return;
    }
    const p1 = document.getElementById('forgotPassword').value;
    if (p1 !== document.getElementById('forgotPassword2').value) { showMsg('error', tr('pw_mismatch', 'Пароли не совпадают')); return; }
    busy(f, true);
    try {
      await api('/api/auth/reset_code', { login: loginInp.value, code: document.getElementById('forgotCode').value, password: p1 });
      f.querySelectorAll('input,button').forEach(el => el.disabled = true);
      showMsg('success', esc(tr('reset_done', 'Пароль изменён. Все старые сеансы завершены.')) + ` <a href="/login">${tr('btn_login', 'Войти')}</a>`);
    } catch (err) { showMsg('error', esc(err.message)); busy(f, false); }
  });
}

async function initReset() {
  attachMeter('resetPassword', 'resetMeter');
  const token = new URLSearchParams(location.search).get('token') || '';
  const f = document.getElementById('view-reset');
  try {
    const d = await api(`/api/auth/reset/check?token=${encodeURIComponent(token)}`, undefined, 'GET');
    document.getElementById('resetUser').textContent = d.username;
    document.getElementById('resetTtl').textContent = `(${tr('link_valid_for', 'ссылка действует ещё')} ${fmtSeconds(d.expires_in)})`;
    if (d.vault_keys > 0) {
      document.getElementById('resetVaultCount').textContent = d.vault_keys;
      document.getElementById('resetVaultWarn').style.display = 'flex';
    }
  } catch (err) {
    showMsg('error', esc(err.message) + ` <a href="/forgot">${tr('request_new_link', 'Запросить новую ссылку')}</a>`);
    f.querySelectorAll('input,button').forEach(el => el.disabled = true);
    return;
  }
  f.addEventListener('submit', async e => {
    e.preventDefault(); hideMsg();
    const p1 = document.getElementById('resetPassword').value;
    if (p1 !== document.getElementById('resetPassword2').value) { showMsg('error', tr('pw_mismatch', 'Пароли не совпадают')); return; }
    busy(f, true);
    try {
      await api('/api/auth/reset', { token, password: p1 });
      f.querySelectorAll('input,button').forEach(el => el.disabled = true);
      showMsg('success', esc(tr('reset_done', 'Пароль изменён. Все старые сеансы завершены.')) + ` <a href="/login">${tr('btn_login', 'Войти')}</a>`);
    } catch (err) { showMsg('error', esc(err.message)); busy(f, false); }
  });
}

async function initVerify() {
  const token = new URLSearchParams(location.search).get('token') || '';
  const ico = document.getElementById('verifyIco');
  const txt = document.getElementById('verifyText');
  try {
    await api('/api/auth/verify_email', { token });
    ico.textContent = '✅'; txt.textContent = tr('verify_ok', 'Почта подтверждена. Спасибо!');
  } catch (err) {
    ico.textContent = '❌'; txt.textContent = err.message;
  }
}

async function loadMailbox() {
  const list = document.getElementById('mailboxList');
  try {
    const d = await api('/api/demo/mailbox', undefined, 'GET');
    if (!d.enabled) { list.innerHTML = `<div class="mail-empty">${tr('mailbox_smtp', 'Настроен настоящий SMTP — письма уходят на почту.')}</div>`; return; }
    if (!d.messages.length) { list.innerHTML = `<div class="mail-empty">${tr('mailbox_empty', 'Писем пока нет')}</div>`; return; }
    list.innerHTML = d.messages.map(m => `
      <div class="mail-item">
        <div class="mail-head"><span>✉️ ${esc(m.to_email)}</span><span>${new Date(m.ts * 1000).toLocaleString()}</span></div>
        <div class="mail-subj">${esc(m.subject)}</div>
        <div class="mail-body">${esc(m.body)}</div>
        ${m.link ? `<a class="btn btn-primary btn-sm" href="${esc(m.link)}">${tr('mail_open_link', 'Открыть ссылку из письма')} →</a>` : ''}
      </div>`).join('');
  } catch (err) { list.innerHTML = `<div class="mail-empty">${esc(err.message)}</div>`; }
}

// ─────────────── Старт ───────────────
document.addEventListener('DOMContentLoaded', async () => {
  setTheme(document.documentElement.getAttribute('data-theme') || 'light');
  document.getElementById('themeToggle').addEventListener('click', () =>
    setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'));
  document.querySelectorAll('.lang-btn').forEach(b => b.addEventListener('click', () => loadLang(b.dataset.lang)));
  document.querySelectorAll('.pw-eye').forEach(b => b.addEventListener('click', () => {
    const i = document.getElementById(b.dataset.target);
    i.type = i.type === 'password' ? 'text' : 'password';
    b.textContent = i.type === 'password' ? '👁' : '🙈';
  }));
  document.getElementById('twofaCode').addEventListener('input', e => {
    const v = e.target.value;
    if (/^[\d ]+$/.test(v)) {
      const d = v.replace(/\D/g, '').slice(0, 6);
      e.target.value = d.length > 3 ? d.slice(0, 3) + ' ' + d.slice(3) : d;
    }
  });

  await loadLang(LANG);
  initLogin(); initRegister(); initForgot();

  if (MODE === 'reset') initReset();
  if (MODE === 'verify') initVerify();
  if (MODE === 'mailbox') {
    loadMailbox();
    document.getElementById('mailboxRefresh').addEventListener('click', loadMailbox);
    document.getElementById('mailboxClear').addEventListener('click', async () => { await api('/api/demo/mailbox/clear', {}); loadMailbox(); });
    setInterval(loadMailbox, 5000);
  }
  showView(MODE);
});
