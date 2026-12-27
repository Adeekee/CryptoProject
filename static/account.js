/**
 * account.js — вкладка «Аккаунт и безопасность», сейф ключей, панель преподавателя.
 * Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
 */
'use strict';

let ME = null;

const tt = (k, fb) => (typeof T !== 'undefined' && T[k]) || fb || k;
const escH = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtTs = ts => ts ? new Date(ts * 1000).toLocaleString() : '—';

const ROLE_FALLBACK = { owner: 'владелец', admin: 'администратор', student: 'студент' };
const roleLabel = r => tt('role_' + r, ROLE_FALLBACK[r] || r);
const roleBadge = r => r === 'student' ? roleLabel(r) : `<span class="badge ${r === 'owner' ? 'badge-success' : 'badge-accent'}">${roleLabel(r)}</span>`;

function apiErr(detail) {
  if (typeof detail !== 'string') return tt('err_generic', 'Ошибка сервера');
  const [code, p] = detail.split(':');
  return tt(code, detail).replace('{n}', p).replace('{t}', p);
}

async function jsonApi(path, body, method) {
  const opt = { method: method || (body !== undefined ? 'POST' : 'GET'), headers: {} };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  if (r.status === 401 && path !== '/api/vault/unlock' && !path.startsWith('/api/account/password')
      && !path.startsWith('/api/account/2fa') && !path.startsWith('/api/account/delete')) {
    location.href = '/login'; throw new Error('401');
  }
  let d = {};
  try { d = await r.json(); } catch (e) {}
  if (!r.ok) { const e = new Error(apiErr(d.detail)); e.code = d.detail; throw e; }
  return d;
}

function toast(text, type = 'success') {
  let el = document.getElementById('labToast');
  if (!el) {
    el = document.createElement('div');
    el.id = 'labToast';
    el.style.cssText = 'position:fixed;right:1.25rem;bottom:1.25rem;z-index:2000;max-width:420px;padding:.85rem 1.1rem;' +
      'border-radius:12px;box-shadow:var(--shadow-lg);font-size:.88rem;font-weight:600;transition:opacity .3s;border:1px solid';
    document.body.appendChild(el);
  }
  el.style.background = `var(--${type}-bg)`; el.style.color = `var(--${type})`; el.style.borderColor = `var(--${type}-border)`;
  el.textContent = text; el.style.opacity = '1';
  clearTimeout(el._t); el._t = setTimeout(() => el.style.opacity = '0', 4500);
}

async function withBtn(btn, fn) {
  const label = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>'; }
  try { return await fn(); }
  catch (e) { if (e.message !== '401') toast(e.message, 'danger'); }
  finally { if (btn) { btn.disabled = false; btn.innerHTML = label; } }
}

// ═════════════ Шапка: выход, письма ═════════════
async function logout() {
  await fetch('/api/auth/logout', { method: 'POST' });
  location.href = '/login';
}

async function resendVerification(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/auth/resend_verification', {});
    if (d.already) { toast(tt('verify_already', 'Почта уже подтверждена')); return; }
    if (d.mail_mode === 'demo') { toast(tt('verify_demo', 'Письмо в учебном ящике: откройте /mailbox')); return; }
    toast(`${tt('verify_sent_to', 'Письмо со ссылкой отправлено на')} ${d.email}. ${tt('verify_spam', 'Если его нет во «Входящих», проверьте «Спам».')}`);
  });
}
// Кнопка «Подтвердите почту» в шапке сразу отправляет письмо
const sendVerifyEmail = btn => resendVerification(btn);

// ═════════════ Загрузка вкладки ═════════════
async function loadAccount() {
  ME = await jsonApi('/api/auth/me');
  renderProfile(); renderScore(); renderTwofa();
  const claim = document.getElementById('claimOwnerCard');
  if (claim) claim.style.display = ME.can_claim_owner ? 'block' : 'none';
  loadVault(); loadSessions(); loadEvents(); loadHistory(); loadDbView();
}

function renderProfile() {
  const roleName = roleLabel(ME.role);
  document.getElementById('profileKv').innerHTML = `
    <dt>${tt('f_username', 'Логин')}</dt><dd>${escH(ME.username)}</dd>
    <dt>E-mail</dt><dd>${escH(ME.email)} ${ME.email_verified ? '<span class="badge badge-success">✓</span>' : `<span class="badge badge-danger">${tt('not_verified', 'не подтверждена')}</span> <button class="btn btn-secondary btn-sm" onclick="resendVerification(this)">${tt('verify_send_btn', 'Отправить письмо')}</button>`}</dd>
    <dt>${tt('role', 'Роль')}</dt><dd>${roleName}</dd>
    <dt>${tt('created', 'Создан')}</dt><dd>${fmtTs(ME.created_at)}</dd>
    <dt>${tt('last_login', 'Последний вход')}</dt><dd>${fmtTs(ME.last_login_at)}</dd>
    <dt>${tt('pw_changed', 'Пароль изменён')}</dt><dd>${fmtTs(ME.password_changed_at)}</dd>`;
  document.getElementById('profileFullname').value = ME.full_name || '';
}

function renderScore() {
  const checks = [
    [true, tt('chk_scrypt', 'Пароль хранится как scrypt-хэш с солью')],
    [ME.email_verified, tt('chk_email', 'Почта подтверждена (можно восстановить доступ)')],
    [ME.totp_enabled, tt('chk_2fa', 'Включена двухфакторная аутентификация')],
    [ME.totp_enabled && ME.recovery_left >= 3, tt('chk_recovery', 'Есть резервные коды (≥ 3)')],
    [ME.password_changed_at && (Date.now() / 1000 - ME.password_changed_at) < 180 * 86400, tt('chk_pw_age', 'Пароль моложе 180 дней')],
  ];
  const score = Math.round(checks.filter(c => c[0]).length / checks.length * 100);
  const ring = document.getElementById('scoreRing');
  ring.style.setProperty('--p', score);
  ring.style.setProperty('--ring-color', score >= 80 ? 'var(--success)' : score >= 50 ? 'var(--warning)' : 'var(--danger)');
  document.getElementById('scoreValue').textContent = `${score}%`;
  document.getElementById('scoreChecks').innerHTML = checks.map(([ok, txt]) => `<li class="${ok ? 'ok' : ''}">${txt}</li>`).join('');
}

async function saveProfile(btn) {
  await withBtn(btn, async () => {
    await jsonApi('/api/account/profile', { full_name: document.getElementById('profileFullname').value });
    toast(tt('saved', 'Сохранено'));
    loadAccount();
  });
}

// ═════════════ Смена пароля ═════════════
function attachAccMeter() {
  const input = document.getElementById('chpwNew'), meter = document.getElementById('chpwMeter');
  if (!input) return;
  let timer;
  input.addEventListener('input', () => {
    clearTimeout(timer);
    if (!input.value) { meter.classList.remove('show'); return; }
    timer = setTimeout(async () => {
      const d = await jsonApi('/api/auth/password_strength', { password: input.value });
      meter.dataset.score = d.score; meter.classList.add('show');
      meter.innerHTML = `<div class="pw-bars"><span></span><span></span><span></span><span></span><span></span></div>
        <div class="pw-stats"><span>${tt('pw_entropy', 'Энтропия')}:</span><b>${d.entropy_bits} ${tt('bits', 'бит')}</b></div>
        ${d.policy_error ? `<div class="pw-policy">✗ ${tt(d.policy_error)}</div>` : ''}`;
    }, 220);
  });
}

async function changePassword(btn) {
  const cur = document.getElementById('chpwCurrent').value;
  const n1 = document.getElementById('chpwNew').value, n2 = document.getElementById('chpwNew2').value;
  if (n1 !== n2) { toast(tt('pw_mismatch', 'Пароли не совпадают'), 'danger'); return; }
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/account/password', { current_password: cur, new_password: n1 });
    ['chpwCurrent', 'chpwNew', 'chpwNew2'].forEach(id => document.getElementById(id).value = '');
    document.getElementById('chpwMeter').classList.remove('show');
    setResultBox('chpwResult', 'success', `✅ ${tt('chpw_done', 'Пароль изменён.')} ${tt('other_sessions_closed', 'Закрыто других сеансов')}: <b>${d.other_sessions_closed}</b>. ${tt('vault_kept', 'Сейф ключей сохранён (DEK перешифрован).')}`);
    loadAccount();
  });
}

// ═════════════ 2FA ═════════════
function renderTwofa() {
  const body = document.getElementById('twofaBody');
  if (ME.totp_enabled) {
    body.innerHTML = `
      <div class="alert alert-success"><span class="alert-icon">✅</span><span>${tt('twofa_on', '2FA включена. При входе потребуется код из приложения.')}
        ${tt('recovery_left', 'Резервных кодов осталось')}: <b>${ME.recovery_left}</b></span></div>
      <div class="form-row">
        <div class="form-group"><label class="form-label">${tt('f_password', 'Пароль')}</label><input id="tfPw" type="password" class="form-input"></div>
        <div class="form-group"><label class="form-label">${tt('twofa_code_label', 'Код из приложения')}</label><input id="tfCode" class="form-input" inputmode="numeric" maxlength="6"></div>
      </div>
      <div class="btn-group">
        <button class="btn btn-secondary btn-sm" onclick="regenCodes(this)">${tt('twofa_regen', '↻ Новые резервные коды')}</button>
        <button class="btn btn-danger btn-sm" onclick="disableTwofa(this)">${tt('twofa_disable', 'Отключить 2FA')}</button>
      </div>
      <div id="tfCodes"></div>`;
  } else {
    body.innerHTML = `
      <p style="font-size:0.88rem;margin-bottom:0.75rem">${tt('twofa_off', 'Сейчас для входа достаточно одного пароля. Подключите Google Authenticator, Microsoft Authenticator или любое приложение TOTP.')}</p>
      <button class="btn btn-primary" onclick="setupTwofa(this)">${tt('twofa_setup_btn', '📱 Подключить 2FA')}</button>
      <div id="tfSetup"></div>`;
  }
}

async function setupTwofa(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/account/2fa/setup', {});
    btn.style.display = 'none';
    document.getElementById('tfSetup').innerHTML = `
      <div class="qr-box">
        <div class="qr">${d.qr_svg || ''}</div>
        <div style="flex:1;min-width:200px;font-size:0.85rem">
          <p>${tt('twofa_scan', '1. Отсканируйте QR-код в приложении-аутентификаторе.')}</p>
          <p style="margin-top:0.4rem">${tt('twofa_manual', 'Или введите секрет вручную (Base32, 160 бит):')}</p>
          <div class="code-block mono" style="margin-top:0.35rem">${escH(d.secret.match(/.{1,4}/g).join(' '))}</div>
        </div>
      </div>
      <div class="form-group"><label class="form-label">${tt('twofa_enter', '2. Введите 6-значный код из приложения:')}</label>
        <div class="vault-select-row"><input id="tfEnableCode" class="form-input otp-input" style="flex:1;font-size:1.2rem" inputmode="numeric" maxlength="6" placeholder="000000">
        <button class="btn btn-success" onclick="enableTwofa(this)">${tt('twofa_enable', 'Включить')}</button></div></div>
      <details class="details-spoiler"><summary>${tt('how_it_works', '🔬 Как это устроено криптографически')}</summary>
        <p style="font-size:0.82rem;margin-top:0.5rem">${tt('totp_explain', 'Код = HMAC-SHA1(секрет, ⌊время / 30⌋), затем динамическое усечение до 6 цифр (RFC 4226 §5.3). Секрет хранится в базе зашифрованным ключом сервера (Fernet). Один и тот же код нельзя использовать дважды — сервер запоминает последний счётчик.')}</p>
        <p class="mono" style="margin-top:0.4rem;font-size:0.72rem">${escH(d.uri)}</p></details>`;
  });
}

function showRecoveryCodes(codes, target) {
  const txt = `Резервные коды 2FA — Лаборатория цифровой подписи (${ME.username})\n` +
    `Каждый код работает один раз.\n\n${codes.join('\n')}\n`;
  window._lastCodes = txt;
  document.getElementById(target).innerHTML = `
    <div class="alert alert-warning" style="margin-top:1rem"><span class="alert-icon">⚠️</span><span>${tt('codes_save', 'Сохраните резервные коды сейчас — больше они не будут показаны. В базе хранится только их HMAC-SHA256.')}</span></div>
    <div class="codes-grid">${codes.map(c => `<code>${c}</code>`).join('')}</div>
    <button class="btn btn-secondary btn-sm" onclick="downloadText(window._lastCodes,'recovery-codes.txt')">⬇ ${tt('download_txt', 'Скачать .txt')}</button>`;
}

async function enableTwofa(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/account/2fa/enable', { code: document.getElementById('tfEnableCode').value });
    ME = await jsonApi('/api/auth/me');
    renderTwofa(); renderScore(); loadEvents();
    showRecoveryCodes(d.recovery_codes, 'tfCodes');
    toast(tt('twofa_enabled', '2FA включена!'));
  });
}

async function disableTwofa(btn) {
  await withBtn(btn, async () => {
    await jsonApi('/api/account/2fa/disable', { password: document.getElementById('tfPw').value, code: document.getElementById('tfCode').value });
    toast(tt('twofa_disabled', '2FA отключена'), 'warning');
    loadAccount();
  });
}

async function regenCodes(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/account/2fa/recovery_codes', { password: document.getElementById('tfPw').value });
    ME = await jsonApi('/api/auth/me');
    showRecoveryCodes(d.recovery_codes, 'tfCodes');
    renderScore(); loadEvents();
  });
}

// ═════════════ Сейф ключей ═════════════
let VAULT = { keys: [], unlocked: false };

async function loadVault() {
  VAULT = await jsonApi('/api/vault/keys');
  const badge = document.getElementById('vaultStatusBadge');
  if (badge) {
    badge.className = `badge ${VAULT.unlocked ? 'badge-success' : 'badge-danger'}`;
    badge.textContent = VAULT.unlocked ? tt('vault_open', '🔓 открыт') : tt('vault_closed', '🔒 заперт');
    document.getElementById('vaultUnlock').style.display = VAULT.unlocked ? 'none' : 'block';
    const box = document.getElementById('vaultKeys');
    box.innerHTML = VAULT.keys.length ? VAULT.keys.map(k => `
      <div class="key-item">
        <div class="key-item-head"><b>🗝️ ${escH(k.name)}</b><span class="tag tag-purple">${k.algorithm}</span></div>
        <div class="mono text-muted" style="margin-top:0.3rem">SHA-256: ${k.fingerprint}</div>
        <div class="text-muted" style="font-size:0.75rem">${fmtTs(k.created_at)}</div>
        <div class="btn-group">
          <button class="btn btn-primary btn-sm" onclick="signWithVaultKey(${k.id}, this)">✍️ ${tt('vault_sign_with', 'Подписать этим ключом')}</button>
          <button class="btn btn-secondary btn-sm" onclick="downloadText(VAULT.keys.find(x=>x.id===${k.id}).public_pem,'public_${k.id}.pem')">⬇ ${tt('vault_pub', 'Публичный ключ')}</button>
          <button class="btn btn-secondary btn-sm" onclick="copyToClipboard('${k.fingerprint}', this)">${tt('copy_fp', 'Копировать отпечаток')}</button>
          <button class="btn btn-danger btn-sm" onclick="deleteVaultKey(${k.id}, this)">🗑</button>
        </div>
      </div>`).join('') : `<p class="text-muted" style="font-size:0.88rem">${tt('vault_empty', 'В сейфе пока нет ключей. Создайте ключ здесь или сохраните его на вкладке «Поставить подпись».')}</p>`;
  }
  refreshVaultSelect();
}

function refreshVaultSelect() {
  const sel = document.getElementById('vaultKeySelect');
  if (!sel) return;
  const keep = sel.value;
  sel.innerHTML = `<option value="">${tt('vault_pick', '— взять ключ из моего сейфа —')}</option>` +
    VAULT.keys.map(k => `<option value="${k.id}">${escH(k.name)} · ${k.algorithm} · ${k.fingerprint.slice(0, 12)}…</option>`).join('');
  if (keep && VAULT.keys.some(k => String(k.id) === keep)) sel.value = keep;
}

async function unlockVault(btn) {
  await withBtn(btn, async () => {
    await jsonApi('/api/vault/unlock', { password: document.getElementById('vaultPassword').value });
    document.getElementById('vaultPassword').value = '';
    toast(tt('vault_unlocked', 'Сейф открыт'));
    loadVault(); loadEvents();
  });
}

async function lockVault() {
  await jsonApi('/api/vault/lock', {});
  toast(tt('vault_locked', 'Сейф заперт: DEK удалён из памяти сервера'), 'info');
  loadVault();
}

async function addToVault(name, privatePem) {
  try {
    return await jsonApi('/api/vault/keys', { name, private_pem: privatePem });
  } catch (e) {
    if (e.code === 'err_vault_locked') { switchTab('account'); document.getElementById('vaultPassword')?.focus(); }
    throw e;
  }
}

async function vaultGenerate(algo, btn) {
  await withBtn(btn, async () => {
    const fd = new FormData(); fd.append('algorithm', algo);
    const kp = await apiPost('/api/sign/keygen', fd);
    const name = `${algo} · ${new Date().toLocaleDateString()}`;
    await addToVault(name, kp.private_pem);
    toast(tt('vault_added', 'Ключ создан и зашифрован в сейфе'));
    loadVault(); loadHistory(); loadDbView();
  });
}

async function saveGeneratedKeyToVault(btn) {
  const pem = document.getElementById('signPrivKey')?.textContent || '';
  if (!pem.includes('PRIVATE KEY')) { toast(tt('gen_first', 'Сначала сгенерируйте пару ключей'), 'warning'); return; }
  await withBtn(btn, async () => {
    const algo = document.getElementById('signAlgo').value;
    await addToVault(`${algo} · ${new Date().toLocaleString()}`, pem);
    toast(tt('vault_added', 'Ключ зашифрован и сохранён в сейфе'));
    loadVault();
  });
}

async function fetchVaultPrivate(id) {
  try { return await jsonApi(`/api/vault/keys/${id}/private`); }
  catch (e) {
    if (e.code === 'err_vault_locked') { switchTab('account'); setTimeout(() => document.getElementById('vaultPassword')?.focus(), 300); }
    throw e;
  }
}

async function useVaultKey() {
  const id = document.getElementById('vaultKeySelect').value;
  if (!id) return;
  try {
    const k = await fetchVaultPrivate(id);
    document.getElementById('signPrivKeyInput').value = k.private_pem;
    document.getElementById('signAlgo').value = k.algorithm;
    toast(`${tt('vault_used', 'Ключ расшифрован из сейфа')} (${k.fingerprint.slice(0, 16)}…)`);
  } catch (e) { toast(e.message, 'danger'); }
}

async function signWithVaultKey(id, btn) {
  await withBtn(btn, async () => {
    document.getElementById('vaultKeySelect').value = String(id);
    switchTab('sign');
    await useVaultKey();
    document.getElementById('signFileInput').scrollIntoView({ behavior: 'smooth', block: 'center' });
  });
}

async function deleteVaultKey(id, btn) {
  if (!confirm(tt('confirm_delete_key', 'Удалить ключ из сейфа? Подписи, сделанные им, останутся проверяемыми по публичному ключу.'))) return;
  await withBtn(btn, async () => { await jsonApi(`/api/vault/keys/${id}`, undefined, 'DELETE'); loadVault(); });
}

// ═════════════ Сеансы, журнал, история ═════════════
function shortUA(ua) {
  if (!ua) return '—';
  const b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /YaBrowser/.test(ua) ? 'Yandex' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : ua.slice(0, 24);
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return `${b}${os ? ' · ' + os : ''}`;
}

async function loadSessions() {
  const d = await jsonApi('/api/account/sessions');
  document.getElementById('sessionsTable').innerHTML =
    `<tr><th>${tt('device', 'Устройство')}</th><th>IP</th><th>${tt('active', 'Активность')}</th><th></th></tr>` +
    d.sessions.map(s => `<tr>
      <td>${shortUA(s.user_agent)}<div class="mono text-muted">${s.token_hash_short}</div></td>
      <td>${escH(s.ip)}</td><td>${fmtTs(s.last_seen_at)}</td>
      <td>${s.current ? `<span class="badge badge-success">${tt('this_device', 'это устройство')}</span>`
        : `<button class="btn btn-secondary btn-sm" onclick="revokeSession(${s.id}, this)">${tt('end', 'Завершить')}</button>`}</td></tr>`).join('');
}

async function revokeSession(id, btn) {
  await withBtn(btn, async () => { await jsonApi(`/api/account/sessions/${id}/revoke`, {}); loadSessions(); loadEvents(); });
}

async function revokeOthers(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/account/sessions/revoke_others', {});
    toast(`${tt('other_sessions_closed', 'Закрыто других сеансов')}: ${d.closed}`);
    loadSessions(); loadEvents();
  });
}

const EV_CLASS = {
  login_ok: 'good', register: 'good', email_verified: 'good', '2fa_enabled': 'good', vault_unlocked: 'good',
  password_changed: 'good', password_reset_done: 'warn', login_fail: 'bad', account_locked: 'bad',
  login_blocked: 'bad', login_2fa_fail: 'bad', '2fa_disabled': 'warn', vault_unlock_fail: 'bad',
  password_change_fail: 'bad', password_reset_requested: 'warn', sessions_revoked_all: 'warn',
};

async function loadEvents() {
  const d = await jsonApi('/api/account/events');
  document.getElementById('eventsTable').innerHTML =
    `<tr><th>${tt('time', 'Время')}</th><th>${tt('event', 'Событие')}</th><th>IP</th></tr>` +
    d.events.map(e => `<tr><td style="white-space:nowrap">${fmtTs(e.ts)}</td>
      <td><span class="ev ${EV_CLASS[e.event] || ''}">${tt('ev_' + e.event, e.event)}</span>
        ${e.detail ? `<div class="text-muted" style="font-size:0.74rem">${escH(e.detail)}</div>` : ''}</td>
      <td>${escH(e.ip || '')}</td></tr>`).join('');
}

async function loadHistory() {
  const d = await jsonApi('/api/account/activity');
  document.getElementById('historyStats').innerHTML = d.stats.map(s =>
    `<span class="tag tag-blue">${tt('op_' + s.operation, s.operation)} · ${s.n}</span>`).join('') ||
    `<span class="text-muted" style="font-size:0.85rem">${tt('history_empty', 'Пока нет операций — попробуйте любую вкладку лаборатории.')}</span>`;
  document.getElementById('historyTable').innerHTML = d.activity.length ?
    `<tr><th>${tt('time', 'Время')}</th><th>${tt('operation', 'Операция')}</th><th>${tt('details', 'Детали')}</th><th>${tt('status', 'Статус')}</th></tr>` +
    d.activity.map(a => `<tr><td style="white-space:nowrap">${fmtTs(a.ts)}</td><td>${tt('op_' + a.operation, a.operation)}</td>
      <td class="mono">${escH(a.detail || '')}</td><td>${escH(a.status || '')}</td></tr>`).join('') : '';
}

async function loadDbView() {
  const d = await jsonApi('/api/account/db_view');
  const u = d.user_row;
  const row = (k, v, note) => `<div class="db-row"><span class="k">${k}</span><span class="v">${escH(v ?? 'NULL')}</span>${note ? `<span class="note">✓ ${note}</span>` : ''}</div>`;
  document.getElementById('dbView').innerHTML = `
    <div class="text-muted mono" style="margin-bottom:0.4rem">📁 ${escH(d.db_file)} → users WHERE id = ${u.id}</div>
    ${row('username', u.username)}${row('email', u.email)}
    ${row('password_hash', u.password_hash, tt('db_note_pw', 'пароля здесь нет — только scrypt(пароль, соль); подбор займёт годы'))}
    ${row('totp_secret_enc', u.totp_secret_enc, u.totp_secret_enc ? tt('db_note_totp', 'секрет 2FA зашифрован ключом сервера из отдельного файла data/server.key') : '')}
    ${row('vault_kek_salt', u.vault_kek_salt)}
    ${row('vault_wrapped_dek', u.vault_wrapped_dek, tt('db_note_dek', 'ключ сейфа зашифрован ключом из вашего пароля — без пароля не открыть'))}
    ${d.sessions.map(s => row('sessions.token_hash', s.token_hash, tt('db_note_sess', 'в cookie другой токен; здесь его SHA-256 — украсть сессию из базы нельзя'))).join('')}
    ${d.vault_keys.map(k => row(`vault_keys.private_enc (${escH(k.name)})`, k.private_enc_prefix + '…', tt('db_note_key', 'приватный ключ — шифротекст Fernet (AES-128-CBC + HMAC-SHA256)'))).join('')}
    ${d.recovery_codes.map(r => row('recovery_codes.code_hash', r.code_hash, tt('db_note_rc', 'HMAC-SHA256 с секретным «перцем» сервера'))).join('')}`;
}

async function deleteAccount(btn) {
  if (!confirm(tt('confirm_delete_acc', 'Точно удалить аккаунт? Это нельзя отменить.'))) return;
  await withBtn(btn, async () => {
    await jsonApi('/api/account/delete', { password: document.getElementById('deletePassword').value });
    location.href = '/login';
  });
}

// ═════════════ Панель преподавателя ═════════════
async function loadAdmin() {
  const box = document.getElementById('adminUsers');
  if (!box) return;
  if (!ME) ME = await jsonApi('/api/auth/me');
  loadAdmins();
  const d = await jsonApi('/api/admin/users');
  const t = d.totals;
  document.getElementById('adminTotals').innerHTML = [
    [t.users, tt('adm_users', 'Пользователей')], [t.with_2fa, tt('adm_2fa', 'С 2FA')],
    [t.events_24h, tt('adm_events', 'Событий за 24 ч')], [t.failed_24h, tt('adm_failed', 'Неудачных входов за 24 ч')],
  ].map(([v, l]) => `<div class="stat-card"><div class="stat-value">${v}</div><div class="stat-label">${l}</div></div>`).join('');
  box.innerHTML = `<tr><th>#</th><th>${tt('f_username', 'Логин')}</th><th>${tt('f_fullname', 'Имя')}</th><th>${tt('role', 'Роль')}</th>
    <th>2FA</th><th>${tt('adm_ops', 'Операций')}</th><th>${tt('adm_reports', 'Отчётов')}</th><th>${tt('adm_keys', 'Ключей')}</th>
    <th>${tt('last_login', 'Последний вход')}</th><th>password_hash</th><th></th></tr>` +
    d.users.map(u => `<tr>
      <td>${u.id}</td><td><b>${escH(u.username)}</b><div class="text-muted" style="font-size:0.74rem">${escH(u.email)} ${u.email_verified ? '✓' : ''}</div></td>
      <td>${escH(u.full_name)}</td>
      <td>${roleBadge(u.role)}</td>
      <td>${u.totp_enabled ? '✅' : '—'}</td><td>${u.ops}</td><td>${u.reports}</td><td>${u.keys}</td>
      <td style="white-space:nowrap">${fmtTs(u.last_login_at)}${u.locked ? ` <span class="badge badge-danger">${tt('locked', 'заблокирован')}</span>` : ''}</td>
      <td class="mono">${escH(u.password_hash_prefix)}…</td>
      <td><div class="btn-group">
        <button class="btn btn-secondary btn-sm" onclick="adminActivity(${u.id}, '${escH(u.username)}')">🧾</button>
        ${u.locked ? `<button class="btn btn-secondary btn-sm" onclick="adminUnlock(${u.id}, this)">🔓</button>` : ''}
        ${ME?.role === 'owner' && u.role !== 'owner' ? `<button class="btn btn-secondary btn-sm" onclick="adminRole(${u.id}, this)">${u.role === 'admin' ? tt('adm_revoke', 'Снять админа') : tt('adm_grant', 'Сделать админом')}</button>` : ''}
      </div></td></tr>`).join('');
}

async function adminActivity(id, name) {
  const d = await jsonApi(`/api/admin/users/${id}/activity`);
  document.getElementById('adminActivityCard').style.display = 'block';
  document.getElementById('adminActivityUser').textContent = name;
  document.getElementById('adminActivity').innerHTML = d.activity.length ?
    `<tr><th>${tt('time', 'Время')}</th><th>${tt('operation', 'Операция')}</th><th>${tt('details', 'Детали')}</th><th>${tt('status', 'Статус')}</th></tr>` +
    d.activity.map(a => `<tr><td>${fmtTs(a.ts)}</td><td>${tt('op_' + a.operation, a.operation)}</td><td class="mono">${escH(a.detail || '')}</td><td>${escH(a.status || '')}</td></tr>`).join('')
    : `<tr><td class="text-muted">${tt('history_empty_short', 'Нет операций')}</td></tr>`;
  document.getElementById('adminActivityCard').scrollIntoView({ behavior: 'smooth' });
}

async function claimOwner(btn) {
  await withBtn(btn, async () => {
    await jsonApi('/api/auth/claim_owner', { code: document.getElementById('claimOwnerCode').value });
    location.href = '/#admin';
    location.reload();
  });
}

async function loadAdmins() {
  const box = document.getElementById('adminAdmins');
  if (!box) return;
  const d = await jsonApi('/api/admin/admins');
  const owner = ME?.role === 'owner';
  document.getElementById('adminAddRow').style.display = owner ? 'flex' : 'none';
  document.getElementById('adminOwnerNote').style.display = owner ? 'none' : 'block';
  box.innerHTML = d.admins.map(a => `<div class="admin-row">
      <span class="user-avatar">${escH((a.full_name || a.username)[0].toUpperCase())}</span>
      <span class="admin-who"><b>${escH(a.full_name || a.username)}</b><small>${escH(a.email)}</small></span>
      ${roleBadge(a.role)}
      ${owner && a.role !== 'owner' ? `<button class="btn btn-secondary btn-sm" onclick="removeAdmin(${a.id}, this)">${tt('adm_revoke', 'Снять админа')}</button>` : ''}
    </div>`).join('');
}

async function addAdmin(btn) {
  const inp = document.getElementById('adminAddEmail');
  await withBtn(btn, async () => {
    const r = await jsonApi('/api/admin/admins', { email: inp.value });
    inp.value = '';
    toast(`${r.username}: ${roleLabel('admin')}`);
    loadAdmins(); loadAdmin();
  });
}

async function removeAdmin(id, btn) {
  if (!confirm(tt('adm_revoke_confirm', 'Снять права администратора? Его сеансы будут завершены.'))) return;
  await withBtn(btn, async () => { await jsonApi(`/api/admin/admins/${id}`, undefined, 'DELETE'); loadAdmins(); loadAdmin(); });
}

async function adminUnlock(id, btn) { await withBtn(btn, async () => { await jsonApi(`/api/admin/users/${id}/unlock`, {}); loadAdmin(); }); }
async function adminRole(id, btn) { await withBtn(btn, async () => { await jsonApi(`/api/admin/users/${id}/role`, {}); loadAdmin(); loadAdmins(); }); }

// ═════════════ Старт ═════════════
document.addEventListener('DOMContentLoaded', async () => {
  document.getElementById('logoutBtn')?.addEventListener('click', logout);
  attachAccMeter();
  try {
    ME = await jsonApi('/api/auth/me');
    VAULT = await jsonApi('/api/vault/keys');
    refreshVaultSelect();
  } catch (e) {}
  let flash = null;
  try { flash = sessionStorage.getItem('flash'); sessionStorage.removeItem('flash'); } catch (e) {}
  if (flash) setTimeout(() => toast(flash), 400);
});
