/**
 * module3.js — нововведения: реестр документов с QR, обмен ключами Диффи–Хеллмана,
 * проверка пароля на утечку (k-анонимность), неизменяемый журнал (хэш-цепочка).
 * Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
 */
'use strict';

const m3hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const m3short = (h, n = 10) => h && h.length > 2 * n ? `${h.slice(0, n)}…${h.slice(-n)}` : (h || '');
const m3date = ts => (typeof currentLang !== 'undefined' && currentLang === 'kk')
  ? new Date(ts * 1000).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' })
  : new Date(ts * 1000).toLocaleString('ru-RU', { day: '2-digit', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' });

async function m3sha(algo, data) {
  if (!window.crypto || !crypto.subtle) throw new Error(tt('err_no_webcrypto', 'Web Crypto недоступен: откройте сайт по http://127.0.0.1:8000 или по HTTPS'));
  return m3hex(await crypto.subtle.digest(algo, data));
}

// Подключаемся к общему переключателю вкладок (features.js)
(function () {
  const prev = typeof onTabOpen === 'function' ? onTabOpen : null;
  onTabOpen = function (tab) {
    if (prev) prev(tab);
    if (tab === 'registry') { regRecalc(); regLoadList(); }
    if (tab === 'ecdh') dhToy();
    if (tab === 'admin') chainLoad();
  };
})();


// ═════════════ 1. Реестр документов ═════════════
let regFileObj = null, regLast = null;

async function regRecalc() {
  const out = document.getElementById('regHash');
  if (!out) return;
  try {
    const data = regFileObj ? await regFileObj.arrayBuffer() : new TextEncoder().encode(document.getElementById('regText').value);
    out.textContent = await m3sha('SHA-256', data);
  } catch (e) { out.textContent = e.message; }
}

function regCertHtml(d) {
  const status = d.revoked
    ? `<span class="reg-badge reg-bad">${tt('reg_st_revoked', 'Отозван')}</span>`
    : d.valid ? `<span class="reg-badge reg-ok">${tt('reg_st_valid', 'Подпись верна')}</span>`
      : `<span class="reg-badge reg-bad">${tt('reg_st_invalid', 'Подпись не сходится')}</span>`;
  return `
    <div class="reg-cert-head">
      <div><div class="reg-cert-kicker">${tt('reg_cert', 'Сертификат подлинности')}</div>
        <div class="reg-cert-title">${escH(d.title)}</div></div>
      ${status}
    </div>
    <div class="reg-cert-body">
      <dl class="reg-dl">
        <dt>${tt('reg_no', 'Номер в реестре')}</dt><dd><code class="reg-id">${escH(d.id)}</code></dd>
        <dt>${tt('reg_signer', 'Подписант')}</dt><dd>${escH(d.signer)}</dd>
        <dt>${tt('reg_issued', 'Выдан')}</dt><dd>${m3date(d.issued_at)}</dd>
        ${d.file_name ? `<dt>${tt('reg_fname', 'Файл')}</dt><dd>${escH(d.file_name)}</dd>` : ''}
        <dt>SHA-256</dt><dd><code class="reg-mono" title="${d.sha256}">${m3short(d.sha256, 12)}</code></dd>
        <dt>Ed25519</dt><dd><code class="reg-mono" title="${escH(d.signature)}">${m3short(d.signature, 12)}</code></dd>
      </dl>
      <div class="reg-qr">${d.qr_svg || ''}<span>${tt('reg_scan', 'Наведите камеру телефона')}</span></div>
    </div>`;
}

async function regSign(btn) {
  await withBtn(btn, async () => {
    await regRecalc();
    const sha256 = document.getElementById('regHash').textContent.trim();
    const d = await jsonApi('/api/registry', {
      title: document.getElementById('regTitle').value, sha256, file_name: regFileObj ? regFileObj.name : null,
    });
    regShow(d);
    toast(`${tt('reg_done', 'Документ внесён в реестр')}: ${d.id}`);
    regLoadList();
  });
}

function regShow(d) {
  regLast = d;
  const card = document.getElementById('regCertCard');
  document.getElementById('regCert').innerHTML = regCertHtml(d);
  document.getElementById('regOpenLink').href = d.url;
  document.getElementById('regLocalNote').hidden = !/\/\/(127\.0\.0\.1|localhost)/.test(d.url);
  card.hidden = false;
  card.classList.remove('reg-pop'); void card.offsetWidth; card.classList.add('reg-pop');
}

function regPrint() { if (regLast) window.open(regLast.url + '?print=1', '_blank', 'noopener'); }

async function regLoadList() {
  const box = document.getElementById('regList');
  if (!box) return;
  try {
    const d = await jsonApi('/api/registry/mine');
    document.getElementById('regFingerprint').textContent = d.fingerprint;
    if (!d.docs.length) { box.innerHTML = `<p class="text-muted">${tt('reg_empty', 'Пока пусто. Подпишите первый документ — он появится здесь.')}</p>`; return; }
    box.innerHTML = d.docs.map(x => `
      <div class="reg-row ${x.revoked ? 'is-revoked' : ''}">
        <code class="reg-id">${x.id}</code>
        <span class="reg-row-title"><b>${escH(x.title)}</b><small>${m3date(x.issued_at)} · SHA-256 ${x.sha256.slice(0, 12)}…</small></span>
        ${x.revoked ? `<span class="reg-badge reg-bad">${tt('reg_st_revoked', 'Отозван')}</span>` : `<span class="reg-badge reg-ok">${tt('reg_st_active', 'Действует')}</span>`}
        <button class="btn btn-secondary btn-sm" onclick='regShowId(${JSON.stringify(x.id)})'>${tt('reg_show', 'Сертификат')}</button>
        ${x.revoked ? '' : `<button class="btn btn-secondary btn-sm" onclick='regRevoke(${JSON.stringify(x.id)}, this)'>${tt('reg_revoke', 'Отозвать')}</button>`}
      </div>`).join('');
    box._docs = d.docs;
  } catch (e) { box.textContent = e.message; }
}

function regShowId(id) {
  const d = (document.getElementById('regList')._docs || []).find(x => x.id === id);
  if (d) { regShow(d); document.getElementById('regCertCard').scrollIntoView({ behavior: 'smooth', block: 'center' }); }
}

async function regRevoke(id, btn) {
  const reason = prompt(tt('reg_revoke_q', 'Причина отзыва (её увидит каждый, кто проверит документ):'), tt('reg_revoke_def', 'Документ заменён новой версией'));
  if (reason === null) return;
  await withBtn(btn, async () => {
    const d = await jsonApi(`/api/registry/${id}/revoke`, { reason });
    if (regLast && regLast.id === id) regShow(d);
    regLoadList();
  });
}

document.addEventListener('DOMContentLoaded', () => {
  const f = document.getElementById('regFile');
  if (!f) return;
  f.addEventListener('change', () => { regFileObj = f.files[0] || null; regRecalc(); });
  document.getElementById('regText').addEventListener('input', () => { if (!regFileObj) regRecalc(); });
  ['dhA', 'dhB'].forEach(id => document.getElementById(id).addEventListener('input', dhToy));
});


// ═════════════ 2. Диффи–Хеллман ═════════════
const DH_P = 23n, DH_G = 5n;
function modpow(b, e, m) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }

function dhToy() {
  const aEl = document.getElementById('dhA');
  if (!aEl) return;
  const a = BigInt(aEl.value), b = BigInt(document.getElementById('dhB').value);
  const A = modpow(DH_G, a, DH_P), B = modpow(DH_G, b, DH_P);
  const sA = modpow(B, a, DH_P), sB = modpow(A, b, DH_P);
  document.getElementById('dhAv').textContent = a;
  document.getElementById('dhBv').textContent = b;
  document.getElementById('dhAmath').innerHTML =
    `<div>${tt('dh_sends', 'Отправляет')}: A = 5<sup>${a}</sup> mod 23 = <b>${A}</b></div>
     <div>${tt('dh_gets', 'Получает B и считает')}: ${B}<sup>${a}</sup> mod 23 = <b class="dh-key">${sA}</b></div>`;
  document.getElementById('dhBmath').innerHTML =
    `<div>${tt('dh_sends', 'Отправляет')}: B = 5<sup>${b}</sup> mod 23 = <b>${B}</b></div>
     <div>${tt('dh_gets_a', 'Получает A и считает')}: ${A}<sup>${b}</sup> mod 23 = <b class="dh-key">${sB}</b></div>`;
  document.getElementById('dhPA').innerHTML = `A = ${A} <span>→</span>`;
  document.getElementById('dhPB').innerHTML = `<span>←</span> B = ${B}`;
  // Ева знает p, g, A, B. Ей нужно найти a по A — задача дискретного логарифма.
  let tries = 0, found = null;
  for (let x = 1n; x < DH_P; x++) { tries++; if (modpow(DH_G, x, DH_P) === A) { found = x; break; } }
  document.getElementById('dhEve').innerHTML =
    `${tt('dh_eve', 'Ева видит')}: p = 23, g = 5, A = ${A}, B = ${B}<br>
     <small>${tt('dh_eve_brute', 'Перебором найдёт a за')} ${tries} ${tt('dh_steps', 'шаг(ов)')} — ${tt('dh_eve_small', 'на маленьких числах это легко')}</small>`;
  document.getElementById('dhResult').innerHTML = sA === sB
    ? `<span class="dh-match">${tt('dh_equal', 'Общий секрет совпал')}: <b>${sA}</b></span>
       <span class="text-muted">${tt('dh_why', 'потому что (5ᵇ)ᵃ = (5ᵃ)ᵇ = 5ᵃᵇ mod 23. Секреты a и b по сети не передавались.')}</span>`
    : '';
}

function dhKeyRow(label, hex, cls = '') {
  return `<div class="dh-k ${cls}"><span>${label}</span><code title="${hex}">${m3short(hex, 14)}</code></div>`;
}

async function dhReal(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/ecdh/demo', { message: document.getElementById('dhMsg').value });
    const priv = tt('dh_priv', 'приватный (не покидает устройство)'), pub = tt('dh_pub', 'открытый (отправлен)');
    const shared = tt('dh_shared', 'общий секрет X25519'), aes = tt('dh_aes', 'ключ AES-256 (HKDF)');
    document.getElementById('dhRealOut').innerHTML = `
      <div class="dh-real-grid">
        <div class="dh-col dh-alice"><h4>Алиса</h4>
          ${dhKeyRow(priv, d.alice.private, 'is-secret')}${dhKeyRow(pub, d.alice.public)}
          ${dhKeyRow(shared, d.alice.shared, 'is-shared')}${dhKeyRow(aes, d.alice.aes_key, 'is-shared')}
          <div class="dh-step">${tt('dh_encrypts', 'Шифрует AES-256-GCM')}: «${escH(d.message)}»</div></div>
        <div class="dh-col dh-mid"><h4>${tt('dh_wire_short', 'Канал')}</h4>
          ${dhKeyRow('A →', d.alice.public)}${dhKeyRow('← B', d.bob.public)}
          ${dhKeyRow(tt('dh_ct', 'шифротекст →'), d.ciphertext)}
          <div class="dh-eve-box">${tt('dh_eve_real', 'Ева пробует расшифровать со своим ключом')}:
            <b class="${d.eve.decrypt_ok ? 'dh-bad' : 'dh-good'}">${d.eve.decrypt_ok ? tt('dh_eve_win', 'получилось?!') : tt('dh_eve_fail', 'ошибка — тег AES-GCM не сошёлся')}</b></div></div>
        <div class="dh-col dh-bob"><h4>Боб</h4>
          ${dhKeyRow(priv, d.bob.private, 'is-secret')}${dhKeyRow(pub, d.bob.public)}
          ${dhKeyRow(shared, d.bob.shared, 'is-shared')}${dhKeyRow(aes, d.bob.aes_key, 'is-shared')}
          <div class="dh-step">${tt('dh_decrypts', 'Расшифровал')}: «<b>${escH(d.decrypted)}</b>»</div></div>
      </div>
      <div class="dh-verdict ${d.equal ? 'ok' : ''}">${d.equal
        ? tt('dh_real_ok', 'Секреты Алисы и Боба совпали бит в бит, хотя по каналу шли только открытые ключи. Чтобы получить секрет, Еве нужно решить задачу дискретного логарифма на эллиптической кривой — около 2¹²⁸ операций.')
        : 'Ошибка'}</div>`;
  });
}


// ═════════════ 3. Проверка пароля на утечку ═════════════
async function pwLeakCount(password) {
  const sha1 = (await m3sha('SHA-1', new TextEncoder().encode(password))).toUpperCase();
  const prefix = sha1.slice(0, 5), suffix = sha1.slice(5);
  const r = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'Add-Padding': 'true' } });
  if (!r.ok) throw new Error(`HIBP: HTTP ${r.status}`);
  const text = await r.text();
  let count = 0, total = 0;
  for (const line of text.split('\n')) {
    const [suf, n] = line.trim().split(':');
    if (!suf) continue;
    if (+n > 0) total++;
    if (suf === suffix) count = +n;
  }
  return { sha1, prefix, suffix, count, total };
}

async function pwLeakCheck(btn) {
  const pw = document.getElementById('pwLeakInput').value;
  const out = document.getElementById('pwLeakOut');
  if (!pw) { out.innerHTML = ''; return; }
  await withBtn(btn, async () => {
    try {
      const r = await pwLeakCount(pw);
      const verdict = r.count
        ? `<div class="pw-leak-verdict bad">${tt('pw_leak_bad', 'Этот пароль найден в утечках')} <b>${r.count.toLocaleString('ru-RU')}</b> ${tt('pw_leak_times', 'раз. Не используйте его нигде.')}</div>`
        : `<div class="pw-leak-verdict good">${tt('pw_leak_good', 'В известных утечках не найден.')}</div>`;
      out.innerHTML = verdict + `
        <ol class="pw-leak-steps">
          <li>${tt('pw_leak_s1', 'Браузер посчитал SHA-1 пароля')}: <code><b>${r.prefix}</b>${r.suffix}</code></li>
          <li>${tt('pw_leak_s2', 'В интернет ушли только первые 5 символов')}: <code><b>${r.prefix}</b></code></li>
          <li>${tt('pw_leak_s3', 'Сервис вернул все хэши с таким началом')}: <b>${r.total}</b> ${tt('pw_leak_s3b', 'шт. — ваш пароль среди них не выделен')}</li>
          <li>${tt('pw_leak_s4', 'Сравнение остатка хэша произошло в вашем браузере')}</li>
        </ol>`;
    } catch (e) {
      out.innerHTML = `<div class="pw-leak-verdict">${tt('pw_leak_offline', 'Нет связи с сервисом проверки (нужен интернет)')}: ${escH(e.message)}</div>`;
    }
  });
}


// ═════════════ 4. Неизменяемый журнал ═════════════
let chainData = null;

function chainRender(v, simulated) {
  const st = document.getElementById('chainStatus');
  if (!st || !chainData) return;
  const ok = v.ok;
  st.className = 'chain-status ' + (ok ? 'ok' : 'bad');
  st.innerHTML = ok
    ? `<b>${tt('chain_ok', 'Цепочка цела')}</b> · ${v.count} ${tt('chain_records', 'записей проверено')} · ${tt('chain_head', 'последний хэш')} <code>${m3short(v.head, 8)}</code>`
    : `<b>${simulated ? tt('chain_sim_bad', 'Подделка обнаружена') : tt('chain_bad', 'Цепочка нарушена!')}</b> · ${tt('chain_at', 'на записи')} #${v.broken_at}
       (${v.reason === 'link' ? tt('chain_reason_link', 'пропала предыдущая запись') : tt('chain_reason_hash', 'содержимое изменено')}) ·
       ${tt('chain_affected', 'под подозрением')}: ${v.affected}`;
  document.getElementById('chainTrack').innerHTML = chainData.records.map(r => {
    const broken = !ok && r.id >= v.broken_at;
    const who = r.username || r.actor || 'system';
    return `<div class="chain-block ${broken ? 'is-broken' : ''} ${simulated && r.id === simulated ? 'is-target' : ''}">
      <div class="chain-id">#${r.id}</div>
      <div class="chain-ev">${escH(r.event)}</div>
      <div class="chain-who">${escH(who)}</div>
      <div class="chain-h"><span>prev</span><code>${r.prev_hash.slice(0, 8)}</code></div>
      <div class="chain-h"><span>hash</span><code>${r.hash.slice(0, 8)}</code></div>
    </div>`;
  }).join('<span class="chain-link" aria-hidden="true"></span>');
}

async function chainLoad(btn) {
  if (!document.getElementById('chainStatus')) return;
  const run = async () => { chainData = await jsonApi('/api/admin/chain'); chainRender(chainData.verify); };
  if (btn) await withBtn(btn, run); else { try { await run(); } catch (e) {} }
}

async function chainAttack(kind, btn) {
  if (!chainData || chainData.records.length < 3) return chainLoad(btn);
  const target = chainData.records[Math.floor(chainData.records.length / 2)];
  await withBtn(btn, async () => {
    const body = kind === 'delete' ? { id: target.id, delete: true } : { id: target.id, detail: 'ничего не было' };
    const d = await jsonApi('/api/admin/chain/simulate', body);
    chainRender(d.verify, target.id);
    toast(kind === 'delete'
      ? `${tt('chain_toast_del', 'Симуляция: удалена запись')} #${target.id}`
      : `${tt('chain_toast_edit', 'Симуляция: изменён текст записи')} #${target.id}`, 'warning');
  });
}
