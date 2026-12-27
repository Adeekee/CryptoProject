/**
 * features.js — криптоанализ, стеганография, записки, криптоквест, тест, ведомость.
 * Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
 */
'use strict';

const LANG = () => (typeof currentLang !== 'undefined' ? currentLang : 'ru');

// Вызывается из switchTab() в app.js
function onTabOpen(tab) {
  if (tab === 'ctf') ctfLoad();
  if (tab === 'quiz') qzLoadHistory();
  if (tab === 'notes') ntLoad();
  if (tab === 'admin') loadGradebook();
  if (tab === 'stego') stUpdateCapacity();
}

// ═════════════ Общие помощники Web Crypto ═════════════
const enc = new TextEncoder(), dec = new TextDecoder();
const b64e = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64url = buf => b64e(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64urlDecode = s => b64d(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));

function needSubtle() {
  if (!window.crypto || !crypto.subtle) {
    throw new Error(tt('err_no_webcrypto', 'Web Crypto недоступен: откройте сайт по адресу http://127.0.0.1:8000 или по HTTPS'));
  }
}

async function pbkdf2Key(password, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function logClientOp(operation, detail) {
  try { await fetch('/api/activity/client', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ operation, detail }) }); } catch (e) {}
}

// ═══════════════════════════════════════════════════════════════
//  1. КРИПТОАНАЛИЗ
// ═══════════════════════════════════════════════════════════════
async function caSample(cipher) {
  const lang = document.getElementById('caLang').value || (LANG() === 'kk' ? 'kk' : 'ru');
  const d = await jsonApi(`/api/cryptanalysis/sample?lang=${lang}&cipher=${cipher}`);
  document.getElementById('caText').value = d.text;
  document.getElementById('caLang').value = d.lang;
  document.getElementById('caResult').innerHTML = '';
}

function caBody(extra = {}) {
  return { text: document.getElementById('caText').value, lang: document.getElementById('caLang').value || null, ...extra };
}

function freqChart(table, highlight = 3) {
  const max = Math.max(...table.map(r => Math.max(r.observed, r.expected)), 1);
  const top = [...table].sort((a, b) => b.observed - a.observed).slice(0, highlight).map(r => r.letter);
  return `<div class="freq-chart">${table.map(r => `
    <div class="freq-col ${top.includes(r.letter) ? 'top' : ''}" title="${r.letter}: ${r.observed}% (${tt('ca_expected', 'норма')} ${r.expected}%)">
      <div class="freq-bars"><span class="obs" style="height:${r.observed / max * 100}%"></span><span class="exp" style="height:${r.expected / max * 100}%"></span></div>
      <div class="lbl">${r.letter}</div></div>`).join('')}</div>
    <div class="freq-legend"><span><i style="background:var(--accent)"></i>${tt('ca_observed', 'в шифротексте')}</span><span><i style="background:var(--text-muted);opacity:.45"></i>${tt('ca_norm', 'норма языка')}</span></div>`;
}

const LANG_NAMES = { ru: 'Русский', kk: 'Қазақша', en: 'English' };

async function caFrequency(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/cryptanalysis/frequency', caBody());
    const top = [...d.table].sort((a, b) => b.observed - a.observed).slice(0, 5);
    document.getElementById('caResult').innerHTML = `
      <div class="card"><div class="card-title"><span class="icon">📊</span> ${tt('ca_freq_title', 'Частоты букв')} · ${LANG_NAMES[d.lang]} · ${d.letters} ${tt('ca_letters', 'букв')}</div>
        ${freqChart(d.table)}
        <div class="ca-steps">
          <div class="ca-step">${tt('ca_top', 'Самые частые буквы')}<b>${top.map(r => r.letter.toUpperCase()).join(' ')}</b></div>
          <div class="ca-step">${tt('ca_ic', 'Индекс совпадений')}<b>${d.ic}</b>${tt('ca_ic_hint', '≈0.055 — обычный текст или Цезарь; ближе к 0.024–0.038 — Виженер')}</div>
        </div></div>`;
  });
}

async function caCaesar(btn) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/cryptanalysis/caesar', caBody());
    document.getElementById('caResult').innerHTML = `
      <div class="card"><div class="card-title"><span class="icon">🏛️</span> ${tt('ca_caesar_done', 'Цезарь взломан')}</div>
        <div class="ca-steps">
          <div class="ca-step">${tt('ca_lang', 'Язык')}<b>${LANG_NAMES[d.lang]}</b>${tt('ca_alphabet', 'алфавит')}: ${d.alphabet_size}</div>
          <div class="ca-step">${tt('ca_shift', 'Найденный сдвиг')}<b>${d.shift}</b>${tt('ca_tried', 'перебрано вариантов')}: ${d.alphabet_size}</div>
          <div class="ca-step">χ² ${tt('ca_best', 'лучшего варианта')}<b>${d.candidates[0].chi2}</b>${tt('ca_next', 'следующий')}: ${d.candidates[1].chi2}</div>
        </div>
        <label class="form-label">${tt('ca_plain', 'Открытый текст')}</label>
        <div class="ca-plain">${escH(d.plaintext)}</div>
        <div class="acc-grid" style="margin-top:1rem">
          <div><label class="form-label">${tt('ca_before', 'Частоты шифротекста')}</label>${freqChart(d.frequencies)}</div>
          <div><label class="form-label">${tt('ca_after', 'После обратного сдвига — совпадает с языком')}</label>${freqChart(d.plain_frequencies)}</div>
        </div>
        <details class="details-spoiler" style="margin-top:1rem"><summary>${tt('ca_candidates', 'Топ-6 кандидатов по χ²')}</summary>
          <table class="mini-table"><tr><th>${tt('ca_shift_short', 'Сдвиг')}</th><th>χ²</th><th>${tt('ca_preview', 'Начало текста')}</th></tr>
          ${d.candidates.map((c, i) => `<tr ${i === 0 ? 'class="ic-row chosen"' : ''}><td>${c.shift}</td><td>${c.chi2}</td><td>${escH(c.preview)}</td></tr>`).join('')}</table>
        </details></div>`;
  });
}

async function caVigenere(btn, forceLength) {
  await withBtn(btn, async () => {
    const d = await jsonApi('/api/cryptanalysis/vigenere', caBody(forceLength ? { force_length: forceLength } : {}));
    const maxIc = Math.max(...d.trials.map(t => t.ic));
    document.getElementById('caResult').innerHTML = `
      <div class="card"><div class="card-title"><span class="icon">🗝️</span> ${tt('ca_vig_done', 'Виженер взломан')}</div>
        <div class="ca-steps">
          <div class="ca-step">1. ${tt('ca_step1', 'IC шифротекста')}<b>${d.ic_cipher}</b>${tt('ca_step1b', 'язык')} ${d.ic_language} · ${tt('ca_random', 'случайный')} ${d.ic_random}</div>
          <div class="ca-step">2. ${tt('ca_step2', 'Длина ключа')}<b>${d.key_length}</b>${d.forced ? tt('ca_forced', 'выбрана вручную') : tt('ca_auto', 'по индексу совпадений')}</div>
          <div class="ca-step">3. ${tt('ca_step3', 'Каждый столбец — как Цезарь')}<b>χ²</b>${d.key_length} ${tt('ca_columns', 'столбцов')}</div>
        </div>
        <label class="form-label">${tt('ca_key', 'Найденный ключ')}</label>
        <div><span class="ca-key">${escH(d.key)}</span></div>
        <label class="form-label" style="margin-top:1rem">${tt('ca_plain', 'Открытый текст')}</label>
        <div class="ca-plain">${escH(d.plaintext)}</div>
        <label class="form-label" style="margin-top:1rem">${tt('ca_ic_table', 'Индекс совпадений для каждой длины ключа — нажмите на строку, чтобы попробовать другую длину')}</label>
        <table class="mini-table"><tr><th>L</th><th>IC</th><th style="width:55%"></th><th>χ²</th></tr>
          ${d.trials.map(t => `<tr class="ic-row ${t.length === d.key_length ? 'chosen' : ''}" onclick="caVigenere(null, ${t.length})">
            <td>${t.length}</td><td class="mono">${t.ic}</td><td><div class="ic-bar" style="width:${t.ic / maxIc * 100}%"></div></td><td class="mono">${t.chi2}</td></tr>`).join('')}
        </table></div>`;
  });
}

// ═══════════════════════════════════════════════════════════════
//  2. СТЕГАНОГРАФИЯ (LSB + AES-256-GCM, всё в браузере)
//  Формат: "STG1" | флаг (1 байт: 1 = зашифровано) | длина (4 байта BE) | данные
//  Зашифрованные данные: соль(16) | IV(12) | AES-GCM(шифротекст + тег 16)
// ═══════════════════════════════════════════════════════════════
const STG_MAGIC = [0x53, 0x54, 0x47, 0x31];
let stSampleCanvas = null;

async function fileToImageData(file) {
  const bmp = await createImageBitmap(file, { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
  let w = bmp.width, h = bmp.height;
  const scale = Math.min(1, 1600 / Math.max(w, h));
  w = Math.round(w * scale); h = Math.round(h * scale);
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  const ctx = c.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bmp, 0, 0, w, h);
  return ctx.getImageData(0, 0, w, h);
}

function stMakeSample() {
  const c = document.createElement('canvas'); c.width = 640; c.height = 360;
  const g = c.getContext('2d');
  const gr = g.createLinearGradient(0, 0, 640, 360);
  gr.addColorStop(0, '#312e81'); gr.addColorStop(0.55, '#4f46e5'); gr.addColorStop(1, '#0e7490');
  g.fillStyle = gr; g.fillRect(0, 0, 640, 360);
  for (let i = 0; i < 40; i++) { g.fillStyle = `rgba(255,255,255,${Math.random() * 0.12})`; g.beginPath(); g.arc(Math.random() * 640, Math.random() * 360, Math.random() * 40, 0, 7); g.fill(); }
  g.fillStyle = '#fff'; g.font = 'bold 40px Inter, sans-serif'; g.fillText('🔐 CryptoLab', 40, 90);
  g.font = '20px Inter, sans-serif'; g.fillStyle = 'rgba(255,255,255,.8)'; g.fillText('InfAI-24-1 · Korkyt Ata University', 42, 130);
  return c;
}

function stUseSample() {
  stSampleCanvas = stMakeSample();
  const drop = document.getElementById('stCover').closest('.file-drop');
  drop.querySelector('.file-selected-name').textContent = '✓ CryptoLab 640×360';
  stUpdateCapacity();
}

function stUpdateCapacity() {
  const el = document.getElementById('stCapacity');
  if (!el) return;
  const bytes = enc.encode(document.getElementById('stMessage').value).length;
  const enc_ = document.getElementById('stPassword').value ? 28 + 16 : 0;
  el.textContent = `${tt('st_msg_size', 'Размер сообщения')}: ${bytes + enc_ + 9} ${tt('bytes', 'байт')}` +
    (stSampleCanvas ? ` · ${tt('st_capacity', 'вместимость')} 640×360: ${Math.floor(640 * 360 * 3 / 8)} ${tt('bytes', 'байт')}` : '');
}

async function stEmbed(btn) {
  await withBtn(btn, async () => {
    needSubtle();
    const file = document.getElementById('stCover').files[0];
    let img;
    if (file) img = await fileToImageData(file);
    else {
      if (!stSampleCanvas) stUseSample();
      img = stSampleCanvas.getContext('2d').getImageData(0, 0, 640, 360);
    }
    const original = new ImageData(new Uint8ClampedArray(img.data), img.width, img.height);
    const msg = document.getElementById('stMessage').value;
    if (!msg) throw new Error(tt('st_empty', 'Введите сообщение'));
    const pwd = document.getElementById('stPassword').value;
    let data = enc.encode(msg), flag = 0;
    if (pwd) {
      const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await pbkdf2Key(pwd, salt), data));
      data = new Uint8Array([...salt, ...iv, ...ct]); flag = 1;
    }
    const payload = new Uint8Array(9 + data.length);
    payload.set(STG_MAGIC, 0); payload[4] = flag;
    new DataView(payload.buffer).setUint32(5, data.length);
    payload.set(data, 9);
    const capacity = Math.floor(img.width * img.height * 3 / 8);
    if (payload.length > capacity) throw new Error(`${tt('st_too_big', 'Сообщение не помещается')}: ${payload.length} > ${capacity}`);

    const px = img.data;
    for (let i = 3; i < px.length; i += 4) px[i] = 255;   // без прозрачности: иначе браузер исказит младшие биты
    for (let i = 3; i < original.data.length; i += 4) original.data[i] = 255;
    let bit = 0; const totalBits = payload.length * 8;
    for (let p = 0; p < px.length && bit < totalBits; p += 4) {
      for (let ch = 0; ch < 3 && bit < totalBits; ch++, bit++) {
        const b = (payload[bit >> 3] >> (7 - (bit & 7))) & 1;
        px[p + ch] = (px[p + ch] & 0xFE) | b;
      }
    }
    let changed = 0, maxDiff = 0;
    for (let i = 0; i < px.length; i += 4) {
      for (let ch = 0; ch < 3; ch++) { const x = Math.abs(px[i + ch] - original.data[i + ch]); maxDiff = Math.max(maxDiff, x); if (x) changed++; }
    }
    // Увеличенный фрагмент левого верхнего угла (там лежат данные): изменённые пиксели — красные
    const zw = Math.min(img.width, 48), zh = Math.min(img.height, 27);
    const diff = new ImageData(zw, zh);
    for (let y = 0; y < zh; y++) for (let x = 0; x < zw; x++) {
      const i = (y * img.width + x) * 4, o = (y * zw + x) * 4;
      const d = px[i] !== original.data[i] || px[i + 1] !== original.data[i + 1] || px[i + 2] !== original.data[i + 2];
      diff.data[o] = d ? 255 : px[i] * 0.35; diff.data[o + 1] = d ? 40 : px[i + 1] * 0.35; diff.data[o + 2] = d ? 70 : px[i + 2] * 0.35; diff.data[o + 3] = 255;
    }
    const toCanvas = d => { const c = document.createElement('canvas'); c.width = d.width; c.height = d.height; c.getContext('2d').putImageData(d, 0, 0); return c; };
    const stegoCanvas = toCanvas(img);
    const blob = await new Promise(r => stegoCanvas.toBlob(r, 'image/png'));
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = 'secret.png'; a.click();

    document.getElementById('stEmbedResult').innerHTML = `
      <div class="card" style="margin-top:1.25rem"><div class="card-title"><span class="icon">✅</span> ${tt('st_done', 'Сообщение спрятано — файл secret.png скачан')}</div>
        <div class="ca-steps">
          <div class="ca-step">${tt('st_used', 'Использовано')}<b>${payload.length} / ${capacity}</b>${tt('bytes', 'байт')} (${(payload.length / capacity * 100).toFixed(2)}%)</div>
          <div class="ca-step">${tt('st_changed', 'Изменено значений цвета')}<b>${changed}</b>${tt('st_of_bits', 'из записанных бит')}: ${totalBits}</div>
          <div class="ca-step">${tt('st_maxdiff', 'Максимальное изменение цвета')}<b>${maxDiff}/255</b>${tt('st_invisible', 'невидимо для глаза')}</div>
          <div class="ca-step">${tt('st_cipher', 'Шифрование')}<b>${flag ? 'AES-256-GCM' : '—'}</b>${flag ? 'PBKDF2-SHA256 × 150 000' : tt('st_plain', 'без пароля — открытый текст')}</div>
        </div>
        <div class="stego-compare" id="stCompare"></div>
        <a class="btn btn-success" style="margin-top:1rem" href="${url}" download="secret.png">⬇ secret.png</a></div>`;
    const cmp = document.getElementById('stCompare');
    [[toCanvas(original), tt('st_orig', 'Оригинал')], [stegoCanvas, tt('st_stego', 'С секретом')], [toCanvas(diff), tt('st_diff', 'Где изменились биты (красный)')]].forEach(([c, cap], k) => {
      if (k === 2) c.className = 'zoom';
      const f = document.createElement('figure'); f.appendChild(c); const fc = document.createElement('figcaption'); fc.textContent = cap; f.appendChild(fc); cmp.appendChild(f);
    });
    logClientOp('stego_embed', `${payload.length} B · ${flag ? 'AES-GCM' : 'plain'}`);
  });
}

async function stExtract(btn) {
  await withBtn(btn, async () => {
    const file = document.getElementById('stStego').files[0];
    if (!file) throw new Error(tt('st_choose', 'Выберите PNG-файл'));
    const img = await fileToImageData(file);
    const px = img.data;
    const readBytes = (startBit, n) => {
      const out = new Uint8Array(n);
      for (let k = 0; k < n * 8; k++) {
        const bit = startBit + k, p = Math.floor(bit / 3) * 4 + (bit % 3);
        if (p >= px.length) throw new Error(tt('st_nothing', 'В картинке нет скрытого сообщения'));
        out[k >> 3] |= (px[p] & 1) << (7 - (k & 7));
      }
      return out;
    };
    const head = readBytes(0, 9);
    if (!STG_MAGIC.every((v, i) => head[i] === v)) throw new Error(tt('st_nothing', 'В картинке нет скрытого сообщения'));
    const len = new DataView(head.buffer).getUint32(5);
    if (len > px.length) throw new Error(tt('st_nothing', 'В картинке нет скрытого сообщения'));
    let data = readBytes(72, len), text;
    if (head[4] === 1) {
      needSubtle();
      const pwd = document.getElementById('stPassword2').value;
      if (!pwd) throw new Error(tt('st_need_pwd', 'Сообщение зашифровано — введите пароль'));
      try {
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(16, 28) }, await pbkdf2Key(pwd, data.slice(0, 16)), data.slice(28));
        text = dec.decode(pt);
      } catch (e) { throw new Error(tt('st_bad_pwd', 'Неверный пароль: тег AES-GCM не сошёлся')); }
    } else text = dec.decode(data);
    setResultBox('stExtractResult', 'success', `<b>🔓 ${tt('st_found', 'Найдено сообщение')} (${len} ${tt('bytes', 'байт')}${head[4] ? ', AES-256-GCM' : ''}):</b><div class="note-page-text">${escH(text)}</div>`);
    logClientOp('stego_extract', `${len} B`);
  });
}

// ═══════════════════════════════════════════════════════════════
//  3. САМОУНИЧТОЖАЮЩИЕСЯ ЗАПИСКИ
// ═══════════════════════════════════════════════════════════════
async function noteKey(rawKey, password, salt) {
  let material = rawKey;
  if (password) {   // итоговый ключ = SHA-256(ключ из ссылки ‖ PBKDF2(пароль))
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' }, base, 256));
    material = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...rawKey, ...bits])));
  }
  return crypto.subtle.importKey('raw', material, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function ntCreate(btn) {
  await withBtn(btn, async () => {
    needSubtle();
    const text = document.getElementById('ntText').value;
    if (!text.trim()) throw new Error(tt('nt_empty', 'Напишите текст записки'));
    const pwd = document.getElementById('ntPassword').value;
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const salt = pwd ? crypto.getRandomValues(new Uint8Array(16)) : null;
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await noteKey(raw, pwd, salt), enc.encode(text));
    const d = await jsonApi('/api/notes', {
      ciphertext: b64e(ct), iv: b64e(iv), salt: salt ? b64e(salt) : null, has_password: !!pwd,
      ttl: document.getElementById('ntTtl').value, label: document.getElementById('ntLabel').value,
    });
    const link = `${location.origin}/note/${d.id}#${b64url(raw)}`;
    document.getElementById('ntText').value = '';
    document.getElementById('ntResult').innerHTML = `
      <div class="note-link"><span>🔗</span><input id="ntLinkInput" readonly value="${escH(link)}">
        <button class="btn btn-success btn-sm" onclick="copyToClipboard(document.getElementById('ntLinkInput').value, this)">${tt('copy', 'Копировать')}</button></div>
      <div class="note-split">
        <div><b>📤 ${tt('nt_server_got', 'Сервер получил')}</b><span class="mono">ciphertext: ${b64e(ct).slice(0, 48)}…<br>iv: ${b64e(iv)}</span></div>
        <div><b>🔑 ${tt('nt_only_you', 'Только в ссылке (после #)')}</b><span class="mono">key: ${b64url(raw)}</span></div>
      </div>
      <p class="text-muted" style="font-size:0.78rem;margin-top:0.5rem">${tt('nt_link_note', 'Отправьте ссылку получателю. Откройте её сами — и записка исчезнет.')}${pwd ? ' ' + tt('nt_pwd_sep', 'Пароль передайте отдельно.') : ''}</p>`;
    document.getElementById('ntLinkInput').select();
    ntLoad();
  });
}

async function ntLoad() {
  const t = document.getElementById('ntTable');
  if (!t) return;
  const d = await jsonApi('/api/notes/mine');
  const st = { waiting: `<span class="ev warn">⏳ ${tt('nt_waiting', 'ждёт')}</span>`, read: `<span class="ev good">🔥 ${tt('nt_read', 'прочитана')}</span>`, expired: `<span class="ev">⌛ ${tt('nt_expired', 'истекла')}</span>` };
  t.innerHTML = d.notes.length ? `<tr><th>${tt('nt_label_short', 'Пометка')}</th><th>${tt('status', 'Статус')}</th><th>${tt('nt_when', 'Когда')}</th><th></th></tr>` +
    d.notes.map(n => `<tr><td>${escH(n.label || n.id_short)} ${n.has_password ? '🔑' : ''}</td><td>${st[n.status]}</td>
      <td style="font-size:0.74rem">${n.status === 'read' ? `${fmtTs(n.read_at)}<br>IP ${escH(n.reader_ip || '')}` : `${tt('nt_until', 'до')} ${fmtTs(n.expires_at)}`}</td>
      <td><button class="btn btn-secondary btn-sm" onclick="ntDelete('${n.id}')">🗑</button></td></tr>`).join('')
    : `<tr><td class="text-muted">${tt('nt_none', 'Записок пока нет')}</td></tr>`;
}

async function ntDelete(id) { await jsonApi(`/api/notes/${id}`, undefined, 'DELETE'); ntLoad(); }

// ═══════════════════════════════════════════════════════════════
//  4. КРИПТОКВЕСТ
// ═══════════════════════════════════════════════════════════════
let CTF = null, ctfOpen = null;
const LEVELS = { 1: ['ctf_lvl1', 'Новичок'], 2: ['ctf_lvl2', 'Исследователь'], 3: ['ctf_lvl3', 'Эксперт'], 4: ['ctf_lvl4', 'Мастер'] };

// Линейные иконки заданий (в стиле бокового меню)
const CTF_ICO = {
  caesar_hello: '<path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v5h-5"/><path d="M9 15l3-7 3 7M10.2 12.5h3.6"/>',
  base64: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M14 5l-4 14"/>',
  avalanche: '<path d="M2 12c2-3 4-3 6 0s4 3 6 0 4-3 6 0"/><path d="M2 18c2-3 4-3 6 0s4 3 6 0 4-3 6 0"/><path d="M2 6c2-3 4-3 6 0s4 3 6 0 4-3 6 0"/>',
  caesar_ru: '<path d="M3 3v18h18"/><path d="M7 16V9M12 16V5M17 16v-4"/>',
  vigenere_en: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M16 6l3 3M14 8l2 2"/>',
  fernet: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><circle cx="12" cy="16" r="1.3"/>',
  hmac: '<circle cx="12" cy="9" r="5"/><path d="M8.5 13 7 21l5-2.5L17 21l-1.5-8"/>',
  hash_dict: '<path d="M4 4.5A2.5 2.5 0 0 1 6.5 2H20v17H6.5A2.5 2.5 0 0 0 4 21.5z"/><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M9 7h7M9 11h5"/>',
  vigenere_ru: '<circle cx="11" cy="11" r="7"/><path d="m21 21-5-5"/><path d="M8.5 11h5M11 8.5v5"/>',
  stego: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-5-5L5 21"/>',
  rsa_toy: '<rect x="4" y="2" width="16" height="20" rx="2"/><path d="M8 6h8M8 11h.01M12 11h.01M16 11h.01M8 15h.01M12 15h.01M16 15v3M8 18h4"/>',
  signature: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  dh_eve: '<circle cx="5" cy="12" r="3"/><circle cx="19" cy="12" r="3"/><path d="M8 12h8"/><path d="M12 4a4 4 0 0 1 4 4M12 4a4 4 0 0 0-4 4"/><circle cx="12" cy="4" r="1"/>',
  chain_forgery: '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
  kanon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12h6M12 9v6"/>',
};
const ctfSvg = (id, size = 22) => `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${CTF_ICO[id] || '<circle cx="12" cy="12" r="9"/>'}</svg>`;
const CTF_CHECK = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 5 5 9-10"/></svg>';

// Достижения: считаются по тем же данным, что и карточки
function ctfBadges() {
  const ch = CTF.challenges, solved = ch.filter(c => c.solved);
  const lvlDone = lv => ch.filter(c => c.level === lv).every(c => c.solved);
  const list = [
    ['first', tt('ach_first', 'Первый флаг'), tt('ach_first_d', 'Решите любое задание'), solved.length >= 1],
    ['clean', tt('ach_clean', 'Без подсказок'), tt('ach_clean_d', '3 задания без подсказки'), solved.filter(c => !c.hint_used).length >= 3],
    ['blood', tt('ach_blood', 'Первая кровь'), tt('ach_blood_d', 'Решите задание раньше всех'), ch.some(c => c.first_blood && c.first_blood === CTF.username)],
    ['l1', tt('ctf_lvl1', 'Новичок'), tt('ach_level_d', 'Все задания уровня'), lvlDone(1)],
    ['l2', tt('ctf_lvl2', 'Исследователь'), tt('ach_level_d', 'Все задания уровня'), lvlDone(2)],
    ['l3', tt('ctf_lvl3', 'Эксперт'), tt('ach_level_d', 'Все задания уровня'), lvlDone(3)],
    ['l4', tt('ctf_lvl4', 'Мастер'), tt('ach_level_d', 'Все задания уровня'), lvlDone(4)],
    ['all', tt('ach_all', 'Криптограф'), tt('ach_all_d', 'Все задания квеста'), solved.length === ch.length],
  ];
  const got = list.filter(b => b[3]).length;
  document.getElementById('ctfBadges').innerHTML =
    `<span class="ctf-badges-label">${tt('ach_title', 'Достижения')} ${got}/${list.length}</span>` +
    list.map(b => `<span class="ctf-badge ${b[3] ? 'on' : ''}" title="${escH(b[2])}">${b[3] ? '★' : '☆'} ${escH(b[1])}</span>`).join('');
}

async function ctfLoad() {
  CTF = await jsonApi(`/api/ctf/challenges?lang=${LANG()}`);
  document.getElementById('ctfPoints').textContent = `${CTF.points}`;
  document.getElementById('ctfSolved').textContent = `${CTF.solved}/${CTF.total}`;
  document.getElementById('ctfBar').style.width = `${CTF.points / CTF.max * 100}%`;
  ctfBadges();
  ctfRender();
  ctfLeaders();
}

function ctfRender() {
  const grid = document.getElementById('ctfGrid');
  const levels = [...new Set(CTF.challenges.map(c => c.level))].sort();
  grid.innerHTML = levels.map(lv => {
    const items = CTF.challenges.filter(c => c.level === lv);
    const done = items.filter(c => c.solved).length;
    const cards = items.map(c => `
      <button type="button" class="ctf-card lvl-${lv} ${c.solved ? 'solved' : ''} ${ctfOpen === c.id ? 'open' : ''} ${c.id === CTF.justSolved ? 'just' : ''}" onclick="ctfToggle('${c.id}')" aria-expanded="${ctfOpen === c.id}">
        <div class="ctf-card-head"><span class="ctf-card-ico">${c.solved ? CTF_CHECK : ctfSvg(c.id)}</span><span class="ctf-pts">${c.solved ? '+' + c.earned : c.points}</span></div>
        <div class="ctf-card-title">${escH(c.title)}</div>
        <div class="ctf-card-meta">${c.solvers} ${tt('ctf_solvers', 'решили')}${c.first_blood ? ` · ${tt('ctf_first_short', 'первым')}: ${escH(c.first_blood)}` : ''}${c.hint_used && !c.solved ? ` · ${tt('ctf_hint_used', 'с подсказкой')}` : ''}</div>
      </button>`).join('');
    const openC = items.find(c => c.id === ctfOpen);
    return `<div class="ctf-level-title lvl-${lv}"><i></i>${tt(LEVELS[lv][0], LEVELS[lv][1])} · ${items[0].points} ${tt('ctf_pts', 'очков')}
        <span class="ctf-level-count">${done}/${items.length}</span>${lv === 4 ? `<span class="ctf-new">${tt('ctf_new', 'новое')}</span>` : ''}</div>
      <div class="ctf-grid">${cards}</div>${openC ? ctfDetail(openC) : ''}`;
  }).join('');
}

function ctfNextId(fromId) {
  const ch = CTF.challenges, i = ch.findIndex(c => c.id === fromId);
  const after = ch.slice(i + 1).concat(ch.slice(0, i)).find(c => !c.solved);
  return after ? after.id : null;
}

function ctfDetail(c) {
  const toolNames = { theory: tt('tab_theory', 'Теория'), sha: 'SHA-256', fernet: 'Fernet', hmac: 'HMAC', cryptanalysis: tt('tab_cryptanalysis', 'Криптоанализ'),
    stego: tt('tab_stego', 'Стеганография'), verify: tt('tab_verify', 'Проверить документ'), ecdh: tt('tab_ecdh', 'Обмен ключами'), account: tt('tab_account', 'Аккаунт') };
  const next = c.solved ? ctfNextId(c.id) : null;
  return `<div class="ctf-detail lvl-${c.level}" id="ctfDetail">
    <div class="card-title" style="margin-bottom:0.5rem"><span class="ctf-detail-ico">${ctfSvg(c.id, 20)}</span> ${escH(c.title)} <span class="ctf-pts" style="margin-left:auto">${c.points}</span></div>
    <div class="ctf-detail-text">${c.text}</div>
    ${c.solved ? `<div class="ctf-solved-row"><span><b>${tt('ctf_done', 'Решено!')}</b> +${c.earned}</span>
        ${next ? `<button class="btn btn-primary btn-sm" onclick="ctfToggle('${next}')">${tt('ctf_next', 'Следующее задание')}</button>` : `<span>${tt('ctf_all_done', 'Все задания решены!')}</span>`}</div>` : `
    <div class="ctf-answer-row">
      <input class="form-input" id="ctfAnswer" placeholder="${tt('ctf_flag_ph', 'Ваш ответ / флаг')}" onkeydown="if(event.key==='Enter')ctfSubmit('${c.id}', this.nextElementSibling)">
      <button class="btn btn-primary" onclick="ctfSubmit('${c.id}', this)">${tt('ctf_check', 'Проверить')}</button>
    </div>`}
    <div class="btn-group" style="margin-top:0.75rem">
      ${c.tool ? `<button class="btn btn-secondary btn-sm" onclick="switchTab('${c.tool}')">${tt('ctf_open_tool', 'Открыть инструмент')}: ${toolNames[c.tool] || c.tool}</button>` : ''}
      ${!c.hint && !c.solved ? `<button class="btn btn-secondary btn-sm" onclick="ctfHint('${c.id}', this)">${tt('ctf_hint', 'Подсказка (−30 %)')}</button>` : ''}
    </div>
    ${c.hint ? `<div class="ctf-hint"><b>${tt('ctf_hint_label', 'Подсказка')}:</b> ${c.hint}</div>` : ''}
  </div>`;
}

function ctfToggle(id) {
  ctfOpen = ctfOpen === id ? null : id;
  CTF.justSolved = null;
  ctfRender();
  if (ctfOpen) setTimeout(() => { document.getElementById('ctfDetail')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); document.getElementById('ctfAnswer')?.focus(); }, 50);
}

async function ctfHint(id, btn) {
  if (!confirm(tt('ctf_hint_confirm', 'Подсказка уменьшит награду за это задание до 70 %. Открыть?'))) return;
  await withBtn(btn, async () => { await jsonApi(`/api/ctf/${id}/hint?lang=${LANG()}`, {}); await ctfLoad(); });
}

async function ctfSubmit(id, btn) {
  const input = document.getElementById('ctfAnswer');
  if (!input.value.trim()) return;
  await withBtn(btn, async () => {
    const d = await jsonApi(`/api/ctf/${id}/submit`, { answer: input.value });
    if (d.correct) {
      toast(`${tt('ctf_correct', 'Верно!')} +${d.points || 0}${d.first_blood ? ' · ' + tt('ctf_first', 'Вы решили первым!') : ''}`);
      await ctfLoad();
      CTF.justSolved = id;
      ctfRender();
    } else {
      input.classList.remove('shake'); void input.offsetWidth; input.classList.add('shake');
      toast(`${tt('ctf_wrong', 'Неверно')}. ${tt('ctf_left', 'Осталось попыток')}: ${d.left}`, 'danger');
    }
  });
}

async function ctfLeaders() {
  const d = await jsonApi('/api/ctf/leaderboard');
  const medal = r => r === 1 ? '🥇' : r === 2 ? '🥈' : r === 3 ? '🥉' : r;
  const me = d.leaders.find(l => l.me);
  document.getElementById('ctfRank').textContent = me ? `#${me.rank}` : '—';
  document.getElementById('ctfLeaders').innerHTML = d.leaders.length ? d.leaders.map(l => `
    <div class="leader-row ${l.me ? 'me' : ''}"><span class="leader-rank">${medal(l.rank)}</span>
      <span><b>${escH(l.full_name || l.username)}</b><div class="text-muted" style="font-size:0.72rem">${l.solved}/${d.total}</div></span>
      <span class="leader-pts">${l.points}</span></div>`).join('')
    : `<p class="text-muted" style="font-size:0.85rem">${tt('ctf_no_leaders', 'Пока никто не решил ни одного задания. Будьте первым!')}</p>`;
}

// ═══════════════════════════════════════════════════════════════
//  5. ТЕСТ
// ═══════════════════════════════════════════════════════════════
let QZ = null, qzTimerId = null, qzOffset = 0;

async function qzLoadHistory() {
  const d = await jsonApi('/api/quiz/history');
  document.getElementById('qzBest').textContent = d.best != null ? `${tt('qz_best', 'Лучший')}: ${d.best}%` : '';
  document.getElementById('qzHistory').innerHTML = d.attempts.length ?
    `<tr><th>${tt('time', 'Время')}</th><th>${tt('qz_score', 'Баллы')}</th><th>%</th><th>${tt('qz_grade', 'Оценка')}</th></tr>` +
    d.attempts.map(a => `<tr><td>${fmtTs(a.finished_at)}</td><td>${a.score}/${a.total}</td><td>${a.percent}</td><td><b>${a.grade}</b>${a.late ? ' ⌛' : ''}</td></tr>`).join('')
    : `<tr><td class="text-muted">${tt('qz_no_attempts', 'Попыток пока нет')}</td></tr>`;
}

async function qzStart(btn) {
  await withBtn(btn, async () => {
    QZ = await jsonApi(`/api/quiz/start?lang=${LANG()}`, {});
    QZ.answers = {};
    qzOffset = QZ.server_now * 1000 - Date.now();
    document.getElementById('qzIntro').style.display = 'none';
    document.getElementById('qzResult').style.display = 'none';
    document.getElementById('qzRun').style.display = 'block';
    document.getElementById('qzQuestions').innerHTML = QZ.questions.map((q, i) => `
      <div class="qz-q"><div class="qz-q-title"><span>${i + 1}.</span>${escH(q.q)}</div>
        ${q.o.map((o, j) => `<label class="qz-opt" data-q="${q.id}" data-o="${j}"><input type="radio" name="qz_${q.id}" value="${j}" onchange="qzPick('${q.id}', ${j})"><span>${escH(o)}</span></label>`).join('')}
      </div>`).join('');
    qzTick(); clearInterval(qzTimerId); qzTimerId = setInterval(qzTick, 1000);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });
}

function qzPick(qid, j) {
  QZ.answers[qid] = j;
  document.querySelectorAll(`.qz-opt[data-q="${qid}"]`).forEach(el => el.classList.toggle('picked', +el.dataset.o === j));
  document.getElementById('qzAnswered').textContent = `${Object.keys(QZ.answers).length}/${QZ.questions.length}`;
}

function qzTick() {
  const left = Math.max(0, Math.round(QZ.deadline - (Date.now() + qzOffset) / 1000));
  document.getElementById('qzTimer').textContent = `${String(Math.floor(left / 60)).padStart(2, '0')}:${String(left % 60).padStart(2, '0')}`;
  const bar = document.getElementById('qzTimerBar');
  bar.style.width = `${left / QZ.seconds * 100}%`;
  bar.classList.toggle('low', left < 60);
  document.getElementById('qzAnswered').textContent = `${Object.keys(QZ.answers).length}/${QZ.questions.length}`;
  if (left <= 0) { clearInterval(qzTimerId); qzSubmit(null, true); }
}

async function qzSubmit(btn, auto) {
  if (!QZ) return;
  const missing = QZ.questions.length - Object.keys(QZ.answers).length;
  if (!auto && missing > 0 && !confirm(`${tt('qz_unanswered', 'Без ответа вопросов')}: ${missing}. ${tt('qz_submit_anyway', 'Сдать?')}`)) return;
  await withBtn(btn, async () => {
    clearInterval(qzTimerId);
    const r = await jsonApi(`/api/quiz/submit?lang=${LANG()}`, { attempt_id: QZ.attempt_id, answers: QZ.answers });
    QZ = null;
    const color = r.percent >= 75 ? 'var(--success)' : r.percent >= 50 ? 'var(--warning)' : 'var(--danger)';
    document.getElementById('qzRun').style.display = 'none';
    const res = document.getElementById('qzResult');
    res.style.display = 'block';
    res.innerHTML = `
      <div class="qz-grade"><div class="qz-letter" style="background:${color}">${r.grade}</div>
        <div><div style="font-size:1.6rem;font-weight:800">${r.percent}%</div>
          <div>${tt('qz_correct', 'Правильных ответов')}: <b>${r.score} / ${r.total}</b> · ${tt('qz_time', 'время')}: ${Math.floor(r.duration / 60)}:${String(r.duration % 60).padStart(2, '0')}</div>
          ${r.late ? `<div class="text-muted">${tt('qz_late', 'Время вышло — ответы после дедлайна не засчитаны')}</div>` : ''}</div>
        <div style="margin-left:auto" class="btn-group">
          <button class="btn btn-primary" onclick="qzStart(this)">${tt('qz_retry', '↻ Пройти ещё раз')}</button>
          <button class="btn btn-secondary" onclick="qzBack()">${tt('qz_back', 'К истории')}</button></div></div>
      ${r.review.map((q, i) => `<div class="qz-q"><div class="qz-q-title"><span>${i + 1}.</span>${q.ok ? '✅' : '❌'} ${escH(q.q)}</div>
        ${q.o.map((o, j) => `<div class="qz-opt ${j === q.correct ? 'right' : j === q.given ? 'wrong' : ''}">${j === q.correct ? '✓' : j === q.given ? '✗' : '•'} <span>${escH(o)}</span></div>`).join('')}
        <div class="qz-explain">${escH(q.explain)}</div></div>`).join('')}`;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });
}

function qzBack() {
  document.getElementById('qzResult').style.display = 'none';
  document.getElementById('qzIntro').style.display = 'block';
  qzLoadHistory();
}

// ═══════════════════════════════════════════════════════════════
//  6. ВЕДОМОСТЬ ПРЕПОДАВАТЕЛЯ
// ═══════════════════════════════════════════════════════════════
let GB = null;
async function loadGradebook() {
  const t = document.getElementById('gradebook');
  if (!t) return;
  GB = await jsonApi('/api/admin/gradebook');
  t.innerHTML = `<tr><th>#</th><th>${tt('f_username', 'Логин')}</th><th>${tt('f_fullname', 'Имя')}</th>
    <th>${tt('gb_test', 'Тест, лучший %')}</th><th>${tt('qz_grade', 'Оценка')}</th><th>${tt('gb_attempts', 'Попыток')}</th>
    <th>${tt('gb_ctf', 'Квест, очки')}</th><th>${tt('gb_ctf_solved', 'Решено заданий')}</th><th>${tt('adm_reports', 'Отчётов')}</th></tr>` +
    GB.rows.map(r => `<tr><td>${r.id}</td><td><b>${escH(r.username)}</b></td><td>${escH(r.full_name)}</td>
      <td>${r.best_percent ?? '—'}</td><td><b>${r.best_grade ?? '—'}</b></td><td>${r.quiz_attempts}</td>
      <td>${r.ctf_points} / ${GB.ctf_max}</td><td>${r.ctf_solved} / ${GB.ctf_total}</td><td>${r.reports}</td></tr>`).join('');
}

function exportGradebook() {
  if (!GB) return;
  const head = ['ID', 'Логин', 'ФИО', 'Тест %', 'Оценка', 'Попыток', 'Квест очки', 'Квест решено', 'Отчётов'];
  const rows = GB.rows.map(r => [r.id, r.username, r.full_name, r.best_percent ?? '', r.best_grade ?? '', r.quiz_attempts, r.ctf_points, r.ctf_solved, r.reports]);
  const csv = [head, ...rows].map(row => row.map(v => `"${String(v).replace(/"/g, '""')}"`).join(';')).join('\r\n');
  downloadText('﻿' + csv, `vedomost_${new Date().toISOString().slice(0, 10)}.csv`, 'text/csv;charset=utf-8');
}

document.addEventListener('DOMContentLoaded', () => {
  ['stMessage', 'stPassword'].forEach(id => document.getElementById(id)?.addEventListener('input', stUpdateCapacity));
});
