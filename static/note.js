/**
 * note.js — открытие самоуничтожающейся записки (AES-256-GCM в браузере).
 * Автор: Әділет Ерланұлы · InfAI-24-1
 */
'use strict';
const nid = location.pathname.split('/').pop();
const keyPart = location.hash.slice(1);
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64urlDecode = s => b64d(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));

function fail(title, text) {
  $('noteIco').textContent = '💨'; $('noteTitle').textContent = title; $('noteSub').textContent = text;
  $('noteOpen').style.display = 'none'; $('notePwd').style.display = 'none';
}

async function noteKey(rawKey, password, salt) {
  let material = rawKey;
  if (password) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' }, base, 256));
    material = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...rawKey, ...bits])));
  }
  return crypto.subtle.importKey('raw', material, 'AES-GCM', false, ['decrypt']);
}

async function init() {
  if (!keyPart) return fail('Нет ключа', 'В ссылке отсутствует часть после # — без неё записку не расшифровать.');
  if (!window.crypto || !crypto.subtle) return fail('Нужен безопасный адрес', 'Откройте ссылку через http://127.0.0.1 или HTTPS.');
  const r = await fetch(`/api/notes/public/${encodeURIComponent(nid)}`);
  if (!r.ok) return fail('Записка не найдена', 'Ссылка неверная или записка удалена.');
  const m = await r.json();
  if (!m.exists) {
    return fail('Записка уже уничтожена', m.read_at
      ? `Её открыли ${new Date(m.read_at * 1000).toLocaleString()}. Если это были не вы — переписку перехватили.`
      : 'Срок жизни записки истёк.');
  }
  $('noteTitle').textContent = `Записка от ${m.from}`;
  $('noteSub').textContent = `Действует до ${new Date(m.expires_at * 1000).toLocaleString()}. После открытия она будет уничтожена навсегда.`;
  if (m.has_password) $('notePwd').style.display = 'block';
  $('noteOpen').style.display = 'flex';
}

$('noteOpen').addEventListener('click', async () => {
  const btn = $('noteOpen');
  btn.disabled = true;
  try {
    const raw = b64urlDecode(keyPart);
    const pwd = $('notePassword').value;
    const r = await fetch(`/api/notes/public/${encodeURIComponent(nid)}/open`, { method: 'POST' });
    if (!r.ok) return fail('Записка уже уничтожена', 'Кто-то открыл её раньше вас.');
    const d = await r.json();
    let text;
    try {
      const key = await noteKey(raw, d.has_password ? pwd : null, d.salt ? b64d(d.salt) : null);
      text = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(d.iv) }, key, b64d(d.ciphertext)));
    } catch (e) {
      return fail('Не удалось расшифровать', 'Неверный ключ или пароль. Записка уже стёрта с сервера — попросите отправителя создать новую.');
    }
    $('noteIco').textContent = '🔓'; $('noteTitle').textContent = 'Записка расшифрована';
    $('noteSub').textContent = 'На сервере её больше нет. Скопируйте текст, если он нужен.';
    $('notePwd').style.display = 'none'; btn.style.display = 'none';
    $('noteBody').innerHTML = `<div class="note-page-text">${esc(text)}</div>
      <button class="btn btn-secondary" id="noteCopy">📋 Копировать</button>`;
    $('noteCopy').onclick = () => navigator.clipboard.writeText(text);
    history.replaceState(null, '', location.pathname);  // убираем ключ из адресной строки
  } finally { btn.disabled = false; }
});

init();
