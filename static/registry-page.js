/**
 * registry-page.js — публичная проверка документа по QR-коду (/v/<номер>).
 * Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
 */
'use strict';
(async function () {
  const id = decodeURIComponent(location.pathname.split('/').pop() || '');
  const $ = s => document.getElementById(s);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
  const date = ts => new Date(ts * 1000).toLocaleString('ru-RU', { day: '2-digit', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' });

  function verdict(kind, title, sub) {
    const mark = { ok: '✓', bad: '✕', warn: '!' }[kind];
    $('vpCard').className = 'vp-card vp-' + kind;
    $('vpVerdict').innerHTML = `<span class="vp-mark">${mark}</span><div><h1>${title}</h1><p>${sub}</p></div>`;
  }

  let d;
  try {
    const r = await fetch('/api/registry/public/' + encodeURIComponent(id));
    if (r.status === 404) { verdict('bad', 'Документ не найден', `В реестре нет номера «${esc(id)}». Проверьте ссылку или QR-код.`); return; }
    if (!r.ok) throw new Error('HTTP ' + r.status);
    d = await r.json();
  } catch (e) { verdict('warn', 'Не удалось проверить', esc(e.message)); return; }

  if (d.revoked) verdict('bad', 'Документ отозван', `Подписант отозвал документ ${date(d.revoked_at)}${d.revoke_reason ? ': «' + esc(d.revoke_reason) + '»' : ''}. Считать его действительным нельзя.`);
  else if (!d.valid) verdict('bad', 'Подпись не сходится', 'Запись в реестре изменена после подписания. Документу доверять нельзя.');
  else verdict('ok', 'Документ подлинный', 'Подпись сервера Ed25519 верна, документ не отозван.');

  $('vpDl').innerHTML = `
    <dt>Документ</dt><dd><b>${esc(d.title)}</b></dd>
    <dt>Номер</dt><dd><code class="reg-id">${esc(d.id)}</code></dd>
    <dt>Подписант</dt><dd>${esc(d.signer)}</dd>
    <dt>Дата</dt><dd>${date(d.issued_at)}</dd>
    ${d.file_name ? `<dt>Файл</dt><dd>${esc(d.file_name)}</dd>` : ''}
    <dt>SHA-256</dt><dd><code class="reg-mono">${d.sha256}</code></dd>
    <dt>Подпись</dt><dd><code class="reg-mono">${esc(d.signature)}</code></dd>
    <dt>Ключ сервера</dt><dd><code class="reg-mono">${d.public_key}</code><br><small>отпечаток ${esc(d.fingerprint)}</small></dd>`;
  $('vpQr').innerHTML = (d.qr_svg || '') + `<span>${esc(d.url)}</span>`;
  $('vpCode').textContent =
`from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import base64
key = Ed25519PublicKey.from_public_bytes(bytes.fromhex("${d.public_key}"))
payload = ${JSON.stringify(d.payload)}
key.verify(base64.b64decode("${d.signature}"), payload.encode())  # нет ошибки = подпись верна`;
  $('vpBody').hidden = false;

  async function compare(buf, label) {
    if (!window.crypto || !crypto.subtle) { $('vpMatch').hidden = false; $('vpMatch').textContent = 'Браузер не поддерживает Web Crypto (нужен HTTPS).'; return; }
    const h = hex(await crypto.subtle.digest('SHA-256', buf));
    const ok = h === d.sha256;
    const m = $('vpMatch');
    m.hidden = false;
    m.className = 'vp-match ' + (ok ? 'ok' : 'bad');
    m.innerHTML = ok
      ? `<b>Файл совпадает с подписанным.</b> ${esc(label)} — тот самый документ, ни один байт не изменён.`
      : `<b>Файл отличается от подписанного!</b> ${esc(label)}: SHA-256 <code>${h.slice(0, 16)}…</code> вместо <code>${d.sha256.slice(0, 16)}…</code>`;
  }
  $('vpFile').addEventListener('change', async e => {
    const f = e.target.files[0]; if (!f) return;
    $('vpDropText').textContent = f.name;
    compare(await f.arrayBuffer(), f.name);
  });
  const drop = $('vpDrop');
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('drag'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
  drop.addEventListener('drop', async e => {
    e.preventDefault(); drop.classList.remove('drag');
    const f = e.dataTransfer.files[0]; if (!f) return;
    $('vpDropText').textContent = f.name;
    compare(await f.arrayBuffer(), f.name);
  });
  $('vpText').addEventListener('input', e => { if (e.target.value) compare(new TextEncoder().encode(e.target.value), 'Текст'); });
  $('vpCopy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(d.url); $('vpCopy').textContent = 'Ссылка скопирована'; } catch (e) {}
  });
  if (new URLSearchParams(location.search).get('print')) setTimeout(() => window.print(), 400);
})();
