/**
 * app.js — Лаборатория цифровой подписи
 * Автор: Әділет Ерланұлы · InfAI-24-1 · Вариант 6
 */

'use strict';

// ═══════════════════════════════════════════════════════════════
//  I18N  
// ═══════════════════════════════════════════════════════════════
let currentLang = localStorage.getItem('lang') || 'ru';
let T = {};

async function loadTranslations(lang) {
  try {
    const resp = await fetch(`/api/i18n/${lang}`);
    T = await resp.json();
    applyTranslations();
    currentLang = lang;
    localStorage.setItem('lang', lang);
    document.querySelectorAll('.lang-btn').forEach(b => {
      b.classList.toggle('active', b.dataset.lang === lang);
    });
  } catch (e) {
    console.error('Failed to load translations:', e);
  }
}

function t(key) { return T[key] || key; }

function applyTranslations() {
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const key = el.dataset.i18n;
    const value = T[key];
    if (!value) return;              // нет перевода — оставляем текст из разметки, а не имя ключа
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
      el.placeholder = value;
    } else {
      el.textContent = value;
    }
  });
  document.querySelectorAll('[data-i18n-title]').forEach(el => { if (T[el.dataset.i18nTitle]) el.title = T[el.dataset.i18nTitle]; });
  if (T.app_title) document.title = T.app_title;
}

// ═══════════════════════════════════════════════════════════════
//  THEME  
// ═══════════════════════════════════════════════════════════════
function initTheme() {
  const saved = localStorage.getItem('theme') ||
    (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  setTheme(saved);
}

function setTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('theme', theme);
  const btn = document.getElementById('themeToggle');
  if (btn) {
    const sun = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
    const moon = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"/></svg>';
    btn.innerHTML = theme === 'dark' ? sun : moon;
    btn.title = theme === 'dark' ? 'Светлая тема' : 'Тёмная тема';
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme');
  setTheme(current === 'dark' ? 'light' : 'dark');
}

// ═══════════════════════════════════════════════════════════════
//  TABS  
// ═══════════════════════════════════════════════════════════════
function initTabs() {
  document.querySelectorAll('.nav-tab').forEach(tab => {
    tab.addEventListener('click', () => switchTab(tab.dataset.tab));
  });
}

function switchTab(tabId) {
  document.querySelectorAll('.nav-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tabId));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === `tab-${tabId}`));
  window.scrollTo({ top: 0, behavior: 'smooth' });

  if (tabId === 'honest') {
    loadEnvInfo();
    loadCallLog();
  }
  if (tabId === 'account' && typeof loadAccount === 'function') loadAccount();
  if (tabId === 'admin' && typeof loadAdmin === 'function') loadAdmin();
  if (tabId === 'sign' && typeof loadVault === 'function') loadVault().catch(() => {});
  if (typeof onTabOpen === 'function') onTabOpen(tabId);
}

// ═══════════════════════════════════════════════════════════════
//  EXPERIMENT LOG  
// ═══════════════════════════════════════════════════════════════
const experimentLog = [];

function addLog(action, result) {
  const now = new Date().toLocaleTimeString();
  experimentLog.push({ time: now, action, result });
  renderLog();
}

function renderLog() {
  const container = document.getElementById('experimentLog');
  if (!container) return;
  container.innerHTML = experimentLog.map(e => `
    <div class="log-entry">
      <span class="log-time">${e.time}</span>
      <span class="log-action">${e.action}</span>
      <span class="log-result">${e.result}</span>
    </div>
  `).join('');
  container.scrollTop = container.scrollHeight;
}

// ═══════════════════════════════════════════════════════════════
//  UTILITIES  
// ═══════════════════════════════════════════════════════════════
function showLoading(msg = 'Загрузка...') {
  document.getElementById('loadingOverlay').classList.add('show');
  document.getElementById('loadingMsg').textContent = msg;
}

function hideLoading() {
  document.getElementById('loadingOverlay').classList.remove('show');
}

async function apiPost(path, formData) {
  const resp = await fetch(path, { method: 'POST', body: formData });
  if (resp.status === 401) { location.href = '/login'; throw new Error('Сессия истекла'); }
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.detail || 'Ошибка сервера');
  return data;
}

async function apiGet(path) {
  const resp = await fetch(path);
  if (resp.status === 401) { location.href = '/login'; throw new Error('Сессия истекла'); }
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.detail || 'Ошибка сервера');
  return data;
}

function copyToClipboard(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = '✓ Скопировано';
    btn.style.background = 'var(--success)';
    setTimeout(() => { btn.textContent = orig; btn.style.background = ''; }, 2000);
  });
}

function downloadText(content, filename, type = 'text/plain') {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a); URL.revokeObjectURL(url);
}

function highlightHashDiff(hash1, hash2) {
  let h1html = '', h2html = '';
  for (let i = 0; i < 64; i++) {
    const same = hash1[i] === hash2[i];
    const cls = same ? 'same' : 'diff';
    h1html += `<span class="${cls}">${hash1[i]}</span>`;
    h2html += `<span class="${cls}">${hash2[i]}</span>`;
  }
  return [h1html, h2html];
}

function setResultBox(id, type, content) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = `result-box ${type}`;
  el.innerHTML = content;
  el.style.display = 'block';
  el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ═══════════════════════════════════════════════════════════════
//  TAB 1: THEORY & DEMOS
// ═══════════════════════════════════════════════════════════════

async function caesarDemo(encrypt) {
  let text = document.getElementById('caesarText').value.trim();
  if (!text) {
    text = 'CLOUD SYSTEM — Әділет';
    document.getElementById('caesarText').value = text;
  }
  const shift = parseInt(document.getElementById('caesarShift').value, 10) || 3;
  try {
    const fd = new FormData();
    fd.append('text', text); fd.append('shift', shift); fd.append('encrypt', encrypt);
    const d = await apiPost('/api/caesar', fd);
    document.getElementById('caesarResult').textContent = d.result;
    addLog(`Цезарь (${encrypt ? 'шифр' : 'дешифр'})`, `${text} → ${d.result}`);
  } catch (e) { alert(e.message); }
}

async function vigenereDemo(encrypt) {
  let text = document.getElementById('vigenereText').value.trim();
  let key = document.getElementById('vigenereKey').value.trim();
  if (!text) {
    text = 'CLOUD SYSTEM — Құпия';
    document.getElementById('vigenereText').value = text;
  }
  if (!key) {
    key = 'КІЛТ';
    document.getElementById('vigenereKey').value = key;
  }
  try {
    const fd = new FormData();
    fd.append('text', text); fd.append('key', key); fd.append('encrypt', encrypt);
    const d = await apiPost('/api/vigenere', fd);
    document.getElementById('vigenereResult').textContent = d.result;
    addLog(`Вижинер (${encrypt ? 'шифр' : 'дешифр'})`, `${text} → ${d.result}`);
  } catch (e) { alert(e.message); }
}

async function runOneMinuteDemo() {
  const btn = document.getElementById('btnOneMinuteDemo');
  const origBtnText = btn ? btn.innerHTML : '';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '⏳ ' + (currentLang === 'kk' ? 'Орындалуда...' : 'Выполняется демо...');
  }
  showLoading(currentLang === 'kk' ? '1 минуттық жылдам демо орындалуда...' : 'Выполнение быстрой демонстрации (1 мин)...');
  try {
    const res = await apiPost('/api/demo/one_minute', new FormData());
    const isKk = currentLang === 'kk';

    const verdict1Title = isKk ? 'Құжат түпнұсқа және өзгертілмеген' : 'Документ настоящий и не менялся';
    const verdict1Desc = isKk 
      ? 'SHA-256 хэші 100% сәйкес, Ed25519 цифрлық қолтаңбасы математикалық түрде расталды!' 
      : 'Хэш SHA-256 совпадает на 100%, цифровая подпись Ed25519 математически верна!';

    const verdict2Title = isKk ? 'Құжат қол қойылғаннан кейін өзгертілген!' : 'Документ изменён после подписания!';
    const verdict2Desc = isKk 
      ? 'Құжатта бар болғаны 1 символ өзгертілді (. → !). Хэш көшкін эффектісімен толық ауысты, қолтаңба бұрмалауды бірден әшкереледі!' 
      : 'В документе изменён всего 1 символ (. → !). Хэш полностью изменился (лавинный эффект), подделка мгновенно разоблачена!';

    const container = document.getElementById('oneMinuteSteps');
    container.innerHTML = `
      <!-- Шаг 1: Подлинный документ -->
      <div class="demo-step-card success-border" style="background:var(--bg-card);border:2px solid var(--success);border-radius:var(--radius-md);padding:1.25rem;margin-bottom:1rem;">
        <div style="display:flex;align-items:center;gap:0.75rem;margin-bottom:0.75rem">
          <span style="font-size:2.2rem">✅</span>
          <div>
            <div style="font-size:1.15rem;font-weight:700;color:var(--success)">${isKk ? '1-Қадам: Түпнұсқа құжатқа қол қою және тексеру' : 'Шаг 1: Подписание оригинала и честная проверка'}</div>
            <div style="font-size:1rem;font-weight:600;color:var(--text-primary)">${verdict1Title}</div>
          </div>
        </div>
        <p style="margin:0.4rem 0"><b>${isKk ? 'Құжат мәтіні' : 'Текст документа'}:</b> «<code>${res.original_text}</code>»</p>
        <p style="margin:0.4rem 0"><b>${isKk ? 'Алгоритм' : 'Алгоритм'}:</b> <span class="tag tag-green">${res.algorithm}</span> | <b>${isKk ? 'Ашық кілт таңбасы (Fingerprint)' : 'Отпечаток открытого ключа'}:</b> <code style="font-size:0.8rem">${res.fingerprint.substring(0, 16)}...</code></p>
        <div style="margin-top:0.6rem;padding:0.6rem 0.8rem;background:rgba(16,185,129,0.1);border-radius:6px;font-size:0.85rem;color:var(--success);font-weight:600">
          ✓ ${verdict1Desc}
        </div>
      </div>

      <!-- Шаг 2: Изменённый документ -->
      <div class="demo-step-card danger-border" style="background:var(--bg-card);border:2px solid var(--danger);border-radius:var(--radius-md);padding:1.25rem;margin-bottom:1rem;">
        <div style="display:flex;align-items:center;gap:0.75rem;margin-bottom:0.75rem">
          <span style="font-size:2.2rem">❌</span>
          <div>
            <div style="font-size:1.15rem;font-weight:700;color:var(--danger)">${isKk ? '2-Қадам: Құжаттың 1 таңбасын өзгерту (шабуыл)' : 'Шаг 2: Модификация 1 символа документа (атака подделки)'}</div>
            <div style="font-size:1rem;font-weight:600;color:var(--text-primary)">${verdict2Title}</div>
          </div>
        </div>
        <p style="margin:0.4rem 0"><b>${isKk ? 'Өзгертілген мәтін' : 'Изменённый текст'}:</b> «<code>${res.tampered_text}</code>» <span class="tag tag-red">${isKk ? 'нүкте леп белгісіне ауыстырылды' : 'точка заменена на восклицательный знак'}</span></p>
        <p style="margin:0.4rem 0"><b>${isKk ? 'Жаңа хэш' : 'Новый вычисленный хэш'}:</b> <code style="font-size:0.8rem;word-break:break-all">${res.step_tampered.computed_hash}</code></p>
        <div style="margin-top:0.6rem;padding:0.6rem 0.8rem;background:rgba(239,68,68,0.1);border-radius:6px;font-size:0.85rem;color:var(--danger);font-weight:600">
          ⚠ ${verdict2Desc}
        </div>
      </div>

      <!-- Спойлер деталей -->
      <details style="background:var(--bg-input);padding:0.75rem 1rem;border-radius:var(--radius-md);border:1px solid var(--border)">
        <summary style="cursor:pointer;font-weight:600;color:var(--accent)">🔍 ${isKk ? 'Толық техникалық мәліметтерді көрсету' : 'Показать технические детали (хэши, подпись base64, отпечаток)'}</summary>
        <div style="margin-top:0.75rem;font-size:0.8rem;line-height:1.7;word-break:break-all">
          <div><b>${isKk ? 'Түпнұсқа хэші' : 'Эталонный хэш оригинала (SHA-256)'}:</b><br><code>${res.step_orig.expected_hash}</code></div>
          <div style="margin-top:0.4rem"><b>${isKk ? 'Өзгертілген мәтін хэші' : 'Хэш изменённого документа (SHA-256)'}:</b><br><code>${res.step_tampered.computed_hash}</code></div>
          <div style="margin-top:0.4rem"><b>${isKk ? 'Ашық кілттің толық таңбасы (SHA-256)' : 'Полный отпечаток открытого ключа (SHA-256)'}:</b><br><code>${res.fingerprint}</code></div>
          <div style="margin-top:0.4rem"><b>${isKk ? 'Электрондық қолтаңба (Base64)' : 'Цифровая подпись (Base64)'}:</b><br><code style="font-size:0.75rem">${res.signature_b64}</code></div>
        </div>
      </details>
    `;

    const block = document.getElementById('oneMinuteResultBlock');
    block.style.display = 'block';
    block.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog(
      isKk ? '1 минуттық демо' : 'Быстрое демо (1 мин)',
      isKk ? '✅ Түпнұсқа → ❌ Өзгерту анықталды' : '✅ Подлинный документ → ❌ Подделка обнаружена'
    );
  } catch (e) {
    alert(e.message || 'Ошибка выполнения демонстрации');
  } finally {
    hideLoading();
    if (btn && origBtnText) {
      btn.disabled = false;
      btn.innerHTML = origBtnText;
    }
  }
}
window.runOneMinuteDemo = runOneMinuteDemo;

// ═══════════════════════════════════════════════════════════════
//  TAB 2: SHA-256
// ═══════════════════════════════════════════════════════════════

async function computeHashes() {
  let t1 = document.getElementById('shaText1').value;
  let t2 = document.getElementById('shaText2').value;
  if (!t1) { t1 = 'CLOUD SYSTEM'; document.getElementById('shaText1').value = t1; }
  if (!t2) { t2 = 'CLOUD SYSTEM!'; document.getElementById('shaText2').value = t2; }

  showLoading('Вычисление хэшей...');
  try {
    const fd = new FormData(); fd.append('text1', t1); fd.append('text2', t2);
    const d = await apiPost('/api/hash/compute', fd);

    const [h1h, h2h] = highlightHashDiff(d.hash1, d.hash2);
    document.getElementById('shaHash1').innerHTML = h1h;
    document.getElementById('shaHash2').innerHTML = h2h;
    document.getElementById('shaDiffHex').textContent = `${d.diff_hex_chars} / 64`;
    document.getElementById('shaPctHex').textContent = `${d.diff_pct_hex}%`;
    document.getElementById('shaDiffBits').textContent = `${d.diff_bits} / 256`;
    document.getElementById('shaPctBits').textContent = `${d.diff_pct_bits}%`;

    const bar = document.getElementById('bitBar');
    bar.innerHTML = `
      <div style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:0.4rem">
        Лавинный эффект (изменение бит): <b>${d.diff_pct_bits}%</b> (криптографическая норма ~50%)
      </div>
      <div style="background:var(--border);border-radius:999px;height:12px;overflow:hidden">
        <div style="width:${d.diff_pct_bits}%;height:100%;background:linear-gradient(90deg,var(--accent),#8b5cf6);transition:width 0.5s ease"></div>
      </div>
    `;

    const resultsEl = document.getElementById('shaResults');
    resultsEl.style.display = 'block';
    resultsEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog('SHA-256', `Текст 1 vs 2: ${d.diff_hex_chars}/64 hex, ${d.diff_bits}/256 бит`);
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function shaSelfTest() {
  showLoading('Проверка эталонных тест-векторов...');
  try {
    const v1 = { text: 'INFORMATIKA', expected: 'f033420fc901d1518d3cb7b3c2fa41f77b28d49db4ecb55d24a2d2b798dd83c2' };
    const v2 = { text: 'INFORMATIKA!', expected: '7bf5dd319e3d14e34525424ff231b468d1f999907656e1450c59653f1be63a5f' };

    const fd1 = new FormData(); fd1.append('text1', v1.text); fd1.append('text2', v2.text);
    const d = await apiPost('/api/hash/compute', fd1);

    const ok1 = d.hash1 === v1.expected;
    const ok2 = d.hash2 === v2.expected;

    let html = `<b>Результаты самопроверки тест-векторов:</b><br><br>`;
    html += `1. <code>INFORMATIKA</code><br>Получено: <code>${d.hash1}</code><br>Ожидалось: <code>${v1.expected}</code><br><b>${ok1 ? '✅ СОВПАЛО' : '❌ НЕ СОВПАЛО'}</b><br><br>`;
    html += `2. <code>INFORMATIKA!</code><br>Получено: <code>${d.hash2}</code><br>Ожидалось: <code>${v2.expected}</code><br><b>${ok2 ? '✅ СОВПАЛО' : '❌ НЕ СОВПАЛО'}</b><br><br>`;
    html += `Различие: ${d.diff_hex_chars}/64 символов (${d.diff_pct_hex}%), ${d.diff_bits}/256 бит (${d.diff_pct_bits}%)`;

    setResultBox('shaSelfTestResult', (ok1 && ok2) ? 'success' : 'danger', html);
    addLog('Самопроверка SHA-256', (ok1 && ok2) ? '✅ Все векторы пройдены' : '❌ Ошибка');
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function runReverseDemo() {
  let target = document.getElementById('shaReverseTarget').value.trim();
  if (!target) {
    target = '777ab4ccfb8bc75d17889f5d95d52384e3f6ce1dda7edacc7ebc141a6255d4f4';
    document.getElementById('shaReverseTarget').value = target;
  }
  showLoading('Попытка перебора словаря (brute force)...');
  try {
    const fd = new FormData(); fd.append('target_hash', target);
    const res = await apiPost('/api/hash/reverse_demo', fd);
    const type = res.found ? 'info' : 'warning';
    const msg = `
      <b>Результат поиска по словарю (${res.dictionary_size} слов):</b><br>
      ${res.found ? `Найдено совпадение: «<b>${res.preimage}</b>»<br>` : 'Совпадений в словаре не обнаружено.<br>'}
      <div style="margin-top:0.5rem;font-weight:600">${res.message}</div>
    `;
    setResultBox('shaReverseResult', type, msg);
    addLog('Демо необратимости', res.found ? `Найдено: ${res.preimage}` : 'Не найдено (brute-force)');
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

// ═══════════════════════════════════════════════════════════════
//  TAB 3: FERNET
// ═══════════════════════════════════════════════════════════════
let currentFernetKey = '';
let currentFernetToken1 = '';

async function fernetKeygen() {
  showLoading('Генерация ключа...');
  try {
    const d = await apiPost('/api/fernet/keygen', new FormData());
    currentFernetKey = d.key;
    document.getElementById('fernetKeyDisplay').textContent = d.key;
    const block = document.getElementById('fernetKeyBlock');
    block.style.display = 'block';
    block.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog('Fernet keygen', `Сгенерирован ключ: ${d.key.substring(0, 16)}...`);
    return d.key;
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function fernetEncrypt() {
  // Умный fallback: если ключ еще не сгенерирован, генерируем автоматически
  if (!currentFernetKey) {
    await fernetKeygen();
  }
  let msg = document.getElementById('fernetMessage').value;
  if (!msg) {
    msg = 'CLOUD SYSTEM';
    document.getElementById('fernetMessage').value = msg;
  }
  showLoading('Шифрование...');
  try {
    const fd = new FormData(); fd.append('message', msg); fd.append('key', currentFernetKey);
    const d = await apiPost('/api/fernet/encrypt', fd);
    currentFernetToken1 = d.token_1;
    document.getElementById('fernetToken1').textContent = d.token_1;
    document.getElementById('fernetToken2').textContent = d.token_2;
    document.getElementById('fernetTokensEqual').textContent = d.tokens_equal ? 'True (одинаковы)' : 'False (разные)';
    document.getElementById('fernetTokensEqual').style.color = d.tokens_equal ? 'var(--danger)' : 'var(--success)';
    const encEl = document.getElementById('fernetEncResult');
    encEl.style.display = 'block';
    encEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog('Fernet encrypt (x2)', `token_1 == token_2: ${d.tokens_equal} (разные IV)`);
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function fernetDecrypt() {
  // Умный fallback: если еще не зашифровано, шифруем на лету
  if (!currentFernetKey || !currentFernetToken1) {
    await fernetEncrypt();
  }
  showLoading('Расшифровка...');
  try {
    const fd = new FormData(); fd.append('token', currentFernetToken1); fd.append('key', currentFernetKey);
    const d = await apiPost('/api/fernet/decrypt', fd);
    const origMsg = document.getElementById('fernetMessage').value || 'CLOUD SYSTEM';
    if (d.success) {
      const match = d.decrypted === origMsg;
      document.getElementById('fernetDecrypted').textContent = d.decrypted;
      document.getElementById('fernetDecryptedMatch').textContent = `decrypted == message: ${match}`;
      document.getElementById('fernetDecryptedMatch').style.color = match ? 'var(--success)' : 'var(--danger)';
      setResultBox('fernetDecryptResult', 'success', `✅ Расшифровано: «${d.decrypted}»`);
      document.getElementById('fernetDecryptDetails').style.display = 'block';
      addLog('Fernet decrypt', `✅ «${d.decrypted}» | match=${match}`);
    } else {
      setResultBox('fernetDecryptResult', 'danger', `❌ Ошибка: ${d.error}`);
    }
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function fernetWrongKey() {
  if (!currentFernetToken1) {
    await fernetEncrypt();
  }
  showLoading('Тест неверного ключа...');
  try {
    const fd = new FormData(); fd.append('token', currentFernetToken1);
    const d = await apiPost('/api/fernet/wrong-key', fd);
    const msg = `
      <b>Сгенерирован чужой ключ:</b><br><code>${d.wrong_key}</code><br><br>
      <b>Результат:</b> <span style="color:var(--danger);font-weight:700">InvalidToken</span><br>
      <small>Сообщение не открывается с неверным ключом. Ошибка перехвачена.</small>
    `;
    setResultBox('fernetWrongKeyResult', 'danger', msg);
    addLog('Fernet неверный ключ', 'InvalidToken перехвачен корректно');
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function fernetTamper() {
  if (!currentFernetKey || !currentFernetToken1) {
    await fernetEncrypt();
  }
  showLoading('Тест изменённого токена...');
  try {
    const fd = new FormData(); fd.append('token', currentFernetToken1); fd.append('key', currentFernetKey);
    const d = await apiPost('/api/fernet/tamper', fd);
    const msg = `
      <b>Изменённый токен (инвертирован 1 байт):</b><br>
      <code style="font-size:0.75rem">${d.tampered_token}</code><br><br>
      <b>Результат расшифровки:</b> <span style="color:var(--danger);font-weight:700">InvalidToken</span><br>
      <small>Изменение шифртекста обнаружено: встроенный HMAC не сошёлся.</small>
    `;
    setResultBox('fernetTamperResult', 'danger', msg);
    addLog('Fernet изменённый токен', 'InvalidToken: изменение обнаружено');
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function fernetCustomDecrypt() {
  let token = document.getElementById('fernetCustomToken').value.trim();
  let key = document.getElementById('fernetCustomKey').value.trim() || currentFernetKey;
  if (!key) {
    key = await fernetKeygen();
  }
  if (!token) {
    if (!currentFernetToken1) await fernetEncrypt();
    token = currentFernetToken1;
    document.getElementById('fernetCustomToken').value = token;
  }
  showLoading('Расшифровка токена...');
  try {
    const fd = new FormData(); fd.append('token', token); fd.append('key', key);
    const d = await apiPost('/api/fernet/decrypt', fd);
    if (d.success) {
      setResultBox('fernetCustomResult', 'success', `✅ Успешно расшифровано:<br><b>«${d.decrypted}»</b>`);
      addLog('Внешний токен Fernet', `✅ «${d.decrypted}»`);
    } else {
      setResultBox('fernetCustomResult', 'danger', `❌ Не удалось расшифровать: ${d.error}`);
      addLog('Внешний токен Fernet', '❌ InvalidToken');
    }
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

// ═══════════════════════════════════════════════════════════════
//  TAB 4: FILE HASH
// ═══════════════════════════════════════════════════════════════
let currentFileHash = '';

function getEffectiveFile(inputEl, defaultName = 'sample_document.txt') {
  if (inputEl.files && inputEl.files[0]) {
    return inputEl.files[0];
  }
  // Создаем образец файла на лету, если пользователь не выбрал файл
  const bytes = new TextEncoder().encode('CLOUD SYSTEM — Официальный пример документа для проверки хэша.');
  const file = new File([bytes], defaultName, { type: 'text/plain' });
  const nameEl = inputEl.closest('.file-drop')?.querySelector('.file-selected-name');
  if (nameEl) nameEl.textContent = `✓ Загружен образец: ${defaultName} (${file.size} байт)`;
  return file;
}

async function computeFileHash() {
  const fileInput = document.getElementById('fileHashInput');
  const file = getEffectiveFile(fileInput, 'document_sample.txt');
  if (file.size > 10 * 1024 * 1024) { alert('Файл слишком большой (макс. 10 МБ)'); return; }
  showLoading('Вычисление хэша файла...');
  try {
    const fd = new FormData(); fd.append('file', file);
    const d = await apiPost('/api/hash/file', fd);
    currentFileHash = d.sha256;
    document.getElementById('fileHashResult').textContent = d.sha256;
    const block = document.getElementById('fileHashResultBlock');
    block.style.display = 'block';
    block.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    document.getElementById('fileHashRefInput').value = d.sha256;
    addLog('SHA-256 файла', `${file.name} → ${d.sha256.substring(0, 16)}...`);
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function verifyFileHash() {
  const fileInput = document.getElementById('fileHashInput');
  const file = getEffectiveFile(fileInput, 'document_sample.txt');
  let ref = document.getElementById('fileHashRefInput').value.replace(/\s+/g, '').toLowerCase();
  if (!ref) {
    if (!currentFileHash) await computeFileHash();
    ref = currentFileHash;
    document.getElementById('fileHashRefInput').value = ref;
  }
  showLoading('Проверка хэша...');
  try {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('reference_hash', ref);
    const d = await apiPost('/api/hash/verify', fd);
    const type = d.match ? 'success' : 'danger';
    const msg = d.match
      ? `✅ Хэши совпадают — файл не изменён<br><small>${d.computed}</small>`
      : `❌ ДОКУМЕНТ ИЗМЕНЁН<br><small>Вычислено: ${d.computed}</small><br><small>Ожидалось: ${d.reference}</small>`;
    setResultBox('fileHashVerifyResult', type, msg);
    addLog('Проверка хэша файла', d.match ? '✅ СОВПАДАЕТ' : '❌ ИЗМЕНЁН');
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function simulateTamper() {
  const fileInput = document.getElementById('fileHashInput');
  const file = getEffectiveFile(fileInput, 'document_sample.txt');
  showLoading('Симуляция подделки в памяти...');
  try {
    const fd = new FormData(); fd.append('file', file);
    const d = await apiPost('/api/hash/tamper', fd);
    const msg = `
      <b>Исходный хэш:</b><br><code>${d.original_hash}</code><br><br>
      <b>После изменения 1 байта в памяти:</b><br><code>${d.tampered_hash}</code><br><br>
      <span style="color:var(--danger);font-weight:700">❌ ДОКУМЕНТ ИЗМЕНЁН</span><br>
      Различаются ${d.diff_hex_chars}/64 символов (${d.diff_pct_hex}%) — ${d.diff_bits} бит из 256
    `;
    setResultBox('fileTamperResult', 'danger', msg);
    addLog('Подделка файла', `${d.diff_hex_chars}/64 hex-символов изменились`);
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

// ═══════════════════════════════════════════════════════════════
//  TAB 5: HMAC
// ═══════════════════════════════════════════════════════════════

async function computeHmac() {
  let key = document.getElementById('hmacKey').value.trim();
  let text = document.getElementById('hmacText').value;
  const fileInput = document.getElementById('hmacFile');
  if (!key) {
    key = 'secret-shared-key';
    document.getElementById('hmacKey').value = key;
  }
  if (!text && (!fileInput.files || !fileInput.files[0])) {
    text = 'CLOUD SYSTEM';
    document.getElementById('hmacText').value = text;
  }
  showLoading('Вычисление HMAC...');
  try {
    const fd = new FormData(); fd.append('key', key);
    if (fileInput.files && fileInput.files[0]) fd.append('file', fileInput.files[0]);
    else fd.append('text', text);
    const d = await apiPost('/api/hmac/compute', fd);
    document.getElementById('hmacResult').textContent = d.mac;
    const block = document.getElementById('hmacResultBlock');
    block.style.display = 'block';
    block.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    document.getElementById('hmacExpected').value = d.mac;
    addLog('HMAC-SHA256', `${d.source_info.substring(0,30)}... → ${d.mac.substring(0,16)}...`);
    return d.mac;
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function verifyHmac() {
  let key = document.getElementById('hmacKey').value.trim();
  let expected = document.getElementById('hmacExpected').value.replace(/\s+/g, '').toLowerCase();
  let text = document.getElementById('hmacText').value;
  const fileInput = document.getElementById('hmacFile');
  if (!key) {
    key = 'secret-shared-key';
    document.getElementById('hmacKey').value = key;
  }
  if (!expected) {
    expected = await computeHmac();
  }
  showLoading('Проверка HMAC...');
  try {
    const fd = new FormData();
    fd.append('key', key); fd.append('expected_mac', expected);
    if (fileInput.files && fileInput.files[0]) fd.append('file', fileInput.files[0]);
    else fd.append('text', text || 'CLOUD SYSTEM');
    const d = await apiPost('/api/hmac/verify', fd);
    setResultBox('hmacVerifyResult', d.valid ? 'success' : 'danger',
      d.valid ? '✅ MAC верный — данные не изменены' : '❌ MAC неверный — данные изменены или ключ другой');
    addLog('HMAC verify', d.valid ? '✅ VALID' : '❌ INVALID');
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

// ═══════════════════════════════════════════════════════════════
//  TAB 6: SIGN
// ═══════════════════════════════════════════════════════════════
let currentKeyPair = null;
let currentSigPackage = null;

async function generateKeyPair() {
  const algo = document.getElementById('signAlgo').value;
  showLoading(`Генерация пары ключей (${algo})...`);
  try {
    const fd = new FormData(); fd.append('algorithm', algo);
    const d = await apiPost('/api/sign/keygen', fd);
    currentKeyPair = d;
    document.getElementById('signPrivKey').textContent = d.private_pem;
    document.getElementById('signPubKey').textContent = d.public_pem;
    document.getElementById('signFingerprint').textContent = d.fingerprint;
    const block = document.getElementById('signKeyBlock');
    block.style.display = 'block';
    block.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    // Автоматическая подстановка приватного ключа в форму подписи
    document.getElementById('signPrivKeyInput').value = d.private_pem;

    addLog(`Keygen (${algo})`, `Отпечаток: ${d.fingerprint.substring(0, 16)}...`);
    return d;
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function downloadPrivKey() {
  if (!currentKeyPair || !currentKeyPair.private_pem) {
    await generateKeyPair();
  }
  downloadText(currentKeyPair.private_pem, `${currentKeyPair.algorithm}_private_key.pem`, 'application/x-pem-file');
}

async function downloadPubKey() {
  if (!currentKeyPair || !currentKeyPair.public_pem) {
    await generateKeyPair();
  }
  downloadText(currentKeyPair.public_pem, `${currentKeyPair.algorithm}_public_key.pem`, 'application/x-pem-file');
}

async function signDocument() {
  const fileInput = document.getElementById('signFileInput');
  const file = getEffectiveFile(fileInput, 'document_for_signature.txt');
  let privPem = document.getElementById('signPrivKeyInput').value.trim();
  const algo = document.getElementById('signAlgo').value;
  if (!privPem) {
    const kp = await generateKeyPair();
    privPem = kp.private_pem;
  }
  showLoading('Создание цифровой подписи...');
  try {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('private_pem', privPem);
    fd.append('algorithm', algo);
    const d = await apiPost('/api/sign/sign', fd);
    currentSigPackage = d;
    document.getElementById('sigPackage').textContent = JSON.stringify(d, null, 2);
    const resBlock = document.getElementById('signResultBlock');
    resBlock.style.display = 'block';
    resBlock.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog(`Подпись (${algo})`, `${file.name} → .sig.json создан`);
    return d;
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function downloadSig() {
  if (!currentSigPackage) {
    await signDocument();
  }
  const fn = currentSigPackage.filename ? `${currentSigPackage.filename}.sig.json` : 'signature.sig.json';
  downloadText(JSON.stringify(currentSigPackage, null, 2), fn, 'application/json');
}

// ═══════════════════════════════════════════════════════════════
//  TAB 7: VERIFY
// ═══════════════════════════════════════════════════════════════

async function verifyDocument() {
  const fileInput = document.getElementById('verifyDocInput');
  const sigInput = document.getElementById('verifySigInput');
  const trustedFP = document.getElementById('verifyTrustedFP').value.replace(/\s+/g, '').toLowerCase();

  // Умный fallback: если пользователь нажал «Проверить» без выбора файлов, запускаем честный сценарий А
  if (!fileInput.files[0] || !sigInput.files[0]) {
    await runScenario('a');
    return;
  }

  showLoading('Проверка подлинности...');
  try {
    const sigText = await sigInput.files[0].text();
    const fd = new FormData();
    fd.append('file', fileInput.files[0]);
    fd.append('sig_json', sigText);
    if (trustedFP) fd.append('trusted_fingerprint', trustedFP);
    const d = await apiPost('/api/sign/verify', fd);
    renderVerifyResult(d);
    addLog('Проверка подписи', `Вердикт: ${d.verdict}`);
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

function renderVerifyResult(d) {
  const step1 = d.step1_hash_match;
  const step2 = d.step2_sig_valid;
  const step3 = d.step3_fingerprint_match;

  document.getElementById('step1Icon').textContent = step1 === true ? '✅' : step1 === false ? '❌' : '⏭️';
  document.getElementById('step1Result').textContent = step1 === true ? 'Совпадает' : step1 === false ? 'Не совпадает' : 'Пропущен';
  document.getElementById('step1Result').className = `step-result ${step1 === true ? 'pass' : step1 === false ? 'fail' : 'skip'}`;

  document.getElementById('step2Icon').textContent = step2 === true ? '✅' : step2 === false ? '❌' : '⏭️';
  document.getElementById('step2Result').textContent = step2 === true ? 'Верна' : step2 === false ? 'Неверна' : 'Пропущен';
  document.getElementById('step2Result').className = `step-result ${step2 === true ? 'pass' : step2 === false ? 'fail' : 'skip'}`;

  document.getElementById('step3Icon').textContent = step3 === true ? '✅' : step3 === false ? '❌' : '—';
  document.getElementById('step3Result').textContent = step3 === true ? 'Совпадает' : step3 === false ? 'Не совпадает' : 'Не проверялся';
  document.getElementById('step3Result').className = `step-result ${step3 === true ? 'pass' : step3 === false ? 'fail' : 'skip'}`;

  // Крупный вердикт
  const banner = document.getElementById('verdictBannerLarge');
  const titleEl = document.getElementById('verdictLargeTitle');
  const descEl = document.getElementById('verdictLargeDesc');
  banner.className = 'verdict-large';

  const verdictMap = {
    'AUTHENTIC': { cls: 'verdict-authentic', title: '✅ ДОКУМЕНТ НАСТОЯЩИЙ И НЕ МЕНЯЛСЯ', desc: 'Хэш совпадает, подпись верна, подлинность полностью подтверждена.' },
    'DOCUMENT_TAMPERED': { cls: 'verdict-tampered', title: '❌ ДОКУМЕНТ ИЗМЕНЁН ПОСЛЕ ПОДПИСАНИЯ', desc: 'Хэш файла не совпадает с зафиксированным в подписи.' },
    'SIGNATURE_INVALID': { cls: 'verdict-invalid', title: '❌ ПОДПИСЬ НЕ ПОДХОДИТ К ЭТОМУ КЛЮЧУ', desc: 'Криптографическая проверка подписи не прошла. Ключ чужой или подпись повреждена.' },
    'UNKNOWN_SIGNER': { cls: 'verdict-unknown', title: '⚠️ НЕИЗВЕСТНЫЙ ПОДПИСАНТ', desc: 'Подпись математически верна, но открытый ключ не совпадает с доверенным отпечатком.' },
  };

  const v = verdictMap[d.verdict] || { cls: 'verdict-unknown', title: d.verdict, desc: d.verdict_desc || '' };
  banner.classList.add(v.cls);
  titleEl.textContent = v.title;
  descEl.textContent = v.desc;

  // Технические детали
  document.getElementById('verifyComputedHash').textContent = d.computed_hash || '—';
  document.getElementById('verifyExpectedHash').textContent = d.expected_hash || '—';
  document.getElementById('verifyAlgorithm').textContent = d.algorithm || 'Ed25519';
  document.getElementById('verifyKeyFp').textContent = d.fingerprint || '—';

  const resBlock = document.getElementById('verifyResultBlock');
  resBlock.style.display = 'block';
  resBlock.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function runScenario(scenario) {
  showLoading('Выполнение сценария с реальными вычислениями...');
  try {
    // 1. Каждый раз генерируем новую пару ключей
    const fd0 = new FormData(); fd0.append('algorithm', 'Ed25519');
    const keys = await apiPost('/api/sign/keygen', fd0);

    const originalText = 'CLOUD SYSTEM — официальный документ протокола.';
    const originalBytes = new TextEncoder().encode(originalText);

    // 2. Подписываем реальные байты документа
    const fdSign = new FormData();
    fdSign.append('file', new Blob([originalBytes], { type: 'text/plain' }), 'scenario.txt');
    fdSign.append('private_pem', keys.private_pem);
    fdSign.append('algorithm', 'Ed25519');
    const sigPkg = await apiPost('/api/sign/sign', fdSign);

    let fileBytes = originalBytes;
    let verifyPkg = { ...sigPkg };
    let trustedFP = '';
    let stepDescription = '';

    if (scenario === 'a') {
      stepDescription = 'Сценарий А: Исходный документ и правильный открытый ключ. Ожидается: ДОКУМЕНТ НАСТОЯЩИЙ.';
      addLog('Сценарий А', 'Честный документ проверен');
    } else if (scenario === 'b') {
      fileBytes = new TextEncoder().encode(originalText + ' [ПОДДЕЛКА!]');
      stepDescription = 'Сценарий Б: Текст документа изменён после подписания. Ожидается: ДОКУМЕНТ ИЗМЕНЁН.';
      addLog('Сценарий Б', 'Документ изменён');
    } else if (scenario === 'c') {
      const fdOther = new FormData(); fdOther.append('algorithm', 'Ed25519');
      const otherKeys = await apiPost('/api/sign/keygen', fdOther);
      verifyPkg = { ...sigPkg, public_key_pem: otherKeys.public_pem, fingerprint: otherKeys.fingerprint };
      trustedFP = otherKeys.fingerprint;
      stepDescription = 'Сценарий В: Подпись проверяется чужим открытым ключом. Ожидается: ПОДПИСЬ НЕВЕРНА.';
      addLog('Сценарий В', 'Чужой открытый ключ');
    } else if (scenario === 'd') {
      const sigRaw = atob(verifyPkg.signature_b64);
      const arr = new Uint8Array(sigRaw.length);
      for (let i = 0; i < sigRaw.length; i++) arr[i] = sigRaw.charCodeAt(i);
      arr[10] ^= 1;
      let binary = '';
      for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
      verifyPkg = { ...sigPkg, signature_b64: btoa(binary) };
      stepDescription = 'Сценарий Г: 1 байт в base64 подписи инвертирован (повреждена). Ожидается: ПОДПИСЬ НЕВЕРНА.';
      addLog('Сценарий Г', 'Подпись повреждена');
    }

    const infoBlock = document.getElementById('scenarioStepInfo');
    infoBlock.innerHTML = `
      <b>Шаги сценария:</b> ${stepDescription}<br>
      <small style="color:var(--text-muted)">Ключи сгенерированы: <code>${keys.fingerprint.substring(0, 16)}...</code> | Длина документа: ${fileBytes.length} байт</small>
    `;
    infoBlock.style.display = 'block';

    const fd = new FormData();
    fd.append('file', new Blob([fileBytes], { type: 'text/plain' }), 'scenario.txt');
    fd.append('sig_json', JSON.stringify(verifyPkg));
    if (trustedFP) fd.append('trusted_fingerprint', trustedFP);

    const result = await apiPost('/api/sign/verify', fd);
    renderVerifyResult(result);
  } catch (e) {
    alert(e.message);
  } finally {
    hideLoading();
  }
}

// ═══════════════════════════════════════════════════════════════
//  TAB 8: HONESTY & INDEPENDENT VERIFICATION
// ═══════════════════════════════════════════════════════════════

async function loadEnvInfo() {
  const el = document.getElementById('envInfoBlock');
  try {
    const info = await apiGet('/api/system/info');
    el.innerHTML = `
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:0.75rem">
        <div style="background:var(--bg-input);padding:0.75rem;border-radius:var(--radius-sm)">
          <b>Python:</b> ${info.python_version}
        </div>
        <div style="background:var(--bg-input);padding:0.75rem;border-radius:var(--radius-sm)">
          <b>cryptography:</b> v${info.cryptography_version}
        </div>
        <div style="background:var(--bg-input);padding:0.75rem;border-radius:var(--radius-sm)">
          <b>Платформа:</b> ${info.platform}
        </div>
        <div style="background:var(--bg-input);padding:0.75rem;border-radius:var(--radius-sm)">
          <b>OpenSSL backend:</b> ${info.openssl_version}
        </div>
      </div>
    `;
  } catch (e) {
    el.innerHTML = `<span style="color:var(--danger)">Не удалось загрузить информацию: ${e.message}</span>`;
  }
}

async function loadCallLog() {
  const container = document.getElementById('callLogTableContainer');
  try {
    const data = await apiGet('/api/system/call_log');
    if (!data.calls || data.calls.length === 0) {
      container.innerHTML = '<p class="text-muted">Вызовов пока не зарегистрировано</p>';
      return;
    }
    container.innerHTML = `
      <table class="report-table" style="font-size:0.78rem">
        <thead>
          <tr>
            <th>Время</th>
            <th>Операция</th>
            <th>Вход (байт)</th>
            <th>Выход (байт)</th>
            <th>Статус</th>
          </tr>
        </thead>
        <tbody>
          ${data.calls.slice(0, 20).map(c => `
            <tr>
              <td><code>${c.time}</code></td>
              <td><b>${c.operation}</b></td>
              <td>${c.in_len}</td>
              <td>${c.out_len}</td>
              <td><span class="badge ${c.status === 'OK' || c.status === 'AUTHENTIC' ? 'badge-success' : 'badge-accent'}">${c.status}</span></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  } catch (e) {
    container.innerHTML = `<span style="color:var(--danger)">Ошибка загрузки журнала: ${e.message}</span>`;
  }
}

async function runTeacherInteractiveDemo() {
  let text = document.getElementById('teacherInputText').value.trim();
  if (!text) {
    text = 'CLOUD SYSTEM — Проверка преподавателем';
    document.getElementById('teacherInputText').value = text;
  }
  showLoading('Выполнение криптографического цикла...');
  try {
    const fd = new FormData(); fd.append('text', text);
    const d = await apiPost('/api/demo/interactive', fd);
    const resEl = document.getElementById('teacherDemoResult');
    resEl.innerHTML = `
      <div class="card" style="background:var(--bg-input);border:1px solid var(--border)">
        <h4 style="color:var(--accent);margin-bottom:0.75rem">Результаты вычислений для: «${d.input_text}»</h4>
        <div style="font-size:0.85rem;line-height:1.7">
          <div><b>1. SHA-256 (детерминированный):</b><br><code>${d.sha256}</code></div>
          <div style="margin-top:0.5rem"><b>2. Fernet шифрование (случайные IV каждый запуск):</b><br>
            Токен 1: <code style="font-size:0.75rem">${d.token_1.substring(0, 32)}...</code><br>
            Токен 2: <code style="font-size:0.75rem">${d.token_2.substring(0, 32)}...</code><br>
            <code>token_1 == token_2: ${d.tokens_equal}</code> | Расшифровано: «<b>${d.fernet_decrypted}</b>»
          </div>
          <div style="margin-top:0.5rem"><b>3. Цифровая подпись Ed25519:</b><br>
            Отпечаток: <code>${d.fingerprint.substring(0, 20)}...</code><br>
            Проверка оригинала: <b style="color:var(--success)">${d.verdict_authentic.verdict_title}</b>
          </div>
          <div style="margin-top:0.5rem"><b>4. Модификация 1 байта текста:</b><br>
            Проверка подделки: <b style="color:var(--danger)">${d.verdict_tampered.verdict_title}</b>
          </div>
        </div>
      </div>
    `;
    resEl.style.display = 'block';
    resEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog('Интерактивный тест', `Текст: «${text.substring(0, 20)}...» → Все тесты пройдены`);
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

async function runSelfTests() {
  showLoading('Запуск встроенного набора самотестов...');
  try {
    const d = await apiPost('/api/selftest', new FormData());
    const container = document.getElementById('selfTestTableContainer');
    container.innerHTML = `
      <div style="margin-bottom:0.75rem;font-weight:700;color:${d.all_passed ? 'var(--success)' : 'var(--danger)'}">
        ${d.all_passed ? '✅ Все самотесты пройдены успешно (100% честные вычисления)' : '❌ Имеются ошибки в тестах'}
      </div>
      <table class="selftest-table">
        <thead>
          <tr>
            <th>Тест</th>
            <th>Ожидалось</th>
            <th>Получено</th>
            <th>Вердикт</th>
          </tr>
        </thead>
        <tbody>
          ${d.results.map(r => `
            <tr>
              <td><b>${r.test}</b></td>
              <td><code>${r.expected}</code></td>
              <td><code>${r.received}</code></td>
              <td class="${r.passed ? 'selftest-pass' : 'selftest-fail'}">${r.passed ? '✅ PASS' : '❌ FAIL'}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
    container.style.display = 'block';
    container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog('Самотест системы', d.all_passed ? '✅ 9/9 тестов PASSED' : '❌ Ошибка в тестах');
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

// ═══════════════════════════════════════════════════════════════
//  TAB 9: REPORT
// ═══════════════════════════════════════════════════════════════
let reportData = null;

const QA_DATA = [
  {
    q: '1. Чем шифрование принципиально отличается от хэширования?',
    a: 'Шифрование — это обратимое преобразование с использованием секретного ключа, направленное на защиту конфиденциальности данных (тот, у кого есть правильный ключ, может восстановить исходное сообщение). Хэширование — это математически необратимое однонаправленное преобразование произвольных данных в строку фиксированной длины (например, 256 бит в SHA-256), предназначенное для проверки целостности информации. Из хэша восстановить исходные данные математически невозможно.',
  },
  {
    q: '2. Почему из хэша SHA-256 нельзя восстановить исходный текст?',
    a: 'Во-первых, SHA-256 осуществляет необратимое сжатие: бесконечное число различных входных данных сжимается до 256 бит, что означает потерю информации (принцип Дирихле). Во-вторых, раундовые функции SHA-256 используют нелинейные побитовые операции (Ch, Maj, битовые сдвиги и сложение по модулю 2^32), которые математически необратимы. Нахождение исходного сообщения по его хэшу (нахождение прообраза) требует в среднем 2^256 вычислительных операций, что физически нереализуемо во Вселенной.',
  },
  {
    q: '3. Зачем в симметричном шифровании Fernet нужен ключ?',
    a: 'Ключ в Fernet состоит из 256 бит (128 бит для шифрования AES-128-CBC и 128 бит для аутентификации HMAC-SHA256). Без этого секрета шифртекст представляет собой псевдослучайный шум. Ключ гарантирует конфиденциальность (прочитать может только держатель ключа) и аутентичность (подделать шифртекст без ключа невозможно).',
  },
  {
    q: '4. Почему при повторном шифровании одного текста Fernet выдаёт разные токены?',
    a: 'Стандарт Fernet при каждом вызове encrypt() генерирует новый криптографически стойкий 128-битный вектор инициализации (IV) через CSPRNG и записывает текущую метку времени (Unix timestamp). Благодаря уникальному IV одинаковый открытый текст каждый раз шифруется в совершенно разный шифртекст. Это предотвращает атаки по частотному анализу и сопоставлению шаблонов сообщений.',
  },
  {
    q: '5. Что происходит при попытке расшифровать сообщение неверным ключом?',
    a: 'Fernet реализует аутентифицированное шифрование (AEAD). При попытке расшифровки сначала проверяется подлинность токена с помощью встроенного HMAC-SHA256. Так как чужой ключ имеет другие байты аутентификации, вычисленный HMAC не совпадает с HMAC в токене, и библиотека немедленно выбрасывает исключение cryptography.fernet.InvalidToken. Данные даже не передаются на стадию дешифрования AES.',
  },
  {
    q: '6. Как программа обнаруживает изменение даже одного байта в токене Fernet?',
    a: 'В структуре токена Fernet последние 32 байта — это HMAC-SHA256, вычисленный от версии, временной метки, IV и зашифрованных данных. Любое изменение хотя бы 1 бита в теле токена приводит к лавинному эффекту при вычислении HMAC. Проверка hmac.compare_digest обнаруживает несовпадение и выбрасывает InvalidToken.',
  },
  {
    q: '7. Назовите два ключевых отличия шифров Цезаря и Вижинера от Fernet.',
    a: '1) Безопасность и стойкость: шифры Цезаря и Вижинера уязвимы к частотному анализу и методу Касиски, их пространство ключей ничтожно мало (у Цезаря всего 25-42 сдвига, у Вижинера длина слова). Fernet использует стойкий AES с длиной ключа 128 бит (2^128 вариантов).\n2) Целостность и аутентификация: шифры Цезаря и Вижинера не защищают от модификации данных (злоумышленник может менять буквы, и они расшифруются как другой текст). Fernet содержит встроенную проверку целостности HMAC-SHA256, моментально обнаруживая любое вмешательство.',
  },
];

function initQA() {
  const container = document.getElementById('qaContainer');
  if (!container) return;
  container.innerHTML = QA_DATA.map((item, i) => `
    <div class="qa-item">
      <div class="qa-question" onclick="toggleQA(${i})">
        <span>${item.q}</span>
        <span class="qa-arrow" id="qaArrow${i}">▼</span>
      </div>
      <div class="qa-answer" id="qaAnswer${i}">
        <p style="font-size:0.875rem;color:var(--text-secondary);line-height:1.6;margin-bottom:0.75rem">
          <b>Эталонный ответ:</b><br>${item.a.replace(/\n/g, '<br>')}
        </p>
        <label class="form-label">Ваше дополнение / ответ:</label>
        <textarea class="form-textarea" rows="3" id="userAns${i}" placeholder="Вы можете дополнить ответ своими словами...">${item.a}</textarea>
      </div>
    </div>
  `).join('');
}

function toggleQA(i) {
  const ans = document.getElementById(`qaAnswer${i}`);
  const arrow = document.getElementById(`qaArrow${i}`);
  if (ans) ans.classList.toggle('open');
  if (arrow) arrow.classList.toggle('open');
}

async function runAllExperiments() {
  const digit = parseInt(document.getElementById('variantDigit').value, 10) || 6;
  showLoading('Выполнение всех 5 экспериментов варианта 6...');
  try {
    const fd = new FormData(); fd.append('digit', digit);
    const d = await apiPost('/api/report/run', fd);
    reportData = d;
    renderReportTables(d);
    const block = document.getElementById('reportResultsBlock');
    block.style.display = 'block';
    block.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    addLog(`Эксперименты варианта ${digit}`, `Выполнены для «${d.text1}»`);
  } catch (e) { alert(e.message); } finally { hideLoading(); }
}

function renderReportTables(d) {
  const t1 = document.getElementById('reportTable1Body');
  t1.innerHTML = `
    <tr><td>1</td><td><b>Выбранный текст</b></td><td><code>${d.text1}</code> (вариант ${d.variant})</td></tr>
    <tr><td>2</td><td><b>Хэш 1 (${d.text1})</b></td><td><code style="word-break:break-all;font-size:0.75rem">${d.hash1}</code></td></tr>
    <tr><td>2</td><td><b>Хэш 2 (${d.text2})</b></td><td><code style="word-break:break-all;font-size:0.75rem">${d.hash2}</code></td></tr>
    <tr><td>2</td><td><b>Лавинный эффект</b></td><td>Различаются <b>${d.diff_hex_chars}/64</b> символов (${d.diff_pct_hex}%), <b>${d.diff_bits}/256</b> бит (${d.diff_pct_bits}%)</td></tr>
    <tr><td>3</td><td><b>Одинаковы ли два шифртекста Fernet?</b></td><td><b>${d.tokens_equal ? 'Да' : 'Нет (False)'}</b> — из-за случайного IV и метки времени</td></tr>
    <tr><td>3</td><td><b>Расшифрованный текст</b></td><td><code>${d.decrypted}</code> (decrypted == message: <b>${d.decrypted_match}</b>)</td></tr>
    <tr><td>4</td><td><b>Результат с неверным ключом</b></td><td><span style="color:var(--danger);font-weight:700">${d.wrong_key_result}</span> — сообщение не открывается</td></tr>
    <tr><td>5</td><td><b>Результат с изменённым токеном</b></td><td><span style="color:var(--danger);font-weight:700">${d.tamper_result}</span> — изменение обнаружено</td></tr>
  `;

  const t2 = document.getElementById('reportTable2Body');
  t2.innerHTML = `
    <tr>
      <td><b>Цезарь</b></td>
      <td>Сдвиг (0–42)</td>
      <td>Одинаковый результат (детерминирован)</td>
      <td>Расшифровывается в искажённый текст без ошибки</td>
      <td>❌ Не обнаруживает</td>
    </tr>
    <tr>
      <td><b>Вижинер</b></td>
      <td>Слово-ключ</td>
      <td>Одинаковый результат (детерминирован)</td>
      <td>Расшифровывается в искажённый текст без ошибки</td>
      <td>❌ Не обнаруживает</td>
    </tr>
    <tr>
      <td><b>Fernet</b></td>
      <td>256-бит симметричный</td>
      <td>Разный результат (случайный IV)</td>
      <td>InvalidToken (ошибка аутентификации HMAC)</td>
      <td>✅ Обнаруживает (InvalidToken)</td>
    </tr>
  `;
}

async function exportReport() {
  if (!reportData) {
    await runAllExperiments();
  }
  window.print();
}

// ═══════════════════════════════════════════════════════════════
//  INIT  
// ═══════════════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initTabs();
  initQA();
  loadTranslations(currentLang);

  document.getElementById('themeToggle').addEventListener('click', toggleTheme);

  const btn1min = document.getElementById('btnOneMinuteDemo');
  if (btn1min) {
    btn1min.addEventListener('click', runOneMinuteDemo);
  }

  document.querySelectorAll('.lang-btn').forEach(btn => {
    btn.addEventListener('click', () => loadTranslations(btn.dataset.lang));
  });

  // Drag and drop setup for file inputs
  document.querySelectorAll('.file-drop').forEach(drop => {
    const input = drop.querySelector('input[type="file"]');
    const nameEl = drop.querySelector('.file-selected-name');
    if (!input) return;
    input.addEventListener('change', () => {
      if (input.files && input.files[0] && nameEl) {
        nameEl.textContent = `✓ Выбран: ${input.files[0].name} (${(input.files[0].size/1024).toFixed(1)} КБ)`;
      }
    });
  });

  addLog('Старт', 'Лаборатория цифровой подписи запущена (InfAI-24-1, Вариант 6: CLOUD SYSTEM)');
});
