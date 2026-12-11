"""
cryptanalysis.py — взлом классических шифров без ключа.
Автор: Әділет Ерланұлы, InfAI-24-1, вариант 6.

  • Частотный анализ (распределение букв в шифротексте vs. эталон языка)
  • Взлом Цезаря: перебор всех сдвигов + критерий хи-квадрат (χ²)
  • Взлом Виженера: длина ключа по индексу совпадений (Фридман) → каждый столбец как Цезарь

Алфавиты совпадают с crypto_service.py: латиница (26) и кириллица РУ/КЗ (42),
поэтому взламывается всё, что шифрует вкладка «Теория».
"""

from __future__ import annotations

from typing import Dict, List, Optional

from crypto_service import KZ_LOWER, LATIN_LOWER, caesar_cipher, vigenere_cipher

# Эталонные частоты букв, % (английский — классическая таблица; русский — НКРЯ;
# казахский — приближённая оценка по корпусу текстов)
FREQ_EN = {
    "a": 8.17, "b": 1.49, "c": 2.78, "d": 4.25, "e": 12.70, "f": 2.23, "g": 2.02, "h": 6.09, "i": 6.97,
    "j": 0.15, "k": 0.77, "l": 4.03, "m": 2.41, "n": 6.75, "o": 7.51, "p": 1.93, "q": 0.10, "r": 5.99,
    "s": 6.33, "t": 9.06, "u": 2.76, "v": 0.98, "w": 2.36, "x": 0.15, "y": 1.97, "z": 0.07,
}
FREQ_RU = {
    "о": 10.97, "е": 8.45, "а": 8.01, "и": 7.35, "н": 6.70, "т": 6.26, "с": 5.47, "р": 4.73, "в": 4.54,
    "л": 4.40, "к": 3.49, "м": 3.21, "д": 2.98, "п": 2.81, "у": 2.62, "я": 2.01, "ы": 1.90, "ь": 1.74,
    "г": 1.70, "з": 1.65, "б": 1.59, "ч": 1.44, "й": 1.21, "х": 0.97, "ж": 0.94, "ш": 0.73, "ю": 0.64,
    "ц": 0.48, "щ": 0.36, "э": 0.32, "ф": 0.26, "ъ": 0.04, "ё": 0.04,
}
FREQ_KK = {
    "а": 12.8, "е": 8.6, "н": 7.0, "ы": 6.3, "р": 5.8, "л": 5.6, "і": 5.5, "т": 5.4, "қ": 3.9, "д": 3.8,
    "с": 3.7, "о": 3.6, "к": 3.5, "м": 3.3, "б": 3.0, "у": 2.6, "ж": 2.4, "з": 2.0, "ә": 1.8, "и": 1.8,
    "ғ": 1.6, "ш": 1.5, "ұ": 1.4, "й": 1.3, "ң": 1.0, "ү": 1.0, "ө": 0.9, "п": 0.9, "г": 0.6, "я": 0.3,
    "ы_": 0.0,
}
FREQ_KK.pop("ы_")

LANGS = {
    "en": {"alphabet": LATIN_LOWER, "freq": FREQ_EN, "name": "English"},
    "ru": {"alphabet": KZ_LOWER, "freq": FREQ_RU, "name": "Русский"},
    "kk": {"alphabet": KZ_LOWER, "freq": FREQ_KK, "name": "Қазақша"},
}


def detect_language(text: str) -> str:
    lat = sum(1 for c in text.lower() if c in LATIN_LOWER)
    cyr = sum(1 for c in text.lower() if c in KZ_LOWER)
    return "en" if lat >= cyr else "ru"


def _expected(lang: str) -> List[float]:
    cfg = LANGS[lang]
    total = sum(cfg["freq"].values())
    # сглаживание: буквы, которых в языке почти нет, получают малую ненулевую вероятность
    return [max(cfg["freq"].get(ch, 0.0), 0.02) / total for ch in cfg["alphabet"]]


def letters_of(text: str, alphabet: str) -> List[int]:
    return [alphabet.index(c) for c in text.lower() if c in alphabet]


def counts(indices: List[int], m: int) -> List[int]:
    c = [0] * m
    for i in indices:
        c[i] += 1
    return c


def chi_squared(indices: List[int], lang: str, shift: int = 0) -> float:
    """χ² между наблюдаемыми частотами (после обратного сдвига) и эталоном языка. Меньше — лучше."""
    alphabet = LANGS[lang]["alphabet"]
    m = len(alphabet)
    n = len(indices)
    if n == 0:
        return float("inf")
    exp = _expected(lang)
    obs = counts([(i - shift) % m for i in indices], m)
    return sum((obs[k] - n * exp[k]) ** 2 / (n * exp[k]) for k in range(m))


def index_of_coincidence(indices: List[int], m: int) -> float:
    n = len(indices)
    if n < 2:
        return 0.0
    c = counts(indices, m)
    return sum(x * (x - 1) for x in c) / (n * (n - 1))


def frequency_table(text: str, lang: str) -> List[Dict]:
    alphabet = LANGS[lang]["alphabet"]
    idx = letters_of(text, alphabet)
    n = max(len(idx), 1)
    c = counts(idx, len(alphabet))
    exp = LANGS[lang]["freq"]
    total = sum(exp.values())
    return [{"letter": ch, "count": c[i], "observed": round(100 * c[i] / n, 2),
             "expected": round(100 * exp.get(ch, 0) / total, 2)} for i, ch in enumerate(alphabet)]


# ═════════════════════════════════════════════
#  Цезарь
# ═════════════════════════════════════════════

def break_caesar(ciphertext: str, lang: Optional[str] = None) -> Dict:
    lang = lang or detect_language(ciphertext)
    alphabet = LANGS[lang]["alphabet"]
    idx = letters_of(ciphertext, alphabet)
    if len(idx) < 8:
        raise ValueError("too_short")
    scores = []
    for s in range(len(alphabet)):
        scores.append({"shift": s, "chi2": round(chi_squared(idx, lang, s), 1),
                       "preview": caesar_cipher(ciphertext[:70], s, False)})
    scores.sort(key=lambda x: x["chi2"])
    best = scores[0]["shift"]
    return {
        "lang": lang, "alphabet_size": len(alphabet), "letters": len(idx),
        "shift": best, "plaintext": caesar_cipher(ciphertext, best, False),
        "candidates": scores[:6], "frequencies": frequency_table(ciphertext, lang),
        "plain_frequencies": frequency_table(caesar_cipher(ciphertext, best, False), lang),
    }


# ═════════════════════════════════════════════
#  Виженер
# ═════════════════════════════════════════════

def break_vigenere(ciphertext: str, lang: Optional[str] = None, max_len: int = 16,
                   force_length: Optional[int] = None) -> Dict:
    lang = lang or detect_language(ciphertext)
    alphabet = LANGS[lang]["alphabet"]
    m = len(alphabet)
    idx = letters_of(ciphertext, alphabet)
    if len(idx) < 30:
        raise ValueError("too_short")
    max_len = max(1, min(max_len, len(idx) // 6))
    # Позиция в ключе сдвигается на КАЖДОЙ букве (и латинской, и кириллической) — как в crypto_service,
    # поэтому столбцы считаем по общему потоку букв, а статистику — только по буквам нужного алфавита.
    stream = []
    for c in ciphertext.lower():
        if c in alphabet:
            stream.append(alphabet.index(c))
        elif c in LATIN_LOWER or c in KZ_LOWER:
            stream.append(None)

    ic_lang = sum(p * p for p in _expected(lang))
    ic_random = 1 / m

    # 1) Для каждой длины L: средний индекс совпадений столбцов и ключ по χ²
    trials = []
    for L in range(1, max_len + 1):
        cols = [[v for v in stream[i::L] if v is not None] for i in range(L)]
        ic = sum(index_of_coincidence(c, m) for c in cols) / L
        shifts = [min(range(m), key=lambda s, c=c: chi_squared(c, lang, s)) for c in cols]
        chi_total = sum(chi_squared(c, lang, s) for c, s in zip(cols, shifts))
        trials.append({"length": L, "ic": round(ic, 4), "chi2": round(chi_total / L, 1),
                       "chi_norm": chi_total / len(idx), "shifts": shifts})

    # 2) Выбираем наименьшую длину, чей IC близок к IC языка (кратные длины дают такой же IC)
    best_ic = max(t["ic"] for t in trials)
    threshold = ic_random + 0.75 * (best_ic - ic_random)
    # среди длин с высоким IC берём наименьшую, у которой χ² на букву почти минимален
    # (делитель настоящей длины, например 3 для «КОРКЫТ», даёт заметно худший χ²)
    candidates = [t for t in trials if t["ic"] >= threshold]
    best_norm = min(t["chi_norm"] for t in candidates)
    chosen = next(t for t in candidates if t["chi_norm"] <= best_norm * 1.2)
    auto_length = chosen["length"]
    if force_length:
        chosen = next((t for t in trials if t["length"] == force_length), chosen)

    shifts = chosen["shifts"]
    for p in range(1, len(shifts) if not force_length else 1):  # ключ «КІЛТКІЛТ» → «КІЛТ»
        if len(shifts) % p == 0 and shifts == shifts[:p] * (len(shifts) // p):
            shifts = shifts[:p]
            break
    key = "".join(alphabet[s] for s in shifts)
    plaintext = vigenere_cipher(ciphertext, key, False)
    return {
        "lang": lang, "alphabet_size": m, "letters": len(idx),
        "key_length": len(key), "key": key.upper(), "plaintext": plaintext,
        "ic_language": round(ic_lang, 4), "ic_random": round(ic_random, 4), "ic_cipher": round(index_of_coincidence(idx, m), 4),
        "auto_length": auto_length, "forced": bool(force_length),
        "trials": [{k: v for k, v in t.items() if k not in ("shifts", "chi_norm")} for t in trials],
        "frequencies": frequency_table(ciphertext, lang),
    }


SAMPLES = {
    "ru": ("Криптография возникла задолго до появления компьютеров. Ещё Юлий Цезарь сдвигал буквы алфавита, "
           "чтобы враги не могли прочитать его письма. Но у такого шифра есть слабость: частоты букв "
           "сохраняются. В русском языке чаще всего встречаются буквы о, е и а, поэтому достаточно посчитать "
           "буквы в перехваченном сообщении, и сдвиг становится очевидным. Шифр Виженера долго считали "
           "неуязвимым, пока Касиски и Фридман не показали, как найти длину ключа по повторениям и индексу "
           "совпадений. Современные шифры, например AES, устроены так, что никакой статистики в шифротексте "
           "не остаётся."),
    "en": ("Cryptography is the practice of protecting information by transforming it into a form that only "
           "the intended recipient can read. Classical ciphers such as the Caesar and Vigenere ciphers were "
           "used for centuries, but they leak the statistics of the language. Frequency analysis, first "
           "described by the Arab scholar Al Kindi in the ninth century, counts how often each letter appears "
           "and compares it with the expected frequencies of English, where the letters e, t and a are the "
           "most common. Modern ciphers like AES leave no such patterns in the ciphertext."),
    "kk": ("Криптография ақпаратты бөгде адамдардан қорғау туралы ғылым. Ерте заманда Юлий Цезарь әріптерді "
           "алфавит бойынша жылжытып, хаттарын жасырған. Бірақ мұндай шифрдың әлсіз жағы бар: әріптердің "
           "жиілігі сақталады. Қазақ тілінде а, е және н әріптері жиі кездеседі, сондықтан шифрланған мәтіндегі "
           "әріптерді санап, жылжуды оңай табуға болады. Қазіргі заманғы шифрлар, мысалы AES, мәтінде ешқандай "
           "статистика қалдырмайды және кілтсіз ашу мүмкін емес."),
}
