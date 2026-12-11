"""
tests/test_crypto.py — Комплексный набор модульных тестов для crypto_service.py.
Все тесты проверяют реальные криптографические вычисления.
Запуск: pytest tests/ -v
"""
import pytest
import base64
import hashlib
import hmac as hmac_module
from cryptography.fernet import InvalidToken

from crypto_service import (
    sha256_hex,
    compare_hashes,
    sha256_reverse_demo,
    fernet_generate_key,
    fernet_encrypt,
    fernet_decrypt,
    fernet_tamper_token,
    hmac_compute,
    hmac_verify,
    generate_keypair,
    sign_document,
    verify_document,
    caesar_cipher,
    vigenere_cipher,
    get_crypto_environment_info,
)


# ─────────────────────────────────────────────
#  SHA-256 Tests
# ─────────────────────────────────────────────

class TestSHA256:
    def test_variant_6_cloud_system(self):
        """
        Тест для Варианта 6:
        - хэш CLOUD SYSTEM = 777ab4ccfb8bc75d17889f5d95d52384e3f6ce1dda7edacc7ebc141a6255d4f4
        - хэш CLOUD SYSTEM! = e40cd626b35c19f4e52ac7206ba036e370c4b851a0c233f35c0f2b884a742257
        - различаются 64 из 64 позиций (100%), 138 из 256 бит.
        """
        h1 = sha256_hex(b"CLOUD SYSTEM")
        h2 = sha256_hex(b"CLOUD SYSTEM!")
        assert h1 == "777ab4ccfb8bc75d17889f5d95d52384e3f6ce1dda7edacc7ebc141a6255d4f4"
        assert h2 == "e40cd626b35c19f4e52ac7206ba036e370c4b851a0c233f35c0f2b884a742257"
        
        comp = compare_hashes(h1, h2)
        assert comp["diff_hex_chars"] == 64
        assert comp["pct_hex"] == 100.0
        assert comp["diff_bits"] == 138

    def test_known_vector_informatika(self):
        """Тест-вектор из лабораторной: INFORMATIKA."""
        expected = "f033420fc901d1518d3cb7b3c2fa41f77b28d49db4ecb55d24a2d2b798dd83c2"
        assert sha256_hex(b"INFORMATIKA") == expected

    def test_known_vector_informatika_excl(self):
        """Тест-вектор из лабораторной: INFORMATIKA!."""
        expected = "7bf5dd319e3d14e34525424ff231b468d1f999907656e1450c59653f1be63a5f"
        assert sha256_hex(b"INFORMATIKA!") == expected

    def test_empty_string_hash(self):
        """SHA-256 пустой строки — общеизвестное эталонное значение."""
        expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert sha256_hex(b"") == expected

    def test_deterministic(self):
        """SHA-256 всегда детерминирован."""
        assert sha256_hex(b"test data") == sha256_hex(b"test data")

    def test_compare_identical_hashes(self):
        """Сравнение одинаковых хэшей дает 0 различий."""
        h = sha256_hex(b"test")
        result = compare_hashes(h, h)
        assert result["diff_hex_chars"] == 0
        assert result["diff_bits"] == 0

    def test_compare_clean_whitespace_and_case(self):
        """compare_hashes очищает пробелы и приводит к нижнему регистру."""
        h = sha256_hex(b"test")
        result = compare_hashes("  " + h.upper() + " ", h.lower())
        assert result["diff_hex_chars"] == 0

    def test_reverse_demo_dictionary_hit_and_miss(self):
        """Демонстрация перебора словаря."""
        h_found = sha256_hex(b"CLOUD SYSTEM")
        res1 = sha256_reverse_demo(h_found)
        assert res1["found"] is True
        assert res1["preimage"] == "CLOUD SYSTEM"

        h_miss = sha256_hex(b"unknown_cryptographic_preimage_xyz_123")
        res2 = sha256_reverse_demo(h_miss)
        assert res2["found"] is False


# ─────────────────────────────────────────────
#  Fernet Tests
# ─────────────────────────────────────────────

class TestFernet:
    def test_keygen_valid(self):
        """Ключ Fernet — 44 символа в base64."""
        key = fernet_generate_key()
        assert len(key) == 44

    def test_encrypt_decrypt_roundtrip(self):
        """Шифрование и расшифровка возвращают точный исходный текст."""
        key = fernet_generate_key()
        msg = "CLOUD SYSTEM — құпия хабарлама"
        enc = fernet_encrypt(msg, key)
        dec = fernet_decrypt(enc["token_1"], key)
        assert dec["success"] is True
        assert dec["decrypted"] == msg

    def test_double_encrypt_tokens_not_equal(self):
        """Два токена одного сообщения никогда не равны (случайный IV и timestamp)."""
        key = fernet_generate_key()
        enc = fernet_encrypt("CLOUD SYSTEM", key)
        assert enc["tokens_equal"] is False
        assert enc["token_1"] != enc["token_2"]

    def test_wrong_key_fails(self):
        """Расшифровка неверным ключом возвращает ошибку InvalidToken."""
        k1 = fernet_generate_key()
        k2 = fernet_generate_key()
        enc = fernet_encrypt("secret", k1)
        dec = fernet_decrypt(enc["token_1"], k2)
        assert dec["success"] is False
        assert "InvalidToken" in dec["error"]

    def test_tamper_token_detected(self):
        """Изменение 1 байта в токене Fernet обнаруживается (HMAC ломается)."""
        key = fernet_generate_key()
        enc = fernet_encrypt("CLOUD SYSTEM", key)
        tampered = fernet_tamper_token(enc["token_1"])
        assert tampered != enc["token_1"]
        dec = fernet_decrypt(tampered, key)
        assert dec["success"] is False


# ─────────────────────────────────────────────
#  HMAC Tests
# ─────────────────────────────────────────────

class TestHMAC:
    def test_rfc4231_test_case_1(self):
        """
        RFC 4231 HMAC-SHA-256 Test Case 1:
        Key  = 20 bytes of 0x0b
        Data = 'Hi There'
        Digest = b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
        """
        key = (b"\x0b" * 20).decode("latin-1")
        data = b"Hi There"
        expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        actual = hmac_module.new(key.encode("latin-1"), data, hashlib.sha256).hexdigest()
        assert actual == expected
        assert hmac_verify(data, key, expected) is True

    def test_hmac_verify_tampered_fails(self):
        """Изменение данных ломает HMAC."""
        key = "my-secret-key"
        data = b"CLOUD SYSTEM"
        mac = hmac_compute(data, key)
        assert hmac_verify(data, key, mac) is True
        assert hmac_verify(b"CLOUD SYSTEM!", key, mac) is False

    def test_hmac_verify_cleans_spaces_and_case(self):
        """hmac_verify нечувствителен к пробелам и регистру."""
        key = "shared"
        data = b"document"
        mac = hmac_compute(data, key)
        assert hmac_verify(data, key, "  " + mac.upper() + " ") is True


# ─────────────────────────────────────────────
#  Digital Signature Tests
# ─────────────────────────────────────────────

class TestDigitalSignature:
    def test_ed25519_keygen_and_sign(self):
        """Ed25519 генерация ключей и подписание."""
        keys = generate_keypair("Ed25519")
        assert "BEGIN PRIVATE KEY" in keys["private_pem"]
        assert "BEGIN PUBLIC KEY" in keys["public_pem"]
        assert len(keys["fingerprint"]) == 64

        doc_bytes = b"CLOUD SYSTEM official document"
        pkg = sign_document(doc_bytes, "doc.txt", keys["private_pem"], "Ed25519")
        assert pkg["sha256"] == sha256_hex(doc_bytes)

        # Честная проверка
        res = verify_document(doc_bytes, pkg)
        assert res["verdict"] == "AUTHENTIC"
        assert res["step1_hash_match"] is True
        assert res["step2_sig_valid"] is True

    def test_ed25519_deterministic(self):
        """Ed25519 является детерминированной подписью (RFC 8032): две подписи одинаковы."""
        keys = generate_keypair("Ed25519")
        doc = b"CLOUD SYSTEM"
        pkg1 = sign_document(doc, "doc.txt", keys["private_pem"], "Ed25519")
        pkg2 = sign_document(doc, "doc.txt", keys["private_pem"], "Ed25519")
        assert pkg1["signature_b64"] == pkg2["signature_b64"]

    def test_rsa_pss_probabilistic(self):
        """RSA-PSS является вероятностной подписью: две подписи одного документа РАЗНЫЕ из-за соли."""
        keys = generate_keypair("RSA-PSS")
        doc = b"CLOUD SYSTEM"
        pkg1 = sign_document(doc, "doc.txt", keys["private_pem"], "RSA-PSS")
        pkg2 = sign_document(doc, "doc.txt", keys["private_pem"], "RSA-PSS")
        assert pkg1["signature_b64"] != pkg2["signature_b64"]

        # Обе при этом успешно проверяются
        assert verify_document(doc, pkg1)["verdict"] == "AUTHENTIC"
        assert verify_document(doc, pkg2)["verdict"] == "AUTHENTIC"

    def test_scenario_b_tampered_document(self):
        """Сценарий Б: Документ изменён после подписания -> DOCUMENT_TAMPERED."""
        keys = generate_keypair("Ed25519")
        orig_doc = b"Original text"
        pkg = sign_document(orig_doc, "doc.txt", keys["private_pem"], "Ed25519")

        tampered_doc = b"Original text modified"
        res = verify_document(tampered_doc, pkg)
        assert res["verdict"] == "DOCUMENT_TAMPERED"
        assert res["step1_hash_match"] is False

    def test_scenario_c_foreign_public_key(self):
        """Сценарий В: Проверка чужим открытым ключом -> SIGNATURE_INVALID."""
        keys_alice = generate_keypair("Ed25519")
        keys_eve = generate_keypair("Ed25519")
        doc = b"Official contract"
        pkg = sign_document(doc, "contract.txt", keys_alice["private_pem"], "Ed25519")

        # Подменяем открытый ключ на ключ Евы
        pkg["public_key_pem"] = keys_eve["public_pem"]
        pkg["fingerprint"] = keys_eve["fingerprint"]
        res = verify_document(doc, pkg)
        assert res["verdict"] == "SIGNATURE_INVALID"
        assert res["step2_sig_valid"] is False

    def test_scenario_d_damaged_signature(self):
        """Сценарий Г: Подпись повреждена (1 байт) -> SIGNATURE_INVALID."""
        keys = generate_keypair("Ed25519")
        doc = b"Official contract"
        pkg = sign_document(doc, "contract.txt", keys["private_pem"], "Ed25519")

        sig_raw = bytearray(base64.b64decode(pkg["signature_b64"]))
        sig_raw[10] ^= 1
        pkg["signature_b64"] = base64.b64encode(bytes(sig_raw)).decode("utf-8")

        res = verify_document(doc, pkg)
        assert res["verdict"] == "SIGNATURE_INVALID"
        assert res["step2_sig_valid"] is False

    def test_fingerprint_verification(self):
        """Проверка отпечатка: верный отпечаток -> AUTHENTIC, неверный -> UNKNOWN_SIGNER."""
        keys = generate_keypair("Ed25519")
        doc = b"Test"
        pkg = sign_document(doc, "doc.txt", keys["private_pem"], "Ed25519")

        # Верный отпечаток
        res_ok = verify_document(doc, pkg, trusted_fingerprint=keys["fingerprint"])
        assert res_ok["verdict"] == "AUTHENTIC"
        assert res_ok["step3_fingerprint_match"] is True

        # Чужой отпечаток
        other_keys = generate_keypair("Ed25519")
        res_fail = verify_document(doc, pkg, trusted_fingerprint=other_keys["fingerprint"])
        assert res_fail["verdict"] == "UNKNOWN_SIGNER"
        assert res_fail["step3_fingerprint_match"] is False


# ─────────────────────────────────────────────
#  Caesar & Vigenere (Latin, Russian, Kazakh)
# ─────────────────────────────────────────────

class TestCiphersBilingual:
    def test_caesar_latin(self):
        orig = "CLOUD SYSTEM"
        enc = caesar_cipher(orig, 3, True)
        dec = caesar_cipher(enc, 3, False)
        assert dec == orig

    def test_caesar_kazakh(self):
        """Проверка казахских специфических букв (Ә, ң, ғ, ү, ұ, қ, ө, һ, і)."""
        orig = "Әділет Ерланұлы — Қазақстан"
        enc = caesar_cipher(orig, 5, True)
        assert enc != orig
        dec = caesar_cipher(enc, 5, False)
        assert dec == orig

    def test_vigenere_kazakh(self):
        """Шифр Вижинера с казахским текстом и ключом."""
        orig = "ҚҰПИЯ АҚПАРАТ"
        key = "КІЛТ"
        enc = vigenere_cipher(orig, key, True)
        dec = vigenere_cipher(enc, key, False)
        assert dec == orig


# ─────────────────────────────────────────────
#  System Info Inspection
# ─────────────────────────────────────────────

def test_environment_info():
    info = get_crypto_environment_info()
    assert "python_version" in info
    assert "cryptography_version" in info
    assert "sha256" in info["available_hashes"]
