"""
Comprehensive tests for the Hash Identifier tool.

Covers:
  - Tier 1: Prefix rules, hex length rules, JSON output
  - Tier 2: File/stdin batch, hashcat modes, non-hash detection
  - Tier 3: Split-and-identify for colon-separated records
"""

import json
from hash_identifier.core import (
    identify_hash,
    detect_non_hash,
    split_and_identify,
    HASH_TABLE,
    is_hex,
    is_base64_like,
)
from hash_identifier.cli import _results_to_json


# ===================================================================
# Helper to extract names from results
# ===================================================================

def _names(results):
    return [r.signature.name for r in results]


# ===================================================================
# TIER 0 — Basic sanity
# ===================================================================

class TestBasicIdentification:
    def test_md5(self):
        results = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        names = _names(results)
        assert "MD5" in names
        assert "NTLM" in names   # same length + charset
        assert "SHA-1" not in names

    def test_sha1(self):
        results = identify_hash("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
        names = _names(results)
        assert "SHA-1" in names
        assert "MD5" not in names

    def test_sha256(self):
        h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        results = identify_hash(h)
        names = _names(results)
        assert "SHA-256" in names

    def test_sha512(self):
        h = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" \
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        results = identify_hash(h)
        names = _names(results)
        assert "SHA-512" in names

    def test_bcrypt(self):
        h = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjIQ68YbaS"
        results = identify_hash(h)
        names = _names(results)
        assert "bcrypt" in names

    def test_argon2id(self):
        h = "$argon2id$v=19$m=65536,t=3,p=4$some-salt$some-hash"
        results = identify_hash(h)
        names = _names(results)
        assert "Argon2id" in names

    def test_no_match_short_string(self):
        results = identify_hash("12345")
        assert len(results) == 0

    def test_invalid_hex_characters_rejected(self):
        # 32 chars but contains 'Z' which isn't hex
        h = "5f4dcc3b5aa765d61d8327deb882cf9Z"
        results = identify_hash(h)
        names = _names(results)
        assert "MD5" not in names
        assert "NTLM" not in names


# ===================================================================
# TIER 1 — Challenge 1.1: New prefix rules
# ===================================================================

class TestNewPrefixRules:
    def test_pbkdf2_atlassian(self):
        h = "$pbkdf2$10000$somesalt$somehash"
        results = identify_hash(h)
        names = _names(results)
        assert "PBKDF2-SHA1 (Atlassian)" in names

    def test_macos_ml(self):
        h = "$ml$28000$somesalt$somehash"
        results = identify_hash(h)
        names = _names(results)
        assert any("macOS" in n or "iCloud" in n for n in names)

    def test_ldap_pbkdf2(self):
        h = "{x-pbkdf2}somehash"
        results = identify_hash(h)
        names = _names(results)
        assert "PBKDF2 (LDAP-style)" in names

    def test_sha1crypt(self):
        h = "$sha1$10000$somesalt$somehash"
        results = identify_hash(h)
        names = _names(results)
        assert "sha1crypt" in names

    def test_solaris_md5_crypt(self):
        h = "$md5,rounds=10000$somesalt$somehash"
        results = identify_hash(h)
        names = _names(results)
        assert "Solaris MD5 crypt" in names

    def test_pbkdf2_sha256(self):
        h = "$pbkdf2-sha256$10000$salt$hash"
        results = identify_hash(h)
        names = _names(results)
        assert "PBKDF2-SHA256" in names

    def test_wordpress(self):
        h = "$P$B12345678901234567890123456789x"
        results = identify_hash(h)
        names = _names(results)
        assert any("WordPress" in n for n in names)

    def test_drupal(self):
        h = "$S$D1234567890abcdef1234567890abcdef"
        results = identify_hash(h)
        names = _names(results)
        assert any("Drupal" in n for n in names)


# ===================================================================
# TIER 1 — Challenge 1.2: Tiger-128 (24 hex chars)
# ===================================================================

class TestTiger128:
    def test_tiger128_24_hex(self):
        h = "abcdef1234567890abcdef12"
        results = identify_hash(h)
        names = _names(results)
        assert "Tiger-128" in names

    def test_tiger128_rejects_non_hex(self):
        h = "abcdef1234567890abcdefZZ"
        results = identify_hash(h)
        names = _names(results)
        assert "Tiger-128" not in names


# ===================================================================
# TIER 1 — Challenge 1.3: JSON output
# ===================================================================

class TestJsonOutput:
    def test_json_output_is_valid(self):
        results = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        json_str = _results_to_json("5f4dcc3b5aa765d61d8327deb882cf99", results)
        parsed = json.loads(json_str)
        assert "input" in parsed
        assert "candidates" in parsed
        assert parsed["input"] == "5f4dcc3b5aa765d61d8327deb882cf99"
        assert len(parsed["candidates"]) > 0

    def test_json_contains_hashcat_mode(self):
        results = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        json_str = _results_to_json("5f4dcc3b5aa765d61d8327deb882cf99", results)
        parsed = json.loads(json_str)
        md5_candidate = next(c for c in parsed["candidates"] if c["name"] == "MD5")
        assert md5_candidate["hashcat_mode"] == 0


# ===================================================================
# TIER 2 — Challenge 2.2: Hashcat mode hints
# ===================================================================

class TestHashcatModes:
    def test_md5_mode_is_0(self):
        results = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        md5 = next(r for r in results if r.signature.name == "MD5")
        assert md5.signature.hashcat_mode == 0

    def test_sha1_mode_is_100(self):
        results = identify_hash("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
        sha1 = next(r for r in results if r.signature.name == "SHA-1")
        assert sha1.signature.hashcat_mode == 100

    def test_bcrypt_mode_is_3200(self):
        h = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjIQ68YbaS"
        results = identify_hash(h)
        bc = next(r for r in results if r.signature.name == "bcrypt")
        assert bc.signature.hashcat_mode == 3200

    def test_sha256_mode_is_1400(self):
        h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        results = identify_hash(h)
        sha256 = next(r for r in results if r.signature.name == "SHA-256")
        assert sha256.signature.hashcat_mode == 1400

    def test_ntlm_mode_is_1000(self):
        results = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        ntlm = next(r for r in results if r.signature.name == "NTLM")
        assert ntlm.signature.hashcat_mode == 1000

    def test_john_name_present(self):
        results = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        md5 = next(r for r in results if r.signature.name == "MD5")
        assert md5.signature.john_name == "raw-md5"


# ===================================================================
# TIER 2 — Challenge 2.3: Non-hash detection
# ===================================================================

class TestNonHashDetection:
    def test_url_detected(self):
        result = detect_non_hash("https://example.com/page?q=1")
        assert result is not None
        assert result.input_type == "URL"

    def test_http_url_detected(self):
        result = detect_non_hash("http://192.168.1.1/admin")
        assert result is not None
        assert result.input_type == "URL"

    def test_hex_address_detected(self):
        result = detect_non_hash("0x742d35Cc6634C0532925a3b844Bc9e7595f2bD3e")
        assert result is not None
        assert result.input_type == "Hex Address"

    def test_jwt_detected(self):
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        result = detect_non_hash(jwt)
        assert result is not None
        assert result.input_type == "JWT"

    def test_base58_bitcoin_address(self):
        # A typical Bitcoin P2PKH address
        result = detect_non_hash("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
        assert result is not None
        assert "Base58" in result.input_type

    def test_base32_totp_secret(self):
        result = detect_non_hash("JBSWY3DPEHPK3PXP")
        assert result is not None
        assert result.input_type == "Base32"

    def test_normal_hash_not_flagged(self):
        result = detect_non_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        assert result is None


# ===================================================================
# TIER 2 — Confidence levels
# ===================================================================

class TestConfidence:
    def test_prefix_match_is_high_confidence(self):
        h = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjIQ68YbaS"
        results = identify_hash(h)
        bc = next(r for r in results if r.signature.name == "bcrypt")
        assert bc.confidence == "HIGH"

    def test_hex_only_match_is_medium_confidence(self):
        results = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        md5 = next(r for r in results if r.signature.name == "MD5")
        assert md5.confidence == "MEDIUM"


# ===================================================================
# TIER 3 — Challenge 3.1: Split-and-identify
# ===================================================================

class TestSplitAndIdentify:
    def test_user_hash_salt(self):
        record = "admin:5f4dcc3b5aa765d61d8327deb882cf99:s4lt"
        results = split_and_identify(record)
        assert len(results) == 3

        # admin should be detected as username
        assert results[0].field_type == "username"
        assert results[0].field_value == "admin"

        # The MD5 hash should be detected as hash
        assert results[1].field_type == "hash"
        assert any(m.signature.name == "MD5" for m in results[1].matches)

        # s4lt should be detected as salt
        assert results[2].field_type == "salt"

    def test_single_field(self):
        record = "5f4dcc3b5aa765d61d8327deb882cf99"
        results = split_and_identify(record)
        assert len(results) == 1
        assert results[0].field_type == "hash"

    def test_empty_field(self):
        record = "admin::hash"
        results = split_and_identify(record)
        assert results[1].field_type == "empty"

    def test_email_as_username(self):
        record = "user@example.com:5f4dcc3b5aa765d61d8327deb882cf99"
        results = split_and_identify(record)
        assert results[0].field_type == "username"
        assert results[0].field_value == "user@example.com"


# ===================================================================
# TIER 1 — Additional hash family tests
# ===================================================================

class TestMoreHashFamilies:
    def test_sha384(self):
        h = "a" * 96
        results = identify_hash(h)
        names = _names(results)
        assert "SHA-384" in names

    def test_sha3_256(self):
        h = "a" * 64
        results = identify_hash(h)
        names = _names(results)
        assert "SHA3-256" in names

    def test_whirlpool(self):
        h = "a" * 128
        results = identify_hash(h)
        names = _names(results)
        assert "Whirlpool" in names

    def test_mysql_pre41(self):
        h = "abcdef1234567890"
        results = identify_hash(h)
        names = _names(results)
        assert "MySQL (Pre 4.1)" in names

    def test_kerberos_asrep(self):
        h = "$krb5asrep$23$user@DOMAIN.COM:hash"
        results = identify_hash(h)
        names = _names(results)
        assert "Kerberos 5 AS-REP" in names

    def test_ldap_ssha(self):
        h = "{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="
        results = identify_hash(h)
        names = _names(results)
        assert "LDAP SSHA" in names

    def test_cisco_type_9(self):
        h = "$9$somesalt$somehash"
        results = identify_hash(h)
        names = _names(results)
        assert "Cisco Type 9 (Scrypt)" in names

    def test_argon2i(self):
        h = "$argon2i$v=19$m=65536,t=3,p=4$salt$hash"
        results = identify_hash(h)
        names = _names(results)
        assert "Argon2i" in names

    def test_sha512_crypt(self):
        h = "$6$rounds=5000$saltsalt$hashhashhashhashhashhashhashhashhashhashhashhashhash"
        results = identify_hash(h)
        names = _names(results)
        assert "SHA-512-Crypt" in names

    def test_django_pbkdf2(self):
        h = "pbkdf2_sha256$260000$salt$hash"
        results = identify_hash(h)
        names = _names(results)
        assert "Django PBKDF2-SHA256" in names


# ===================================================================
# Utility function tests
# ===================================================================

class TestUtilities:
    def test_is_hex_valid(self):
        assert is_hex("abcdef0123456789") is True

    def test_is_hex_invalid(self):
        assert is_hex("xyz") is False

    def test_is_hex_mixed_case(self):
        assert is_hex("AbCdEf") is True

    def test_is_base64_like_valid(self):
        assert is_base64_like("abc123./+$=") is True

    def test_is_base64_like_with_spaces(self):
        assert is_base64_like("abc 123") is False


# ===================================================================
# Meta-test: Every prefix rule should be identifiable
# ===================================================================

class TestMetaAllPrefixesWork:
    def test_every_prefix_rule_is_recognized(self):
        """Every hash in HASH_TABLE that has a prefix should be identifiable
        when we feed it a string starting with that prefix."""
        for sig in HASH_TABLE:
            if sig.prefix is None:
                continue
            # Build a dummy string: prefix + enough padding to meet length
            dummy = sig.prefix + "a" * 100
            if sig.length:
                # Trim to exact length
                dummy = sig.prefix + "a" * (sig.length - len(sig.prefix))

            results = identify_hash(dummy)
            names = _names(results)
            assert sig.name in names, (
                f"Prefix '{sig.prefix}' should identify as '{sig.name}' "
                f"but got {names}"
            )
