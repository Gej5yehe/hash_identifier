"""
core.py — The identification engine for the Hash Identifier tool.

This module contains:
  1. HashSignature   — a dataclass describing a single hash format
  2. HASH_TABLE      — the master list of every known hash signature
  3. HASHCAT_MODES   — a lookup dict mapping algorithm name → hashcat -m number
  4. identify_hash() — the main identification function
  5. detect_non_hash() — catches URLs, JWTs, Base58, Base32, 0x-prefixed strings
  6. split_and_identify() — splits colon-separated records and identifies each field
"""

import re
import json as _json
from dataclasses import dataclass, field, asdict
from typing import Optional


# ---------------------------------------------------------------------------
# 1. Data Model
# ---------------------------------------------------------------------------

@dataclass
class HashSignature:
    """Blueprint for a single hash format."""
    name: str
    length: Optional[int]
    prefix: Optional[str]
    character_set: str           # "hex", "base64", "any"
    is_salted: bool
    hashcat_mode: Optional[int] = None
    john_name: Optional[str] = None


@dataclass
class IdentifyResult:
    """Wraps a single identification result with confidence."""
    signature: HashSignature
    confidence: str = "HIGH"     # "HIGH", "MEDIUM", "LOW"


@dataclass
class NonHashResult:
    """Returned when the input is detected as something other than a hash."""
    input_type: str              # e.g. "URL", "JWT", "Base58", "Base32", "Hex Address"
    message: str


# ---------------------------------------------------------------------------
# 2. The Master Hash Table
# ---------------------------------------------------------------------------

HASH_TABLE: list[HashSignature] = [
    # ---- 13 characters ----
    HashSignature("DES (Unix)", 13, None, "base64", True, 1500, "descrypt"),

    # ---- 16 characters (Hex) ----
    HashSignature("MySQL (Pre 4.1)", 16, None, "hex", False, 200, "mysql"),
    HashSignature("Half MD5", 16, None, "hex", False, 5100, None),

    # ---- 24 characters (Hex) — Tiger-128 (Challenge 1.2) ----
    HashSignature("Tiger-128", 24, None, "hex", False, None, None),

    # ---- 32 characters (Hex) ----
    HashSignature("MD5", 32, None, "hex", False, 0, "raw-md5"),
    HashSignature("MD4", 32, None, "hex", False, 900, "raw-md4"),
    HashSignature("NTLM", 32, None, "hex", False, 1000, "nt"),
    HashSignature("LM", 32, None, "hex", False, 3000, "lm"),
    HashSignature("Snefru-128", 32, None, "hex", False, None, None),
    HashSignature("HAVAL-128", 32, None, "hex", False, None, None),
    HashSignature("RIPEMD-128", 32, None, "hex", False, None, None),
    HashSignature("Tiger-128 (full)", 32, None, "hex", False, None, None),
    HashSignature("Domain Cached Credentials", 32, None, "hex", False, 1100, "mscach"),
    HashSignature("Domain Cached Credentials 2", 32, None, "hex", False, 2100, "mscach2"),

    # ---- 40 characters (Hex) ----
    HashSignature("SHA-1", 40, None, "hex", False, 100, "raw-sha1"),
    HashSignature("RIPEMD-160", 40, None, "hex", False, 6000, "ripemd-160"),
    HashSignature("MySQL (4.1+)", 40, None, "hex", False, 300, "mysql-sha1"),
    HashSignature("MySQL (4.1+) (with *)", 41, "*", "hex", False, 300, "mysql-sha1"),
    HashSignature("Cisco Type 7", 40, None, "hex", False, None, None),

    # ---- 48 characters (Hex) ----
    HashSignature("HAVAL-192", 48, None, "hex", False, None, None),
    HashSignature("Tiger-192", 48, None, "hex", False, 10500, "tiger"),

    # ---- 56 characters (Hex) ----
    HashSignature("SHA-224", 56, None, "hex", False, 1300, "raw-sha224"),
    HashSignature("HAVAL-224", 56, None, "hex", False, None, None),
    HashSignature("SHA3-224", 56, None, "hex", False, 17300, None),
    HashSignature("Keccak-224", 56, None, "hex", False, 17700, None),

    # ---- 64 characters (Hex) ----
    HashSignature("SHA-256", 64, None, "hex", False, 1400, "raw-sha256"),
    HashSignature("SHA3-256", 64, None, "hex", False, 17400, None),
    HashSignature("RIPEMD-256", 64, None, "hex", False, None, None),
    HashSignature("GOST R 34.11-94", 64, None, "hex", False, 6900, None),
    HashSignature("BLAKE2s-256", 64, None, "hex", False, 600, None),
    HashSignature("Keccak-256", 64, None, "hex", False, 17800, None),
    HashSignature("Snefru-256", 64, None, "hex", False, None, None),

    # ---- 80 characters (Hex) ----
    HashSignature("RIPEMD-320", 80, None, "hex", False, None, None),

    # ---- 96 characters (Hex) ----
    HashSignature("SHA-384", 96, None, "hex", False, 10800, "raw-sha384"),
    HashSignature("SHA3-384", 96, None, "hex", False, 17500, None),
    HashSignature("Keccak-384", 96, None, "hex", False, 17900, None),

    # ---- 128 characters (Hex) ----
    HashSignature("SHA-512", 128, None, "hex", False, 1700, "raw-sha512"),
    HashSignature("SHA3-512", 128, None, "hex", False, 17600, None),
    HashSignature("Whirlpool", 128, None, "hex", False, 6100, "whirlpool"),
    HashSignature("BLAKE2b-512", 128, None, "hex", False, 600, None),
    HashSignature("Keccak-512", 128, None, "hex", False, 18000, None),

    # ==================================================================
    # Prefix-based Password Hashes (salted / slow)
    # ==================================================================

    # Bcrypt
    HashSignature("bcrypt", 60, "$2b$", "base64", True, 3200, "bcrypt"),
    HashSignature("bcrypt ($2a$)", 60, "$2a$", "base64", True, 3200, "bcrypt"),
    HashSignature("bcrypt ($2y$)", 60, "$2y$", "base64", True, 3200, "bcrypt"),
    HashSignature("bcrypt ($2x$)", 60, "$2x$", "base64", True, 3200, "bcrypt"),

    # Argon2
    HashSignature("Argon2id", None, "$argon2id$", "any", True, 32500, None),
    HashSignature("Argon2i", None, "$argon2i$", "any", True, 32500, None),
    HashSignature("Argon2d", None, "$argon2d$", "any", True, 32500, None),

    # Crypt (Linux / Unix)
    HashSignature("MD5-Crypt", None, "$1$", "base64", True, 500, "md5crypt"),
    HashSignature("SHA-256-Crypt", None, "$5$", "base64", True, 7400, "sha256crypt"),
    HashSignature("SHA-512-Crypt", None, "$6$", "base64", True, 1800, "sha512crypt"),
    HashSignature("Blowfish-Crypt (OpenBSD)", None, "$2$", "base64", True, 3200, "bcrypt"),

    # scrypt
    HashSignature("scrypt", None, "$scrypt$", "any", True, 8900, None),

    # CMS / Web Frameworks
    HashSignature("WordPress (phpass MD5)", None, "$P$", "base64", True, 400, "phpass"),
    HashSignature("phpBB3 (phpass MD5)", None, "$H$", "base64", True, 400, "phpass"),
    HashSignature("Drupal 7+ (SHA-512)", None, "$S$", "base64", True, 7900, "drupal7"),

    # Challenge 1.1 — New Prefix Rules
    HashSignature("PBKDF2-SHA1 (Atlassian)", None, "$pbkdf2$", "any", True, None, None),
    HashSignature("PBKDF2-SHA256", None, "$pbkdf2-sha256$", "any", True, 10900, None),
    HashSignature("PBKDF2-SHA512", None, "$pbkdf2-sha512$", "any", True, 12100, None),
    HashSignature("macOS / iCloud Keychain", None, "$ml$", "any", True, 7100, None),
    HashSignature("PBKDF2 (LDAP-style)", None, "{x-pbkdf2}", "any", True, None, None),
    HashSignature("sha1crypt", None, "$sha1$", "any", True, None, None),
    HashSignature("Solaris MD5 crypt", None, "$md5,", "any", True, None, "sunmd5"),

    # Django
    HashSignature("Django PBKDF2-SHA256", None, "pbkdf2_sha256$", "any", True, 10000, None),

    # SCRAM / Postgres
    HashSignature("PostgreSQL SCRAM-SHA-256", None, "SCRAM-SHA-256$", "any", True, 28600, None),
    HashSignature("PostgreSQL MD5", 35, "md5", "hex", True, None, None),

    # Cisco
    HashSignature("Cisco Type 5 (MD5-Crypt)", None, "$1$", "base64", True, 500, "md5crypt"),
    HashSignature("Cisco Type 8 (PBKDF2-SHA256)", None, "$8$", "base64", True, 9200, None),
    HashSignature("Cisco Type 9 (Scrypt)", None, "$9$", "base64", True, 9300, None),

    # Windows (NetNTLM hashes have a specific format with :: separators)
    # We don't include them as generic matches because they require
    # specific structure (user::domain:challenge:response format).

    # macOS
    HashSignature("macOS v10.8+ (PBKDF2-SHA512)", None, "$ml$", "any", True, 7100, None),

    # Kerberos
    HashSignature("Kerberos 5 AS-REP", None, "$krb5asrep$", "any", True, 18200, "krb5asrep"),
    HashSignature("Kerberos 5 TGS-REP", None, "$krb5tgs$", "any", True, 13100, "krb5tgs"),

    # LDAP
    HashSignature("LDAP SSHA", None, "{SSHA}", "any", True, 111, "ssha"),
    HashSignature("LDAP SHA", None, "{SHA}", "any", False, 101, "raw-sha1"),
    HashSignature("LDAP SMD5", None, "{SMD5}", "any", True, None, None),
    HashSignature("LDAP MD5", None, "{MD5}", "any", False, None, None),
]


# ---------------------------------------------------------------------------
# 3. Character-Set Validators
# ---------------------------------------------------------------------------

def is_hex(s: str) -> bool:
    """Return True if string contains only hexadecimal characters."""
    return bool(re.match(r'^[0-9a-fA-F]+$', s))


def is_base64_like(s: str) -> bool:
    """Return True if string looks like crypt-style base64."""
    return bool(re.match(r'^[a-zA-Z0-9./$=,\-+]+$', s))


# ---------------------------------------------------------------------------
# 4. Non-Hash Detectors (Challenge 2.3)
# ---------------------------------------------------------------------------

# Base58 alphabet (no 0, O, I, l)
_BASE58_RE = re.compile(r'^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$')

# Base32 alphabet (uppercase A-Z + digits 2-7, optional padding =)
_BASE32_RE = re.compile(r'^[A-Z2-7]+=*$')


def detect_non_hash(value: str) -> Optional[NonHashResult]:
    """
    Check if the input is something other than a hash.
    Returns a NonHashResult if detected, otherwise None.
    """
    # URLs
    if value.startswith("http://") or value.startswith("https://"):
        return NonHashResult("URL", "This looks like a URL, not a hash.")

    # Hex with 0x prefix (Ethereum addresses, memory addresses)
    if value.startswith("0x") or value.startswith("0X"):
        if is_hex(value[2:]):
            return NonHashResult(
                "Hex Address",
                "This looks like a hex address (e.g. Ethereum, memory). "
                "Strip the '0x' prefix if you want to identify the raw hex."
            )

    # JWT (three dot-separated base64url segments)
    parts = value.split(".")
    if len(parts) == 3 and all(len(p) > 0 for p in parts):
        # Quick check: JWTs start with eyJ (base64url of '{"')
        if parts[0].startswith("eyJ"):
            return NonHashResult(
                "JWT",
                "This looks like a JSON Web Token (JWT). "
                "JWTs are signed tokens, not password hashes."
            )

    # Base58 (Bitcoin addresses: 25-34 chars starting with 1 or 3 or bc1)
    # Only flag as Base58 if it does NOT also look like a valid hex string,
    # because many hex hashes happen to be valid Base58 too.
    if 25 <= len(value) <= 62 and _BASE58_RE.match(value) and not is_hex(value):
        # Stricter: Bitcoin addresses start with 1, 3, or bc1
        if value[0] in ('1', '3') or value.startswith("bc1"):
            return NonHashResult(
                "Base58 (Bitcoin Address)",
                "This looks like a Bitcoin address, not a hash."
            )
        # Generic Base58
        return NonHashResult(
            "Base58",
            "This looks like a Base58-encoded value (possibly IPFS hash or similar). "
            "Not a password hash."
        )

    # Base32 (Tor onion addresses, TOTP secrets — 16+ chars, uppercase + 2-7)
    if len(value) >= 16 and _BASE32_RE.match(value):
        return NonHashResult(
            "Base32",
            "This looks like a Base32-encoded value (e.g. TOTP secret, Tor .onion address). "
            "Not a password hash."
        )

    return None


# ---------------------------------------------------------------------------
# 5. Main Identification Function
# ---------------------------------------------------------------------------

def identify_hash(target_hash: str) -> list[IdentifyResult]:
    """
    Identifies possible hash algorithms for a given hash string.
    Returns a list of IdentifyResult objects sorted by confidence.
    """
    matches: list[IdentifyResult] = []
    hash_length = len(target_hash)

    for sig in HASH_TABLE:
        confidence = "HIGH"

        # 1. Check prefix (highest-confidence signal)
        if sig.prefix:
            if not target_hash.startswith(sig.prefix):
                continue
            # Prefix match => always HIGH confidence
        else:
            # No prefix — we rely on length + charset, so medium confidence
            confidence = "MEDIUM"

        # 2. Check length (if the signature expects a fixed length)
        if sig.length is not None:
            if hash_length != sig.length:
                continue

        # 3. Check character set
        check_value = target_hash
        if sig.prefix:
            check_value = target_hash[len(sig.prefix):]

        if sig.character_set == "hex" and check_value and not is_hex(check_value):
            continue

        if sig.character_set == "base64" and not is_base64_like(target_hash):
            continue

        # Passed all filters
        matches.append(IdentifyResult(signature=sig, confidence=confidence))

    # Sort: HIGH confidence first, then by name
    matches.sort(key=lambda r: (0 if r.confidence == "HIGH" else 1, r.signature.name))

    return matches


# ---------------------------------------------------------------------------
# 6. Split-and-Identify for Colon-Separated Records (Challenge 3.1)
# ---------------------------------------------------------------------------

@dataclass
class FieldResult:
    """Result of identifying a single field from a colon-separated record."""
    field_index: int
    field_value: str
    field_type: str              # "username", "hash", "salt", "unknown"
    matches: list[IdentifyResult]


def _looks_like_username(value: str, index: int) -> bool:
    """Heuristic: usernames tend to be short, alphanumeric, and usually appear early."""
    if len(value) > 64:
        return False
    # If it's the first field, be very permissive
    if index == 0 and len(value) <= 32 and re.match(r'^[a-zA-Z0-9._@\-]+$', value):
        return True
    # If it's not the first field, require email format to be sure it's a username
    if "@" in value and "." in value:
        return True
    return False


def _looks_like_salt(value: str) -> bool:
    """Heuristic: salts are typically short random-looking strings."""
    return 4 <= len(value) <= 32 and bool(re.match(r'^[a-zA-Z0-9+/=.]+$', value))


def split_and_identify(record: str) -> list[FieldResult]:
    """
    Split a colon-separated record (e.g. 'user:hash:salt') and identify each field.
    """
    fields = record.split(":")
    results: list[FieldResult] = []

    for i, f in enumerate(fields):
        f = f.strip()
        if not f:
            results.append(FieldResult(i, f, "empty", []))
            continue

        # Try to identify as a hash first
        hash_matches = identify_hash(f)

        if hash_matches:
            results.append(FieldResult(i, f, "hash", hash_matches))
        elif _looks_like_username(f, i):
            results.append(FieldResult(i, f, "username", []))
        elif _looks_like_salt(f):
            results.append(FieldResult(i, f, "salt", []))
        else:
            results.append(FieldResult(i, f, "unknown", []))

    return results
