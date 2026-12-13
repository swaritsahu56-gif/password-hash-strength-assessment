"""Synthetic, safe cybersecurity sample datasets for demonstration and QA."""

from __future__ import annotations

import base64
import hashlib

# All sample hashes represent synthetic dummy records created purely for
# structural format and work-factor auditing demonstrations.

_DUMMY_MD5_SHARED = hashlib.md5(b"DemoLegacyPass!").hexdigest()  # noqa: S324
_DUMMY_SHA1 = hashlib.sha1(b"DemoServiceAcct#1").hexdigest()  # noqa: S324
_DUMMY_SHA256 = hashlib.sha256(b"DemoApiToken#2026").hexdigest()
_DUMMY_MYSQL41 = "*" + hashlib.sha1(hashlib.sha1(b"DemoDbAdmin").digest()).hexdigest().upper()  # noqa: S324
_DUMMY_SSHA = "{SSHA}" + base64.b64encode(
    hashlib.sha1(b"DemoLdapUser" + b"salt1234").digest() + b"salt1234"  # noqa: S324
).decode("ascii")

_SAMPLE_BCRYPT_STRONG = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
_SAMPLE_BCRYPT_WEAK = "$2b$06$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
_SAMPLE_ARGON2ID_STRONG = (
    "$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQxMjM0NTY3OA$qY7J0kG+7F4M4h2xT9v8K3L1pQ6R5sU2wX9yZ0aB1cD"
)
_SAMPLE_ARGON2ID_WEAK = (
    "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHQxMjM0NTY3OA$aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4c"
)
_SAMPLE_PBKDF2_STRONG = (
    "pbkdf2_sha256$600000$rAndOmSaLt123456$vL4mH8qW9xZ2kP7rT5nB3cF6jY1dQ8sA0eG4hJ7kL9mN="
)
_SAMPLE_PBKDF2_WEAK = (
    "pbkdf2_sha256$10000$rAndOmSaLt123456$xK9mH8qW9xZ2kP7rT5nB3cF6jY1dQ8sA0eG4hJ7kL9mN="
)
_SAMPLE_PBKDF2_REUSED_SALT_A = (
    "pbkdf2_sha256$600000$STATIC_REUSED_SALT$aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ0kK1lL2mM3nN4oO="
)
_SAMPLE_PBKDF2_REUSED_SALT_B = (
    "pbkdf2_sha256$600000$STATIC_REUSED_SALT$zZ9yY8xX7wW6vV5uU4tT3sS2rR1qQ0pP9oO8nN7mM6lL="
)
_SAMPLE_SCRYPT_OWASP = (
    "$scrypt$ln=17,r=8,p=1$c29tZXNhbHQxMjM0NTY3OA$b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e"
)
_SAMPLE_SHA512_CRYPT_DEFAULT = (
    "$6$demosalt12345678$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmn"
)
_SAMPLE_MD5_CRYPT = "$1$demosalt$0123456789abcdefghijkl"


SAMPLE_PRESETS: dict[str, dict[str, str]] = {
    "legacy_ecommerce": {
        "id": "legacy_ecommerce",
        "name": "Legacy E-Commerce Auth Audit",
        "description": "Simulates a legacy web app containing unsalted MD5/SHA-1, reused hashes, and old Unix crypt.",
        "content": "\n".join(
            [
                f"svc_billing:{_DUMMY_MD5_SHARED}",
                f"user_alice:{_DUMMY_MD5_SHARED}",
                f"user_bob:{_DUMMY_SHA1}",
                f"admin_portal:{_DUMMY_SHA256}",
                f"mysql_legacy:{_DUMMY_MYSQL41}",
                f"ldap_dir_01:{_DUMMY_SSHA}",
                f"unix_backup:{_SAMPLE_MD5_CRYPT}",
                f"legacy_cms:{_SAMPLE_SHA512_CRYPT_DEFAULT}",
            ]
        ),
    },
    "mixed_enterprise": {
        "id": "mixed_enterprise",
        "name": "Enterprise IAM Migration Sample",
        "description": "Mixed authentication store showing partial KDF upgrades alongside weak work factors and salt reuse.",
        "content": "\n".join(
            [
                f"iam_exec_01:{_SAMPLE_ARGON2ID_STRONG}",
                f"iam_dev_02:{_SAMPLE_BCRYPT_STRONG}",
                f"iam_hr_03:{_SAMPLE_PBKDF2_STRONG}",
                f"iam_legacy_04:{_SAMPLE_BCRYPT_WEAK}",
                f"iam_mobile_05:{_SAMPLE_ARGON2ID_WEAK}",
                f"iam_portal_06:{_SAMPLE_PBKDF2_WEAK}",
                f"iam_batch_07:{_SAMPLE_PBKDF2_REUSED_SALT_A}",
                f"iam_batch_08:{_SAMPLE_PBKDF2_REUSED_SALT_B}",
            ]
        ),
    },
    "hardened_fintech": {
        "id": "hardened_fintech",
        "name": "Hardened FinTech Baseline",
        "description": "Target-state authentication database compliant with OWASP Password Storage Cheat Sheet.",
        "content": "\n".join(
            [
                f"core_vault_01:{_SAMPLE_ARGON2ID_STRONG}",
                f"core_vault_02:$argon2id$v=19$m=65536,t=3,p=1$YW5vdGhlcnNhbHQ5ODc2$pL9mH8qW9xZ2kP7rT5nB3cF6jY1dQ8sA0eG4hJ7kL9m",
                f"treasury_03:{_SAMPLE_SCRYPT_OWASP}",
                f"partner_api_04:{_SAMPLE_BCRYPT_STRONG}",
                f"fips_gateway_05:{_SAMPLE_PBKDF2_STRONG}",
            ]
        ),
    },
}

SINGLE_HASH_CHIPS: list[dict[str, str]] = [
    {"label": "Argon2id (OWASP Strong)", "hash": _SAMPLE_ARGON2ID_STRONG},
    {"label": "bcrypt (cost=12)", "hash": _SAMPLE_BCRYPT_STRONG},
    {"label": "scrypt (N=2^17)", "hash": _SAMPLE_SCRYPT_OWASP},
    {"label": "PBKDF2-SHA256 (600k)", "hash": _SAMPLE_PBKDF2_STRONG},
    {"label": "SHA-512 Crypt ($6$)", "hash": _SAMPLE_SHA512_CRYPT_DEFAULT},
    {"label": "Raw SHA-256 (Unsalted)", "hash": _DUMMY_SHA256},
    {"label": "Raw MD5 / NTLM", "hash": _DUMMY_MD5_SHARED},
]
