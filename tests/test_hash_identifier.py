"""Unit tests for cryptographic hash identification and parameter extraction."""

from __future__ import annotations

import base64
import hashlib

from app.core.hash_identifier import identify_hash


def test_identify_argon2id_phc() -> None:
    sample = "$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQxMjM0NTY3OA$qY7J0kG+7F4M4h2xT9v8K3L1pQ6R5sU2wX9yZ0aB1cD"
    parsed = identify_hash(sample)
    assert parsed.algorithm_id == "argon2id"
    assert parsed.is_salted is True
    assert parsed.confidence == 1.0
    assert parsed.parameters["memory_kib"] == 65_536
    assert parsed.parameters["iterations"] == 3
    assert parsed.parameters["parallelism"] == 1
    assert parsed.salt_length_bits == 128


def test_identify_bcrypt_variants() -> None:
    sample = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
    parsed = identify_hash(sample)
    assert parsed.algorithm_id == "bcrypt"
    assert parsed.parameters["cost"] == 12
    assert parsed.parameters["variant"] == "$2b$"
    assert parsed.is_salted is True
    assert parsed.salt_length_bits == 128


def test_identify_scrypt_phc_and_werkzeug() -> None:
    phc = "$scrypt$ln=17,r=8,p=1$c29tZXNhbHQxMjM0NTY3OA$b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e"
    p1 = identify_hash(phc)
    assert p1.algorithm_id == "scrypt"
    assert p1.parameters["N"] == 131_072
    assert p1.parameters["r"] == 8

    werkzeug = "scrypt:32768:8:1$abcdef1234567890$0123456789abcdef0123456789abcdef"
    p2 = identify_hash(werkzeug)
    assert p2.algorithm_id == "scrypt"
    assert p2.parameters["N"] == 32_768
    assert p2.is_salted is True


def test_identify_pbkdf2_formats() -> None:
    django = "pbkdf2_sha256$600000$rAndOmSaLt123456$vL4mH8qW9xZ2kP7rT5nB3cF6jY1dQ8sA0eG4hJ7kL9mN="
    p1 = identify_hash(django)
    assert p1.algorithm_id == "pbkdf2_sha256"
    assert p1.parameters["iterations"] == 600_000

    phc = "$pbkdf2-sha512$i=210000$saltsalt12345678$hashpayloadtoken"
    p2 = identify_hash(phc)
    assert p2.algorithm_id == "pbkdf2_sha512"
    assert p2.parameters["iterations"] == 210_000


def test_identify_unix_crypt_and_ldap_and_mysql() -> None:
    sha512_crypt = "$6$demosalt12345678$" + ("A" * 86)
    p6 = identify_hash(sha512_crypt)
    assert p6.algorithm_id == "sha512_crypt"
    assert p6.parameters["rounds"] == 5_000

    md5_crypt = "$1$demosalt$" + ("a" * 22)
    p1 = identify_hash(md5_crypt)
    assert p1.algorithm_id == "md5_crypt"

    ssha = "{SSHA}" + base64.b64encode(hashlib.sha1(b"pw" + b"salt1234").digest() + b"salt1234").decode("ascii")
    pssha = identify_hash(ssha)
    assert pssha.algorithm_id == "ldap_ssha"
    assert pssha.is_salted is True
    assert pssha.salt_length_bits == 64

    mysql41 = "*" + ("A" * 40)
    pmysql = identify_hash(mysql41)
    assert pmysql.algorithm_id == "mysql_41"
    assert pmysql.is_salted is False


def test_identify_raw_hex_and_unknown() -> None:
    md5_hex = hashlib.md5(b"demo").hexdigest()
    p_md5 = identify_hash(md5_hex)
    assert p_md5.algorithm_id == "raw_md5_or_ntlm"
    assert "NTLM" in p_md5.candidates
    assert p_md5.is_salted is False

    sha256_hex = hashlib.sha256(b"demo").hexdigest()
    p_sha256 = identify_hash(sha256_hex, explicit_salt="custom_salt_1234")
    assert p_sha256.algorithm_id == "raw_sha256"
    assert p_sha256.is_salted is True
    assert p_sha256.salt_length_bits == len("custom_salt_1234") * 8

    p_unk = identify_hash("not_a_valid_hash_token")
    assert p_unk.algorithm_id == "unknown"
    assert p_unk.confidence == 0.0
