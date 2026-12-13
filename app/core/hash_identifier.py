"""Deterministic cryptographic password hash format identifier and parameter parser."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from app.core.standards import ALGORITHM_SPECS
from app.models import ParsedHashInfo

_ARGON2_RE = re.compile(
    r"^\$(argon2(?:id|i|d))\$(?:v=(\d+)\$)?([a-zA-Z0-9=,_.-]+)\$([^$]+)\$([^$]+)$"
)
_BCRYPT_RE = re.compile(
    r"^\$(2[abxy])\$(\d{2})\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$"
)
_SCRYPT_PHC_RE = re.compile(
    r"^\$scrypt\$([a-zA-Z0-9=,_.-]+)\$([^$]+)\$([^$]+)$"
)
_SCRYPT_WERKZEUG_RE = re.compile(
    r"^scrypt:(\d+):(\d+):(\d+)\$([^$]+)\$([0-9a-fA-F]+)$"
)
_PBKDF2_DJANGO_RE = re.compile(
    r"^pbkdf2_(sha256|sha512|sha1)\$(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)$"
)
_PBKDF2_PHC_RE = re.compile(
    r"^\$pbkdf2-(sha256|sha512|sha1)\$(?:i=)?(\d+)(?:,[^$]+)?\$([^$]+)\$([^$]+)$"
)
_PBKDF2_WERKZEUG_RE = re.compile(
    r"^pbkdf2:(sha256|sha512|sha1)(?::(\d+))?\$([^$]+)\$([0-9a-fA-F]+)$"
)
_CRYPT_SHA_RE = re.compile(
    r"^\$(5|6)\$(?:rounds=(\d+)\$)?([^$]{1,16})\$([./A-Za-z0-9]{43}|[./A-Za-z0-9]{86})$"
)
_CRYPT_MD5_RE = re.compile(
    r"^\$(1|apr1)\$([^$]{1,8})\$([./A-Za-z0-9]{22})$"
)
_LDAP_RE = re.compile(r"^\{(SSHA|SHA|MD5)\}([A-Za-z0-9+/=]+)$")
_MYSQL41_RE = re.compile(r"^\*[0-9a-fA-F]{40}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_RAW_HEX_LENGTH_MAP: dict[int, tuple[str, str, float, list[str]]] = {
    16: ("mysql_323", "MySQL 3.23 (16-hex)", 0.80, ["MySQL 3.23", "Half-MD5"]),
    32: ("raw_md5_or_ntlm", "Hex 128-bit Digest", 0.85, ["MD5", "NTLM", "MD4"]),
    40: ("raw_sha1", "Hex 160-bit Digest", 0.95, ["SHA-1", "RIPEMD-160"]),
    56: ("raw_sha224", "Hex 224-bit Digest", 0.90, ["SHA-224", "SHA3-224"]),
    64: ("raw_sha256", "Hex 256-bit Digest", 0.95, ["SHA-256", "SHA3-256", "BLAKE2s"]),
    96: ("raw_sha384", "Hex 384-bit Digest", 0.92, ["SHA-384", "SHA3-384"]),
    128: ("raw_sha512", "Hex 512-bit Digest", 0.95, ["SHA-512", "SHA3-512", "BLAKE2b"]),
}


def _preview(value: str, max_len: int = 36) -> str:
    """Truncate long strings safely for display previews."""
    if len(value) <= max_len:
        return value
    return f"{value[:18]}...{value[-10:]}"


def _decode_b64_unpadded(token: str) -> bytes | None:
    """Decode standard or URL-safe unpadded base64 strings safely."""
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(padded.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError):
            continue
    return None


def _parse_kv_params(param_str: str) -> dict[str, int]:
    """Parse comma-separated integer parameters like m=65536,t=3,p=1."""
    parsed: dict[str, int] = {}
    for part in param_str.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        v = v.strip()
        if v.isdigit():
            parsed[k] = int(v)
    return parsed


def _parse_argon2(raw: str) -> ParsedHashInfo | None:
    match = _ARGON2_RE.match(raw)
    if not match:
        return None
    variant, version_str, params_str, salt_b64, digest_b64 = match.groups()
    kv = _parse_kv_params(params_str)
    if not {"m", "t", "p"}.issubset(kv):
        return None

    salt_bytes = _decode_b64_unpadded(salt_b64)
    digest_bytes = _decode_b64_unpadded(digest_b64)
    salt_bits = len(salt_bytes) * 8 if salt_bytes is not None else len(salt_b64) * 6
    digest_bits = len(digest_bytes) * 8 if digest_bytes is not None else len(digest_b64) * 6
    spec = ALGORITHM_SPECS[variant]

    params: dict[str, Any] = {
        "version": int(version_str) if version_str else 16,
        "memory_kib": kv["m"],
        "iterations": kv["t"],
        "parallelism": kv["p"],
    }
    return ParsedHashInfo(
        raw_preview=_preview(raw),
        algorithm_id=variant,
        algorithm_name=spec.display_name,
        family=spec.family,
        format_name="PHC String Format",
        confidence=1.0,
        is_salted=True,
        salt_preview=_preview(salt_b64, 24),
        salt_length_bits=salt_bits,
        digest_length_bits=digest_bits,
        parameters=params,
        candidates=[spec.display_name],
        notes=[f"Memory cost: {kv['m'] / 1024:.1f} MiB, time cost: {kv['t']}, lanes: {kv['p']}."],
    )


def _parse_bcrypt(raw: str) -> ParsedHashInfo | None:
    match = _BCRYPT_RE.match(raw)
    if not match:
        return None
    prefix, cost_str, salt_token, digest_token = match.groups()
    cost = int(cost_str)
    spec = ALGORITHM_SPECS["bcrypt"]
    return ParsedHashInfo(
        raw_preview=_preview(raw),
        algorithm_id="bcrypt",
        algorithm_name=spec.display_name,
        family=spec.family,
        format_name=f"Modular Crypt (${prefix}$)",
        confidence=1.0,
        is_salted=True,
        salt_preview=_preview(salt_token, 24),
        salt_length_bits=128,
        digest_length_bits=184,
        parameters={"variant": f"${prefix}$", "cost": cost, "work_units": 2**cost},
        candidates=[f"bcrypt (${prefix}$) cost={cost}"],
        notes=[
            f"Blowfish cost factor {cost} executes 2^{cost} ({2**cost:,}) key schedule rounds.",
            "Note: bcrypt truncates input passwords beyond 72 bytes unless pre-hashed carefully.",
        ],
    )


def _parse_scrypt(raw: str) -> ParsedHashInfo | None:
    phc = _SCRYPT_PHC_RE.match(raw)
    if phc:
        params_str, salt_b64, digest_b64 = phc.groups()
        kv = _parse_kv_params(params_str)
        if "ln" in kv:
            n_val = 2 ** kv["ln"]
            ln_val = kv["ln"]
        elif "N" in kv:
            n_val = kv["N"]
            ln_val = max(1, n_val.bit_length() - 1)
        else:
            return None
        r_val = kv.get("r", 8)
        p_val = kv.get("p", 1)
        salt_bytes = _decode_b64_unpadded(salt_b64)
        digest_bytes = _decode_b64_unpadded(digest_b64)
        mem_kib = (128 * r_val * n_val) // 1024
        spec = ALGORITHM_SPECS["scrypt"]
        return ParsedHashInfo(
            raw_preview=_preview(raw),
            algorithm_id="scrypt",
            algorithm_name=spec.display_name,
            family=spec.family,
            format_name="PHC scrypt ($scrypt$)",
            confidence=1.0,
            is_salted=True,
            salt_preview=_preview(salt_b64, 24),
            salt_length_bits=len(salt_bytes) * 8 if salt_bytes else len(salt_b64) * 6,
            digest_length_bits=len(digest_bytes) * 8 if digest_bytes else len(digest_b64) * 6,
            parameters={"N": n_val, "ln": ln_val, "r": r_val, "p": p_val, "memory_kib": mem_kib},
            candidates=["scrypt"],
            notes=[f"Estimated ROM usage: {mem_kib / 1024:.1f} MiB (N={n_val:,}, r={r_val}, p={p_val})."],
        )

    wk = _SCRYPT_WERKZEUG_RE.match(raw)
    if wk:
        n_str, r_str, p_str, salt_str, digest_hex = wk.groups()
        n_val, r_val, p_val = int(n_str), int(r_str), int(p_str)
        mem_kib = (128 * r_val * n_val) // 1024
        spec = ALGORITHM_SPECS["scrypt"]
        return ParsedHashInfo(
            raw_preview=_preview(raw),
            algorithm_id="scrypt",
            algorithm_name=spec.display_name,
            family=spec.family,
            format_name="Werkzeug scrypt",
            confidence=1.0,
            is_salted=True,
            salt_preview=_preview(salt_str, 24),
            salt_length_bits=len(salt_str.encode("utf-8")) * 8,
            digest_length_bits=len(digest_hex) * 4,
            parameters={"N": n_val, "r": r_val, "p": p_val, "memory_kib": mem_kib},
            candidates=["scrypt (Werkzeug)"],
            notes=[f"Estimated ROM usage: {mem_kib / 1024:.1f} MiB (N={n_val:,}, r={r_val}, p={p_val})."],
        )
    return None


def _parse_pbkdf2(raw: str) -> ParsedHashInfo | None:
    fmt = ""
    prf = ""
    iterations = 0
    salt_token = ""
    digest_token = ""
    digest_bits = 256

    if m := _PBKDF2_DJANGO_RE.match(raw):
        prf, iter_str, salt_token, digest_token = m.groups()
        iterations = int(iter_str)
        fmt = "Django PBKDF2"
        decoded = _decode_b64_unpadded(digest_token.rstrip("="))
        digest_bits = len(decoded) * 8 if decoded else len(digest_token) * 6
    elif m := _PBKDF2_PHC_RE.match(raw):
        prf, iter_str, salt_token, digest_token = m.groups()
        iterations = int(iter_str)
        fmt = "Passlib PHC PBKDF2"
        digest_bits = 512 if prf == "sha512" else (160 if prf == "sha1" else 256)
    elif m := _PBKDF2_WERKZEUG_RE.match(raw):
        prf, iter_str, salt_token, digest_token = m.groups()
        iterations = int(iter_str) if iter_str else 260_000
        fmt = "Werkzeug PBKDF2"
        digest_bits = len(digest_token) * 4
    else:
        return None

    algo_id = f"pbkdf2_{prf}"
    spec = ALGORITHM_SPECS[algo_id]
    return ParsedHashInfo(
        raw_preview=_preview(raw),
        algorithm_id=algo_id,
        algorithm_name=spec.display_name,
        family=spec.family,
        format_name=fmt,
        confidence=1.0,
        is_salted=True,
        salt_preview=_preview(salt_token, 24),
        salt_length_bits=len(salt_token.encode("utf-8")) * 8,
        digest_length_bits=digest_bits,
        parameters={"prf": prf.upper(), "iterations": iterations},
        candidates=[spec.display_name],
        notes=[f"Detected {iterations:,} HMAC-{prf.upper()} iterations."],
    )


def _parse_unix_crypt(raw: str) -> ParsedHashInfo | None:
    if m := _CRYPT_SHA_RE.match(raw):
        prefix, rounds_str, salt_token, digest_token = m.groups()
        if prefix == "6" and len(digest_token) != 86:
            return None
        if prefix == "5" and len(digest_token) != 43:
            return None
        algo_id = "sha512_crypt" if prefix == "6" else "sha256_crypt"
        rounds = int(rounds_str) if rounds_str else 5_000
        spec = ALGORITHM_SPECS[algo_id]
        return ParsedHashInfo(
            raw_preview=_preview(raw),
            algorithm_id=algo_id,
            algorithm_name=spec.display_name,
            family=spec.family,
            format_name=f"Unix Crypt (${prefix}$)",
            confidence=1.0,
            is_salted=True,
            salt_preview=salt_token,
            salt_length_bits=len(salt_token) * 6,
            digest_length_bits=512 if prefix == "6" else 256,
            parameters={"rounds": rounds, "explicit_rounds": rounds_str is not None},
            candidates=[spec.display_name],
            notes=[
                f"Configured rounds: {rounds:,} ({'default' if not rounds_str else 'explicit'})."
            ],
        )

    if m := _CRYPT_MD5_RE.match(raw):
        prefix, salt_token, _ = m.groups()
        spec = ALGORITHM_SPECS["md5_crypt"]
        return ParsedHashInfo(
            raw_preview=_preview(raw),
            algorithm_id="md5_crypt",
            algorithm_name=spec.display_name,
            family=spec.family,
            format_name=f"Unix Crypt (${prefix}$)",
            confidence=1.0,
            is_salted=True,
            salt_preview=salt_token,
            salt_length_bits=len(salt_token) * 6,
            digest_length_bits=128,
            parameters={"rounds": 1_000, "variant": prefix},
            candidates=[spec.display_name],
            notes=["Fixed 1,000-round MD5 crypt construction."],
        )
    return None


def _parse_ldap_or_mysql(raw: str) -> ParsedHashInfo | None:
    if m := _LDAP_RE.match(raw):
        scheme, b64_payload = m.groups()
        decoded = _decode_b64_unpadded(b64_payload.rstrip("="))
        if scheme == "SSHA" and decoded and len(decoded) > 20:
            salt_bytes = decoded[20:]
            spec = ALGORITHM_SPECS["ldap_ssha"]
            return ParsedHashInfo(
                raw_preview=_preview(raw),
                algorithm_id="ldap_ssha",
                algorithm_name=spec.display_name,
                family=spec.family,
                format_name="RFC 2307 LDAP {SSHA}",
                confidence=1.0,
                is_salted=True,
                salt_preview=salt_bytes.hex(),
                salt_length_bits=len(salt_bytes) * 8,
                digest_length_bits=160,
                parameters={"rounds": 1, "salt_bytes": len(salt_bytes)},
                candidates=[spec.display_name],
                notes=[f"Contains {len(salt_bytes)}-byte appended salt, but uses single-pass SHA-1."],
            )
        if scheme in {"SHA", "MD5"}:
            algo_id = "ldap_sha" if scheme == "SHA" else "ldap_md5"
            spec = ALGORITHM_SPECS[algo_id]
            return ParsedHashInfo(
                raw_preview=_preview(raw),
                algorithm_id=algo_id,
                algorithm_name=spec.display_name,
                family=spec.family,
                format_name=f"RFC 2307 LDAP {{{scheme}}}",
                confidence=1.0,
                is_salted=False,
                salt_preview=None,
                salt_length_bits=0,
                digest_length_bits=160 if scheme == "SHA" else 128,
                parameters={"rounds": 1},
                candidates=[spec.display_name],
                notes=["Unsalted single-pass digest wrapped in Base64."],
            )

    if _MYSQL41_RE.match(raw):
        spec = ALGORITHM_SPECS["mysql_41"]
        return ParsedHashInfo(
            raw_preview=_preview(raw),
            algorithm_id="mysql_41",
            algorithm_name=spec.display_name,
            family=spec.family,
            format_name="MySQL 4.1+ Native Password (*HEX)",
            confidence=0.98,
            is_salted=False,
            salt_preview=None,
            salt_length_bits=0,
            digest_length_bits=160,
            parameters={"rounds": 2},
            candidates=[spec.display_name],
            notes=["Unsalted SHA1(SHA1(password)) prefixed with '*'."],
        )
    return None


def _parse_raw_hex(raw: str, explicit_salt: str | None = None) -> ParsedHashInfo | None:
    if not _HEX_RE.match(raw):
        return None
    entry = _RAW_HEX_LENGTH_MAP.get(len(raw))
    if not entry:
        return None
    algo_id, format_name, confidence, candidates = entry
    spec = ALGORITHM_SPECS[algo_id]
    has_salt = bool(explicit_salt)
    salt_bits = len(explicit_salt.encode("utf-8")) * 8 if explicit_salt else 0
    notes = [
        f"Exact {len(raw)}-character hexadecimal digest ({len(raw) * 4} bits)."
    ]
    if len(candidates) > 1:
        notes.append(f"Ambiguous raw length across: {', '.join(candidates)}.")
    if has_salt and explicit_salt:
        notes.append("External salt supplied via audit metadata; algorithm remains single-pass.")

    return ParsedHashInfo(
        raw_preview=_preview(raw),
        algorithm_id=algo_id,
        algorithm_name=spec.display_name,
        family=spec.family,
        format_name=format_name,
        confidence=confidence,
        is_salted=has_salt,
        salt_preview=_preview(explicit_salt, 24) if explicit_salt else None,
        salt_length_bits=salt_bits,
        digest_length_bits=len(raw) * 4,
        parameters={"rounds": 1, "hex_length": len(raw)},
        candidates=candidates,
        notes=notes,
    )


def identify_hash(hash_value: str, explicit_salt: str | None = None) -> ParsedHashInfo:
    """Identify a password hash format and extract cryptographic parameters."""
    cleaned = hash_value.strip()
    parsers = (
        _parse_argon2,
        _parse_bcrypt,
        _parse_scrypt,
        _parse_pbkdf2,
        _parse_unix_crypt,
        _parse_ldap_or_mysql,
    )
    for parser in parsers:
        result = parser(cleaned)
        if result is not None:
            return result

    hex_result = _parse_raw_hex(cleaned, explicit_salt=explicit_salt)
    if hex_result is not None:
        return hex_result

    spec = ALGORITHM_SPECS["unknown"]
    return ParsedHashInfo(
        raw_preview=_preview(cleaned),
        algorithm_id="unknown",
        algorithm_name=spec.display_name,
        family=spec.family,
        format_name="Unrecognized String",
        confidence=0.0,
        is_salted=bool(explicit_salt),
        salt_preview=_preview(explicit_salt, 24) if explicit_salt else None,
        salt_length_bits=len(explicit_salt.encode("utf-8")) * 8 if explicit_salt else None,
        digest_length_bits=None,
        parameters={},
        candidates=[],
        notes=[
            "Input does not match standard PHC ($argon2id$, $2b$, $scrypt$, $pbkdf2-*$), "
            "Unix crypt ($1$/$5$/$6$), LDAP, MySQL, or raw hex lengths (16/32/40/56/64/96/128)."
        ],
    )
