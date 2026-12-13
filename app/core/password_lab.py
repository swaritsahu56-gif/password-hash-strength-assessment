"""Defensive password entropy analyzer and live KDF generation/benchmark lab."""

from __future__ import annotations

import base64
import hashlib
import math
import os
import re
import time
from collections import Counter

import bcrypt as bcrypt_lib
from argon2 import PasswordHasher, Type

from app.core.auditor import audit_single_hash, format_duration
from app.core.standards import ALGORITHM_SPECS
from app.models import (
    HashBenchmarkItem,
    HashBenchmarkResponse,
    HashCrackComparison,
    PasswordAssessResult,
)

# Strictly synthetic/common pattern vocabulary for defensive pattern checks (never logged)
_COMMON_TERMS = (
    "password",
    "admin",
    "welcome",
    "qwerty",
    "letmein",
    "football",
    "monkey",
    "dragon",
    "iloveyou",
    "sunshine",
    "pass123",
    "hcltech",
    "india",
    "cyber",
    "security",
    "secret",
    "master",
    "superman",
    "trustno1",
)
_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321")
_YEAR_RE = re.compile(r"(19[6-9]\d|20[0-3]\d)")
_REPEAT_RE = re.compile(r"(.)\1{2,}")
_WORD_SUFFIX_RE = re.compile(r"^[A-Z][a-z]{3,}[^A-Za-z0-9]?\d{1,4}[^A-Za-z0-9]?$")

_LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})

_CRACK_COMPARE_ALGOS = (
    ("raw_md5_or_ntlm", "MD5 / NTLM", False),
    ("raw_sha256", "SHA-256 (Raw)", False),
    ("pbkdf2_sha256", "PBKDF2-SHA256", True),
    ("bcrypt", "bcrypt (cost=10)", True),
    ("argon2id", "Argon2id (OWASP)", True),
)


def _has_sequence(lowered: str, min_len: int = 4) -> bool:
    """Detect ascending/descending alphanumeric or keyboard walk sequences."""
    for row in _KEYBOARD_ROWS:
        for i in range(len(row) - min_len + 1):
            sub = row[i : i + min_len]
            if sub in lowered or sub[::-1] in lowered:
                return True
    for i in range(len(lowered) - min_len + 1):
        chunk = lowered[i : i + min_len]
        if chunk.isalpha() or chunk.isdigit():
            diffs = [ord(chunk[j + 1]) - ord(chunk[j]) for j in range(min_len - 1)]
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                return True
    return False


def _build_crack_comparisons(effective_entropy_bits: float) -> list[HashCrackComparison]:
    """Estimate RTX 4090 offline crack time across common storage algorithms."""
    # Cap exponent cleanly for display calculations while preserving infeasible magnitude
    search_space = 2.0 ** min(effective_entropy_bits, 96.0)
    comparisons: list[HashCrackComparison] = []
    for algo_id, label, is_rec in _CRACK_COMPARE_ALGOS:
        spec = ALGORITHM_SPECS[algo_id]
        seconds = search_space / max(1.0, spec.base_rtx4090_hps)
        comparisons.append(
            HashCrackComparison(
                algorithm_id=algo_id,
                algorithm_name=label,
                estimated_time_display=format_duration(seconds),
                estimated_seconds=seconds,
                is_recommended=is_rec,
            )
        )
    return comparisons


def _build_review_narrative(
    strength_label: str,
    reasons: list[str],
    length: int,
) -> str:
    """Create a clear, human-friendly security review summarizing password posture."""
    if strength_label == "Very Weak":
        base = (
            "Whoa — using that password is like leaving your front door wide open. "
            "Attackers can crack it almost instantly with basic wordlists or GPU rigs."
        )
    elif strength_label == "Weak":
        base = (
            "Careful — this password may look okay at a glance, but predictable structure "
            "lets automated rule-based cracking tools guess it quickly."
        )
    elif strength_label == "Medium":
        base = (
            "Hmm, using that password is like locking your front door, but leaving the key under the mat. "
            "It has moderate resistance against slow KDFs, yet targeted wordlists and GPUs remain a threat."
        )
    elif strength_label == "Strong":
        base = (
            "Nice work! Your password combines solid length and diversity, making offline brute-force "
            "attacks impractical when stored with a modern KDF like Argon2id."
        )
    else:
        base = (
            "Rock solid! High effective entropy with no predictable patterns makes this password "
            "virtually uncrackable when backed by Argon2id."
        )

    if reasons:
        joined = "; ".join(reasons)
        return f"{base} Key observation ({length} chars): {joined}."
    return base


def assess_password_strength(
    password: str,
    hash_algorithm: str = "bcrypt",
) -> PasswordAssessResult:
    """Evaluate password entropy, pattern predictability, crack time, and review tips."""
    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    charset_size = (
        (26 if has_lower else 0)
        + (26 if has_upper else 0)
        + (10 if has_digit else 0)
        + (32 if has_symbol else 0)
    )
    charset_size = max(1, charset_size)
    pool_entropy = round(length * math.log2(charset_size), 2)

    counts = Counter(password)
    probs = [cnt / length for cnt in counts.values()]
    shannon_per_char = -sum(p * math.log2(p) for p in probs)
    shannon_entropy = round(shannon_per_char * length, 2)

    effective_entropy = min(pool_entropy, shannon_entropy * 1.15)
    warnings: list[str] = []
    recommendations: list[str] = []
    improvement_tips: list[str] = []
    review_reasons: list[str] = []

    nist_length_pass = length >= 8
    if length < 8:
        warnings.append("Length is under 8 characters (fails NIST SP 800-63B minimum length).")
        recommendations.append("Use at least 12-16 characters (passphrases are strongly encouraged).")
        improvement_tips.append(f"Add at least {12 - length} more characters — length increases crack time exponentially.")
        review_reasons.append("it is shorter than 8 characters")
        effective_entropy *= 0.65
    elif length < 12:
        warnings.append("Length is below 12 characters; vulnerable to targeted GPU rulesets if combined with weak KDFs.")
        recommendations.append("Extend passphrase length to >= 14 characters for high resistance.")
        improvement_tips.append(f"Extend from {length} to 14+ characters using 3–4 unrelated words.")
        review_reasons.append("it is under 12 characters long")

    if not has_upper:
        improvement_tips.append("Add uppercase letters (A–Z) in non-initial positions.")
    if not has_lower:
        improvement_tips.append("Include lowercase letters (a–z) to expand character diversity.")
    if not has_digit:
        improvement_tips.append("Mix random digits inside the passphrase instead of appending '1' or '12' at the end.")
    if not has_symbol:
        improvement_tips.append("Include special symbols (!@#$%*) in unexpected spots.")

    lowered = password.lower()
    de_leeted = lowered.translate(_LEET_MAP)

    for term in _COMMON_TERMS:
        if term in lowered or term in de_leeted:
            warnings.append(f"Contains predictable dictionary or leetspeak root ('{term}').")
            improvement_tips.append(f"Remove the common word/leetspeak root '{term}' — attackers test dictionary mutations first.")
            review_reasons.append(f"it contains a common dictionary term ('{term}')")
            effective_entropy = min(effective_entropy, 26.0)
            break

    if _WORD_SUFFIX_RE.match(password):
        warnings.append("Follows a predictable 'CapitalizedWord + symbol + trailing digits' pattern.")
        improvement_tips.append("Avoid putting one capital letter at the start and numbers at the end; randomize word order.")
        review_reasons.append("it follows a common 'Word + symbol + digits' pattern")
        effective_entropy = min(effective_entropy, 33.5)

    if _has_sequence(lowered):
        warnings.append("Contains sequential characters or keyboard walk (e.g., '1234', 'abcd', 'qwerty').")
        improvement_tips.append("Replace keyboard walks ('qwerty', 'asdf') or sequences ('1234', 'abcd') with unrelated characters.")
        review_reasons.append("it contains characters close together on the keyboard or in sequence")
        effective_entropy *= 0.7

    if _REPEAT_RE.search(password):
        warnings.append("Contains 3+ consecutive repeated characters.")
        improvement_tips.append("Eliminate repeated characters like 'aaa' or '111'.")
        review_reasons.append("it repeats the same character consecutively")
        effective_entropy *= 0.8

    if _YEAR_RE.search(password):
        warnings.append("Contains a predictable year pattern (1960-2039).")
        improvement_tips.append("Remove predictable years (e.g., birth/current years 1990–2030).")
        review_reasons.append("it includes a predictable year pattern")
        effective_entropy *= 0.85

    if len(set(password)) <= max(2, length // 3):
        warnings.append("Low character diversity across password length.")
        improvement_tips.append("Increase variety so characters are not heavily repeated.")
        effective_entropy *= 0.75

    effective_entropy = round(max(0.0, effective_entropy), 2)

    score = int(max(0, min(100, round((effective_entropy / 85.0) * 100))))
    if not nist_length_pass:
        score = min(score, 25)

    if score >= 80:
        label = "Very Strong"
    elif score >= 60:
        label = "Strong"
    elif score >= 38:
        label = "Medium"
    elif score >= 20:
        label = "Weak"
    else:
        label = "Very Weak"

    if not recommendations and score < 80:
        recommendations.append("Use 4+ random unrelated words or >= 14 random characters without common substitutions.")
    if not recommendations:
        recommendations.append("Meets NIST SP 800-63B length guidance; store exclusively with Argon2id.")

    if not improvement_tips:
        improvement_tips.append("Great structure! Keep this password unique to one account and enable MFA.")
    improvement_tips.append("Store passwords with a memory-hard KDF like Argon2id — even strong passwords weaken if stored in MD5/SHA-256.")

    comparisons = _build_crack_comparisons(effective_entropy)
    selected_algo = hash_algorithm if any(c.algorithm_id == hash_algorithm for c in comparisons) else "bcrypt"
    headline_est = next(c for c in comparisons if c.algorithm_id == selected_algo)
    review_text = _build_review_narrative(label, review_reasons, length)

    return PasswordAssessResult(
        length=length,
        charset_size=charset_size,
        character_classes={
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
        },
        pool_entropy_bits=pool_entropy,
        shannon_entropy_bits=shannon_entropy,
        effective_entropy_bits=effective_entropy,
        strength_score=score,
        strength_label=label,
        nist_800_63b_length_pass=nist_length_pass,
        selected_hash_algorithm=selected_algo,
        crack_time_display=headline_est.estimated_time_display,
        crack_times_by_hash=comparisons,
        review_summary=review_text,
        improvement_tips=improvement_tips,
        warnings=warnings,
        recommendations=recommendations,
    )


def _hash_with_algorithm(sample_password: str, algo_id: str) -> tuple[str, float, str]:
    """Generate a real hash with the requested algorithm and return (hash, elapsed_ms, note)."""
    pw_bytes = sample_password.encode("utf-8")
    start = time.perf_counter()

    if algo_id == "md5":
        digest = hashlib.md5(pw_bytes).hexdigest()  # noqa: S324 - intentional demo of insecure fast hash
        note = "Unsalted single-pass MD5: sub-microsecond execution makes offline cracking trivial."
    elif algo_id == "sha256":
        digest = hashlib.sha256(pw_bytes).hexdigest()
        note = "Unsalted single-pass SHA-256: fast general digest, unsuitable for passwords."
    elif algo_id == "pbkdf2_sha256":
        salt = os.urandom(16).hex()
        dk = hashlib.pbkdf2_hmac("sha256", pw_bytes, salt.encode("ascii"), 600_000)
        b64_dk = base64.b64encode(dk).decode("ascii")
        digest = f"pbkdf2_sha256$600000${salt}${b64_dk}"
        note = "OWASP minimum 600,000 PBKDF2-HMAC-SHA256 iterations (FIPS-friendly, CPU-bound)."
    elif algo_id == "scrypt":
        salt_bytes = os.urandom(16)
        # N=32768 (2^15) requires ~32 MiB plus overhead, exceeding OpenSSL's 32 MiB default maxmem
        dk = hashlib.scrypt(
            pw_bytes,
            salt=salt_bytes,
            n=32_768,
            r=8,
            p=1,
            maxmem=64 * 1024 * 1024,
            dklen=32,
        )
        digest = f"scrypt:32768:8:1${salt_bytes.hex()}${dk.hex()}"
        note = "Memory-hard scrypt (N=32768, r=8, p=1, ~32 MiB RAM)."
    elif algo_id == "bcrypt":
        hashed = bcrypt_lib.hashpw(pw_bytes[:72], bcrypt_lib.gensalt(rounds=12))
        digest = hashed.decode("ascii")
        note = "Blowfish bcrypt cost=12 (4,096 key schedule rounds; 72-byte input cap)."
    elif algo_id == "argon2id":
        ph = PasswordHasher(time_cost=3, memory_cost=65_536, parallelism=1, hash_len=32, salt_len=16, type=Type.ID)
        digest = ph.hash(sample_password)
        note = "OWASP Primary Standard: Argon2id (m=64 MiB, t=3, p=1)."
    else:
        raise ValueError(f"Unsupported lab algorithm: {algo_id}")

    elapsed_ms = max(0.001, (time.perf_counter() - start) * 1_000.0)
    return digest, round(elapsed_ms, 3), note


def run_kdf_benchmark(sample_password: str, algorithms: list[str]) -> HashBenchmarkResponse:
    """Execute side-by-side live hash generation and timing comparison."""
    supported = {"md5", "sha256", "pbkdf2_sha256", "scrypt", "bcrypt", "argon2id"}
    selected = [a for a in algorithms if a in supported]
    if not selected:
        selected = ["md5", "sha256", "pbkdf2_sha256", "scrypt", "bcrypt", "argon2id"]

    items: list[HashBenchmarkItem] = []
    for algo in selected:
        generated, elapsed_ms, note = _hash_with_algorithm(sample_password, algo)
        audited = audit_single_hash(generated)
        est_hps = round(1_000.0 / max(0.001, elapsed_ms), 2)
        items.append(
            HashBenchmarkItem(
                algorithm_id=algo,
                algorithm_name=audited.parsed.algorithm_name,
                generated_hash=generated,
                elapsed_ms=elapsed_ms,
                estimated_hashes_per_sec_single_core=est_hps,
                strength_score=audited.strength_score,
                compliance_status=audited.compliance_status,
                note=note,
            )
        )

    return HashBenchmarkResponse(password_length=len(sample_password), benchmarks=items)
