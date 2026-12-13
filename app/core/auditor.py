"""Cryptographic strength auditing, OWASP/NIST compliance scoring, and crack resistance modeling."""

from __future__ import annotations

import math
import re
from collections import defaultdict

from app.core.hash_identifier import identify_hash
from app.core.standards import ALGORITHM_SPECS, OWASP_BASELINES
from app.models import (
    BatchAuditResult,
    BatchFindingSummary,
    ComplianceStatus,
    FindingItem,
    HardwareProfileEstimate,
    ParsedHashInfo,
    RiskSeverity,
    SingleHashAuditResult,
)

# Search-space sizes for brute-force modeling:
# 8-char lowercase (26^8), 8-char printable ASCII (94^8), 12-char printable ASCII (94^12)
_KEYSPACE_8_LOWER = 26**8
_KEYSPACE_8_MIXED = 94**8
_KEYSPACE_12_MIXED = 94**12

_SECONDS_PER_MINUTE = 60.0
_SECONDS_PER_HOUR = 3_600.0
_SECONDS_PER_DAY = 86_400.0
_SECONDS_PER_YEAR = 31_536_000.0

_IDENTIFIER_PREFIX_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,80}$")


def score_to_grade(score: int) -> str:
    """Map numeric 0-100 posture score to letter grade A-F."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def format_duration(seconds: float) -> str:
    """Convert raw seconds into a concise human-readable time span."""
    if seconds < 0.001:
        return "< 1 ms (Instant)"
    if seconds < 1.0:
        return f"{seconds * 1_000:.0f} ms"
    if seconds < _SECONDS_PER_MINUTE:
        return f"{seconds:.1f} sec"
    if seconds < _SECONDS_PER_HOUR:
        return f"{seconds / _SECONDS_PER_MINUTE:.1f} min"
    if seconds < _SECONDS_PER_DAY:
        return f"{seconds / _SECONDS_PER_HOUR:.1f} hrs"
    if seconds < _SECONDS_PER_YEAR:
        return f"{seconds / _SECONDS_PER_DAY:.1f} days"
    years = seconds / _SECONDS_PER_YEAR
    if years < 1_000:
        return f"{years:.1f} yrs"
    if years < 1_000_000:
        return f"{years / 1_000:.1f}k yrs"
    return "1M+ yrs (Infeasible)"


def _cost_scaling_factor(parsed: ParsedHashInfo) -> float:
    """Return multiplier relative to reference spec speed (>1 means slower/stronger)."""
    algo = parsed.algorithm_id
    params = parsed.parameters

    if algo in {"argon2id", "argon2i", "argon2d"}:
        mem = max(8, int(params.get("memory_kib", 19_456)))
        iters = max(1, int(params.get("iterations", 2)))
        # Reference baseline in ALGORITHM_SPECS is m=65536, t=3.
        # Low-memory Argon2 drops GPU memory bottlenecks dramatically.
        mem_penalty = 1.0 if mem >= 8_192 else 0.25
        return ((mem * iters) / (65_536 * 3)) / mem_penalty

    if algo == "bcrypt":
        cost = max(4, min(31, int(params.get("cost", 10))))
        return float(2 ** (cost - 10))

    if algo == "scrypt":
        n_val = max(1024, int(params.get("N", 131_072)))
        r_val = max(1, int(params.get("r", 8)))
        p_val = max(1, int(params.get("p", 1)))
        return (n_val * r_val * p_val) / (131_072 * 8)

    if algo == "pbkdf2_sha256":
        iters = max(1, int(params.get("iterations", 600_000)))
        return iters / 600_000.0

    if algo == "pbkdf2_sha512":
        iters = max(1, int(params.get("iterations", 210_000)))
        return iters / 210_000.0

    if algo == "pbkdf2_sha1":
        iters = max(1, int(params.get("iterations", 1_300_000)))
        return iters / 1_300_000.0

    if algo in {"sha512_crypt", "sha256_crypt"}:
        rounds = max(1_000, int(params.get("rounds", 5_000)))
        return rounds / 5_000.0

    return 1.0


def estimate_crack_resistance(parsed: ParsedHashInfo) -> list[HardwareProfileEstimate]:
    """Model full-keyspace exhaustion times across CPU, GPU, and 8x GPU rig."""
    spec = ALGORITHM_SPECS.get(parsed.algorithm_id, ALGORITHM_SPECS["unknown"])
    scale = max(0.0001, _cost_scaling_factor(parsed))

    profiles = (
        ("cpu_single", "8-Core Workstation CPU", spec.base_cpu_hps / scale),
        ("gpu_rtx4090", "Single RTX 4090 GPU", spec.base_rtx4090_hps / scale),
        ("gpu_cluster_8x", "8x RTX 4090 Auditing Rig", spec.base_cluster_8x_hps / scale),
    )

    estimates: list[HardwareProfileEstimate] = []
    for pid, pname, hps in profiles:
        effective_hps = max(0.05, hps)
        t8_lower = _KEYSPACE_8_LOWER / effective_hps
        t8_mixed = _KEYSPACE_8_MIXED / effective_hps
        t12_mixed = _KEYSPACE_12_MIXED / effective_hps
        estimates.append(
            HardwareProfileEstimate(
                profile_id=pid,
                profile_name=pname,
                estimated_hashes_per_sec=round(effective_hps, 2),
                scenario_8_lower_seconds=t8_lower,
                scenario_8_lower_display=format_duration(t8_lower),
                scenario_8_mixed_seconds=t8_mixed,
                scenario_8_mixed_display=format_duration(t8_mixed),
                scenario_12_mixed_seconds=t12_mixed,
                scenario_12_mixed_display=format_duration(t12_mixed),
            )
        )
    return estimates


def _argon2_meets_owasp(mem_kib: int, iters: int) -> bool:
    """Evaluate against OWASP Password Storage Cheat Sheet minimum pairs."""
    for cfg in OWASP_BASELINES["argon2id"]["min_configs"]:
        if mem_kib >= int(cfg["memory_kib"]) and iters >= int(cfg["iterations"]):
            return True
    return False


def _evaluate_kdf_strength(
    parsed: ParsedHashInfo,
    findings: list[FindingItem],
    remediations: list[str],
) -> tuple[int, RiskSeverity, ComplianceStatus, bool, bool]:
    """Compute score, severity, compliance, OWASP flag, and NIST SP 800-63B flag."""
    algo = parsed.algorithm_id
    params = parsed.parameters

    if algo in {"argon2id", "argon2i", "argon2d"}:
        mem = int(params.get("memory_kib", 0))
        iters = int(params.get("iterations", 0))
        par = int(params.get("parallelism", 1))
        meets_owasp = _argon2_meets_owasp(mem, iters)

        if algo != "argon2id":
            findings.append(
                FindingItem(
                    code="ARGON2_NON_ID_VARIANT",
                    title=f"Suboptimal Argon2 Variant ({parsed.algorithm_name})",
                    severity=RiskSeverity.LOW if meets_owasp else RiskSeverity.MEDIUM,
                    cwe="CWE-328",
                    detail=(
                        f"{parsed.algorithm_name} is memory-hard, but OWASP specifies Argon2id "
                        "to balance GPU/ASIC and side-channel resistance."
                    ),
                    recommendation="Configure password hashing to use Argon2id ($argon2id$).",
                )
            )
            remediations.append("Switch Argon2 variant identifier from argon2i/d to argon2id.")

        if not meets_owasp:
            findings.append(
                FindingItem(
                    code="ARGON2_LOW_WORK_FACTOR",
                    title="Argon2 Work Factor Below OWASP Baseline",
                    severity=RiskSeverity.MEDIUM if mem >= 8_192 else RiskSeverity.HIGH,
                    cwe="CWE-916",
                    detail=(
                        f"Configured m={mem} KiB, t={iters}, p={par} falls below OWASP minimum "
                        "(e.g., m=19456 KiB / t=2 or m=47104 KiB / t=1)."
                    ),
                    recommendation="Increase memory cost to >= 19 MiB (t=2) or 64 MiB (t=3).",
                )
            )
            remediations.append(
                "Raise Argon2id parameters to at least m=19456, t=2, p=1 (target m=65536, t=3, p=1)."
            )
            score = 68 if mem >= 8_192 else 48
            sev = RiskSeverity.MEDIUM if mem >= 8_192 else RiskSeverity.HIGH
            return score, sev, ComplianceStatus.NON_COMPLIANT, False, False

        if algo == "argon2id":
            strong = mem >= 65_536 and iters >= 3
            score = 99 if strong else 92
            findings.append(
                FindingItem(
                    code="OWASP_ARGON2ID_PASS",
                    title="Strong OWASP-Compliant Argon2id Configuration",
                    severity=RiskSeverity.PASS,
                    cwe=None,
                    detail=(
                        f"Memory-hard configuration (m={mem} KiB, t={iters}, p={par}) meets "
                        "OWASP Password Storage Cheat Sheet and NIST SP 800-63B guidance."
                    ),
                    recommendation="Maintain current parameters and benchmark annually as hardware improves.",
                )
            )
            return score, RiskSeverity.PASS, ComplianceStatus.COMPLIANT, True, True

        return 82, RiskSeverity.LOW, ComplianceStatus.HARDEN_RECOMMENDED, False, True

    if algo == "scrypt":
        n_val = int(params.get("N", 0))
        r_val = int(params.get("r", 8))
        p_val = int(params.get("p", 1))
        if n_val >= 131_072 and r_val >= 8 and p_val >= 1:
            findings.append(
                FindingItem(
                    code="OWASP_SCRYPT_PASS",
                    title="OWASP-Compliant scrypt Parameters",
                    severity=RiskSeverity.PASS,
                    cwe=None,
                    detail=f"scrypt N={n_val:,}, r={r_val}, p={p_val} provides strong memory-hard defense.",
                    recommendation="Continue monitoring latency; prefer Argon2id for greenfield systems.",
                )
            )
            return 92, RiskSeverity.PASS, ComplianceStatus.COMPLIANT, True, True
        if n_val >= 32_768 and r_val >= 8:
            findings.append(
                FindingItem(
                    code="SCRYPT_BELOW_OWASP_N",
                    title="scrypt Cost Parameter Below OWASP Target (N=131072)",
                    severity=RiskSeverity.LOW,
                    cwe="CWE-916",
                    detail=f"Detected N={n_val:,}; OWASP recommends N >= 131,072 (2^17) at r=8, p=1.",
                    recommendation="Increase N to 131,072 or migrate to Argon2id.",
                )
            )
            remediations.append("Raise scrypt N parameter from 32768 to 131072 (2^17) or migrate to Argon2id.")
            return 78, RiskSeverity.LOW, ComplianceStatus.HARDEN_RECOMMENDED, False, True
        findings.append(
            FindingItem(
                code="SCRYPT_WEAK_N",
                title="Insufficient scrypt Memory/CPU Cost",
                severity=RiskSeverity.HIGH,
                cwe="CWE-916",
                detail=f"Detected N={n_val:,}, r={r_val}, p={p_val}, offering inadequate GPU resistance.",
                recommendation="Increase N to >= 131,072 (r=8, p=1) or migrate to Argon2id.",
            )
        )
        remediations.append("Upgrade scrypt parameters immediately or migrate hashes to Argon2id.")
        return 52, RiskSeverity.HIGH, ComplianceStatus.NON_COMPLIANT, False, False

    if algo == "bcrypt":
        cost = int(params.get("cost", 0))
        if cost >= 12:
            findings.append(
                FindingItem(
                    code="OWASP_BCRYPT_PASS",
                    title="Strong bcrypt Cost Factor",
                    severity=RiskSeverity.PASS,
                    cwe=None,
                    detail=f"Cost factor {cost} ({2**cost:,} rounds) satisfies OWASP and NIST SP 800-63B.",
                    recommendation="Enforce <= 72-byte input handling or plan eventual migration to Argon2id.",
                )
            )
            return 89, RiskSeverity.PASS, ComplianceStatus.COMPLIANT, True, True
        if cost >= 10:
            findings.append(
                FindingItem(
                    code="BCRYPT_MINIMUM_COST",
                    title="bcrypt Meets Minimum Baseline (Cost 10-11)",
                    severity=RiskSeverity.LOW,
                    cwe=None,
                    detail=f"Cost factor {cost} satisfies OWASP minimum (10), though >= 12 is preferred.",
                    recommendation="Raise bcrypt cost factor to >= 12 on next password verification.",
                )
            )
            remediations.append("Bump bcrypt cost factor from 10-11 to >= 12 during user logins.")
            return 82, RiskSeverity.LOW, ComplianceStatus.COMPLIANT, True, True
        if cost >= 8:
            findings.append(
                FindingItem(
                    code="BCRYPT_LOW_COST",
                    title="bcrypt Cost Factor Below OWASP Minimum (10)",
                    severity=RiskSeverity.HIGH,
                    cwe="CWE-916",
                    detail=f"Cost factor {cost} performs 2^{cost} rounds; OWASP mandates at least cost 10.",
                    recommendation="Increase bcrypt cost factor to >= 12 or migrate to Argon2id.",
                )
            )
            remediations.append("Re-hash passwords on login using bcrypt cost >= 12 or Argon2id.")
            return 56, RiskSeverity.HIGH, ComplianceStatus.NON_COMPLIANT, False, False

        findings.append(
            FindingItem(
                code="BCRYPT_CRITICAL_COST",
                title="Critically Low bcrypt Cost Factor",
                severity=RiskSeverity.CRITICAL,
                cwe="CWE-916",
                detail=f"Cost factor {cost} provides minimal slowdown against modern GPUs.",
                recommendation="Upgrade immediately to bcrypt cost >= 12 or Argon2id.",
            )
        )
        remediations.append("Force immediate migration to Argon2id or bcrypt cost >= 12.")
        return 30, RiskSeverity.CRITICAL, ComplianceStatus.NON_COMPLIANT, False, False

    if algo in {"pbkdf2_sha256", "pbkdf2_sha512"}:
        iters = int(params.get("iterations", 0))
        req = 600_000 if algo == "pbkdf2_sha256" else 210_000
        if iters >= req:
            findings.append(
                FindingItem(
                    code="OWASP_PBKDF2_PASS",
                    title="Compliant PBKDF2 Iteration Count",
                    severity=RiskSeverity.LOW,
                    cwe=None,
                    detail=(
                        f"{iters:,} iterations meets OWASP (>= {req:,}) and NIST SP 800-63B/FIPS 140-3, "
                        "but PBKDF2 lacks memory-hardness against GPU/ASIC farms."
                    ),
                    recommendation="Keep for FIPS environments, or adopt Argon2id if FIPS is not required.",
                )
            )
            return 84, RiskSeverity.LOW, ComplianceStatus.COMPLIANT, True, True
        if iters >= req // 4:
            findings.append(
                FindingItem(
                    code="PBKDF2_LOW_ITERATIONS",
                    title="PBKDF2 Iteration Count Below OWASP Baseline",
                    severity=RiskSeverity.MEDIUM,
                    cwe="CWE-916",
                    detail=f"{iters:,} iterations is below the OWASP target of {req:,} for {parsed.algorithm_name}.",
                    recommendation=f"Increase iterations to >= {req:,} or migrate to Argon2id.",
                )
            )
            remediations.append(f"Raise iterations to >= {req:,} on login or migrate to Argon2id.")
            return 60, RiskSeverity.MEDIUM, ComplianceStatus.NON_COMPLIANT, False, False

        findings.append(
            FindingItem(
                code="PBKDF2_INSUFFICIENT_ITERATIONS",
                title="Severely Insufficient PBKDF2 Iterations",
                severity=RiskSeverity.HIGH,
                cwe="CWE-916",
                detail=f"{iters:,} iterations offers weak defense against GPU cracking.",
                recommendation=f"Increase iterations to >= {req:,} or migrate to Argon2id.",
            )
        )
        remediations.append(f"Migrate hashes to Argon2id or PBKDF2 with >= {req:,} iterations.")
        return 38, RiskSeverity.HIGH, ComplianceStatus.NON_COMPLIANT, False, False

    if algo == "pbkdf2_sha1":
        iters = int(params.get("iterations", 0))
        findings.append(
            FindingItem(
                code="PBKDF2_SHA1_LEGACY",
                title="Deprecated SHA-1 PRF in PBKDF2",
                severity=RiskSeverity.HIGH if iters < 1_300_000 else RiskSeverity.MEDIUM,
                cwe="CWE-328",
                detail=f"PBKDF2-HMAC-SHA1 ({iters:,} iterations) relies on legacy SHA-1 and lacks memory-hardness.",
                recommendation="Migrate to Argon2id (preferred) or PBKDF2-HMAC-SHA256 (>= 600,000 iterations).",
            )
        )
        remediations.append("Upgrade authentication verifier from PBKDF2-SHA1 to Argon2id on login.")
        score = 50 if iters >= 1_300_000 else 32
        sev = RiskSeverity.MEDIUM if iters >= 1_300_000 else RiskSeverity.HIGH
        return score, sev, ComplianceStatus.DEPRECATED, False, False

    if algo == "sha512_crypt":
        rounds = int(params.get("rounds", 5_000))
        if rounds >= 100_000:
            findings.append(
                FindingItem(
                    code="SHA512_CRYPT_HIGH_ROUNDS",
                    title="Legacy Unix Crypt Format With Elevated Rounds",
                    severity=RiskSeverity.MEDIUM,
                    cwe="CWE-916",
                    detail=f"Using $6$ with {rounds:,} rounds; non-memory-hard compared to Argon2id/yescrypt.",
                    recommendation="Plan migration to yescrypt or Argon2id for Linux/PAM or application auth.",
                )
            )
            remediations.append("Migrate Unix/PAM hashes to yescrypt or Argon2id.")
            return 64, RiskSeverity.MEDIUM, ComplianceStatus.HARDEN_RECOMMENDED, False, False

        findings.append(
            FindingItem(
                code="SHA512_CRYPT_DEFAULT_WEAK",
                title="SHA-512 Crypt Using Weak Round Count",
                severity=RiskSeverity.HIGH,
                cwe="CWE-916",
                detail=f"Configured with {rounds:,} rounds; modern GPUs test millions of hashes per second.",
                recommendation="Migrate to Argon2id / yescrypt or increase rounds substantially.",
            )
        )
        remediations.append("Upgrade $6$ hashes (5,000 rounds) to yescrypt/Argon2id or bcrypt cost >= 12.")
        return 42, RiskSeverity.HIGH, ComplianceStatus.NON_COMPLIANT, False, False

    if algo == "sha256_crypt":
        findings.append(
            FindingItem(
                code="SHA256_CRYPT_LEGACY",
                title="Deprecated SHA-256 Crypt ($5$) Format",
                severity=RiskSeverity.HIGH,
                cwe="CWE-916",
                detail="SHA-256 crypt lacks memory hardness and is significantly faster on GPUs than bcrypt/Argon2id.",
                recommendation="Migrate immediately to Argon2id or yescrypt.",
            )
        )
        remediations.append("Replace $5$ crypt hashing with Argon2id.")
        return 34, RiskSeverity.HIGH, ComplianceStatus.DEPRECATED, False, False

    if algo == "md5_crypt":
        findings.append(
            FindingItem(
                code="MD5_CRYPT_OBSOLETE",
                title="Obsolete MD5-Crypt ($1$ / $apr1$) Algorithm",
                severity=RiskSeverity.CRITICAL,
                cwe="CWE-328",
                detail="Fixed 1,000 rounds of MD5 can be brute-forced at hundreds of millions of attempts/sec.",
                recommendation="Decommission MD5-crypt immediately and migrate all accounts to Argon2id.",
            )
        )
        remediations.append("Wrap legacy $1$ hashes with Argon2id immediately and re-hash on next login.")
        return 16, RiskSeverity.CRITICAL, ComplianceStatus.DEPRECATED, False, False

    if algo == "ldap_ssha":
        findings.append(
            FindingItem(
                code="LDAP_SSHA_WEAK",
                title="Single-Pass Salted SHA-1 ({SSHA})",
                severity=RiskSeverity.CRITICAL,
                cwe="CWE-916",
                detail="Although salted, {SSHA} performs only 1 SHA-1 iteration (~22B guesses/sec on a single RTX 4090).",
                recommendation="Upgrade directory/auth provider to Argon2id, bcrypt, or PBKDF2-SHA256.",
            )
        )
        remediations.append("Enable Argon2/PBKDF2/bcrypt password storage module in LDAP/IAM and migrate.")
        return 20, RiskSeverity.CRITICAL, ComplianceStatus.DEPRECATED, False, False

    if algo in {
        "raw_md5_or_ntlm",
        "raw_sha1",
        "ldap_sha",
        "ldap_md5",
        "mysql_41",
        "mysql_323",
    }:
        findings.append(
            FindingItem(
                code="BROKEN_FAST_HASH",
                title=f"Broken Cryptographic Digest ({parsed.algorithm_name})",
                severity=RiskSeverity.CRITICAL,
                cwe="CWE-328",
                detail="Uses a deprecated/broken hash primitive (MD4/MD5/SHA-1) vulnerable to ultra-fast GPU cracking.",
                recommendation="Replace immediately with Argon2id; avoid simple SHA-1/MD5 digests for passwords.",
            )
        )
        if not parsed.is_salted:
            findings.append(
                FindingItem(
                    code="UNSALTED_DIGEST",
                    title="Missing Cryptographic Salt",
                    severity=RiskSeverity.CRITICAL,
                    cwe="CWE-759",
                    detail="No per-user salt detected; identical passwords yield identical hashes (rainbow-table vulnerable).",
                    recommendation="Use a KDF with automatic >=128-bit CSPRNG salts (Argon2id/bcrypt/scrypt).",
                )
            )
        remediations.append(
            "Immediately wrap existing legacy hashes as Argon2id(legacy_hash) at rest, and transparently "
            "re-hash plaintext passwords with Argon2id on next login (or force password reset for high-privilege accounts)."
        )
        return (12 if parsed.is_salted else 6), RiskSeverity.CRITICAL, ComplianceStatus.DEPRECATED, False, False

    if algo in {"raw_sha256", "raw_sha224", "raw_sha384", "raw_sha512"}:
        findings.append(
            FindingItem(
                code="FAST_DIGEST_NO_STRETCHING",
                title=f"Unsuitable Fast Digest ({parsed.algorithm_name})",
                severity=RiskSeverity.CRITICAL if not parsed.is_salted else RiskSeverity.HIGH,
                cwe="CWE-916",
                detail=(
                    f"{parsed.algorithm_name} is a single-pass general-purpose digest designed for speed, "
                    "not password key stretching."
                ),
                recommendation="Migrate to memory-hard Argon2id (or scrypt / bcrypt).",
            )
        )
        if not parsed.is_salted:
            findings.append(
                FindingItem(
                    code="UNSALTED_FAST_DIGEST",
                    title="Unsalted Password Digest",
                    severity=RiskSeverity.CRITICAL,
                    cwe="CWE-759",
                    detail="Missing per-user salt exposes identical passwords and enables precomputed lookup attacks.",
                    recommendation="Adopt Argon2id with unique 128-bit salts per account.",
                )
            )
        remediations.append(
            "Migrate to Argon2id; transparently upgrade user hashes upon authentication."
        )
        score = 22 if parsed.is_salted else 14
        sev = RiskSeverity.HIGH if parsed.is_salted else RiskSeverity.CRITICAL
        return score, sev, ComplianceStatus.NON_COMPLIANT, False, False

    findings.append(
        FindingItem(
            code="UNIDENTIFIED_FORMAT",
            title="Unrecognized Password Hash Format",
            severity=RiskSeverity.HIGH,
            cwe="CWE-328",
            detail="Format could not be verified as a standard OWASP/NIST password KDF.",
            recommendation="Inspect hashing implementation manually and ensure Argon2id or NIST-approved KDF is used.",
        )
    )
    remediations.append("Verify custom format in source code and migrate to standard PHC Argon2id.")
    return 0, RiskSeverity.HIGH, ComplianceStatus.UNIDENTIFIED, False, False


def audit_single_hash(
    hash_value: str,
    label: str | None = None,
    explicit_salt: str | None = None,
) -> SingleHashAuditResult:
    """Audit a single password hash for algorithm safety, salt quality, and crack resistance."""
    parsed = identify_hash(hash_value, explicit_salt=explicit_salt)
    spec = ALGORITHM_SPECS.get(parsed.algorithm_id, ALGORITHM_SPECS["unknown"])

    findings: list[FindingItem] = []
    remediations: list[str] = []

    score, severity, compliance, owasp_ok, nist_ok = _evaluate_kdf_strength(
        parsed, findings, remediations
    )

    # Salt length check for salted formats (NIST SP 800-63B requires >= 32 bits; OWASP recommends >= 128 bits)
    if parsed.is_salted and parsed.salt_length_bits is not None:
        if parsed.salt_length_bits < 32:
            score = max(0, score - 25)
            severity = RiskSeverity.HIGH if severity != RiskSeverity.CRITICAL else severity
            owasp_ok = False
            nist_ok = False
            compliance = ComplianceStatus.NON_COMPLIANT
            findings.append(
                FindingItem(
                    code="SALT_TOO_SHORT",
                    title="Cryptographic Salt Shorter Than 32 Bits",
                    severity=RiskSeverity.HIGH,
                    cwe="CWE-760",
                    detail=f"Measured salt length is {parsed.salt_length_bits} bits (NIST SP 800-63B minimum is 32 bits; OWASP recommends 128 bits).",
                    recommendation="Generate >= 128-bit CSPRNG salts per credential.",
                )
            )
            remediations.append("Increase per-user salt entropy to at least 128 bits (16 bytes).")
        elif parsed.salt_length_bits < 64 and parsed.algorithm_id != "unknown":
            score = max(0, score - 8)
            findings.append(
                FindingItem(
                    code="SALT_BELOW_128_BITS",
                    title="Salt Below Recommended 128-Bit Size",
                    severity=RiskSeverity.LOW,
                    cwe="CWE-760",
                    detail=f"Salt is {parsed.salt_length_bits} bits; modern guidance prefers 128 bits (16 bytes).",
                    recommendation="Use 128-bit (16-byte) CSPRNG salts for new hashes.",
                )
            )

    if not remediations and compliance == ComplianceStatus.COMPLIANT:
        remediations.append("No urgent cryptographic remediation required; continue periodic parameter reviews.")

    crack_estimates = estimate_crack_resistance(parsed)
    return SingleHashAuditResult(
        label=label,
        parsed=parsed,
        strength_score=score,
        grade=score_to_grade(score),
        severity=severity,
        compliance_status=compliance,
        owasp_compliant=owasp_ok,
        nist_800_63b_compliant=nist_ok,
        memory_hard=spec.memory_hard,
        gpu_resistance=spec.gpu_resistance,
        findings=findings,
        remediation_steps=remediations,
        recommended_target="Argon2id ($argon2id$v=19$m=65536,t=3,p=1$...)",
        crack_estimates=crack_estimates,
    )


def _extract_raw_salt_token(cleaned_hash: str, parsed: ParsedHashInfo) -> str | None:
    """Extract exact raw salt token for cross-entry salt reuse detection."""
    if not parsed.is_salted:
        return None
    parts = cleaned_hash.split("$")
    if parsed.algorithm_id in {"argon2id", "argon2i", "argon2d"} and len(parts) >= 5:
        return parts[-2]
    if parsed.algorithm_id == "bcrypt" and len(cleaned_hash) >= 29:
        return cleaned_hash[7:29]
    if parsed.algorithm_id == "scrypt":
        if cleaned_hash.startswith("$scrypt$") and len(parts) >= 4:
            return parts[-2]
        if cleaned_hash.startswith("scrypt:") and len(parts) >= 3:
            return parts[1]
    if parsed.algorithm_id.startswith("pbkdf2_") and len(parts) >= 3:
        return parts[-2]
    if parsed.algorithm_id in {"sha512_crypt", "sha256_crypt", "md5_crypt"} and len(parts) >= 4:
        return parts[-2]
    if parsed.algorithm_id == "ldap_ssha":
        return parsed.salt_preview
    return None


def _parse_batch_line(raw_line: str, index: int) -> tuple[str, str] | None:
    """Parse one batch line supporting 'hash', 'user:hash', or 'user,hash'."""
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None

    # Ignore common CSV header row regardless of preceding comment lines
    lowered = line.lower()
    if lowered in {"username,hash", "user,hash", "id,hash", "identifier,hash"}:
        return None

    # Check CSV format: identifier,hash
    if "," in line and "$" not in line.split(",", 1)[0]:
        left, right = line.split(",", 1)
        if _IDENTIFIER_PREFIX_RE.match(left.strip()) and right.strip():
            return left.strip(), right.strip()

    # Check colon-delimited user:hash (avoid splitting scrypt:N:r:p or pbkdf2:sha256:...)
    if ":" in line:
        left, right = line.split(":", 1)
        left_clean = left.strip()
        right_clean = right.strip()
        if (
            left_clean.lower() not in {"scrypt", "pbkdf2"}
            and _IDENTIFIER_PREFIX_RE.match(left_clean)
            and right_clean
        ):
            # Support /etc/shadow style user:hash:lastchg:... by picking second colon field if valid
            if ":" in right_clean and not right_clean.startswith(("scrypt:", "pbkdf2:")):
                shadow_candidate = right_clean.split(":", 1)[0].strip()
                if shadow_candidate:
                    right_clean = shadow_candidate
            return left_clean, right_clean

    return f"entry_{index + 1}", line


def audit_batch(content: str, dataset_name: str = "Custom Batch Audit") -> BatchAuditResult:
    """Audit multiple hashes and detect cross-account hash reuse and salt reuse."""
    lines = content.splitlines()
    parsed_inputs: list[tuple[str, str]] = []
    unparsed_lines = 0

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        item = _parse_batch_line(stripped, idx)
        if item is None:
            continue
        if not item[1]:
            unparsed_lines += 1
            continue
        parsed_inputs.append(item)

    entries: list[SingleHashAuditResult] = []
    hash_to_ids: dict[str, list[str]] = defaultdict(list)
    salt_to_ids: dict[str, list[str]] = defaultdict(list)
    algo_dist: dict[str, int] = defaultdict(int)
    sev_dist: dict[str, int] = {sev.value: 0 for sev in RiskSeverity}

    for identifier, hash_val in parsed_inputs:
        res = audit_single_hash(hash_val, label=identifier)
        entries.append(res)
        cleaned = hash_val.strip()
        hash_to_ids[cleaned].append(identifier)

        raw_salt = _extract_raw_salt_token(cleaned, res.parsed)
        if raw_salt:
            salt_to_ids[f"{res.parsed.algorithm_id}:{raw_salt}"].append(identifier)

        algo_dist[res.parsed.algorithm_name] += 1
        sev_dist[res.severity.value] += 1
        if res.parsed.algorithm_id == "unknown":
            unparsed_lines += 1

    total = len(entries)
    valid = sum(1 for e in entries if e.parsed.algorithm_id != "unknown")
    owasp_count = sum(1 for e in entries if e.owasp_compliant)
    salted_count = sum(1 for e in entries if e.parsed.is_salted)
    memory_hard_count = sum(1 for e in entries if e.memory_hard)

    duplicate_hash_groups = {h: ids for h, ids in hash_to_ids.items() if len(ids) > 1}
    duplicate_salt_groups = {s: ids for s, ids in salt_to_ids.items() if len(ids) > 1}

    cross_findings: list[BatchFindingSummary] = []

    if duplicate_salt_groups:
        affected = [uid for ids in duplicate_salt_groups.values() for uid in ids]
        cross_findings.append(
            BatchFindingSummary(
                code="BATCH_SALT_REUSE",
                title="Duplicate / Static Salt Reuse Across Multiple Accounts",
                severity=RiskSeverity.CRITICAL,
                cwe="CWE-760",
                affected_count=len(affected),
                affected_identifiers=affected[:20],
                detail=(
                    f"Detected {len(duplicate_salt_groups)} reused salt value(s) spanning {len(affected)} entries. "
                    "Salt reuse defeats uniqueness and lets attackers target multiple accounts simultaneously."
                ),
                recommendation="Regenerate credentials with unique 128-bit CSPRNG salts per account.",
            )
        )

    if duplicate_hash_groups:
        affected = [uid for ids in duplicate_hash_groups.values() for uid in ids]
        cross_findings.append(
            BatchFindingSummary(
                code="BATCH_IDENTICAL_HASHES",
                title="Identical Hash Strings Across Multiple Accounts",
                severity=RiskSeverity.HIGH,
                cwe="CWE-759",
                affected_count=len(affected),
                affected_identifiers=affected[:20],
                detail=(
                    f"Found {len(duplicate_hash_groups)} identical hash group(s) across {len(affected)} accounts. "
                    "In unsalted stores this leaks shared passwords; in salted stores it indicates improper salt uniqueness or cloned records."
                ),
                recommendation="Enforce unique per-user salts and block commonly reused passwords.",
            )
        )

    weak_legacy = [
        e.label or "unknown"
        for e in entries
        if e.severity in {RiskSeverity.CRITICAL, RiskSeverity.HIGH}
    ]
    if weak_legacy:
        cross_findings.append(
            BatchFindingSummary(
                code="BATCH_HIGH_RISK_HASHES",
                title="Deprecated or Weak Password Hashes Detected",
                severity=RiskSeverity.CRITICAL if sev_dist["critical"] > 0 else RiskSeverity.HIGH,
                cwe="CWE-916",
                affected_count=len(weak_legacy),
                affected_identifiers=weak_legacy[:20],
                detail=(
                    f"{len(weak_legacy)} of {total} credential hashes have Critical or High cryptographic risk "
                    "(fast digests, deprecated primitives, or insufficient work factors)."
                ),
                recommendation="Execute phased Argon2id migration: wrap at rest immediately, re-hash on login.",
            )
        )

    if total > 0:
        avg_score = sum(e.strength_score for e in entries) / total
        reuse_penalty = min(20.0, len(duplicate_salt_groups) * 8.0 + len(duplicate_hash_groups) * 4.0)
        posture_score = max(0, min(100, round(avg_score - reuse_penalty)))
    else:
        posture_score = 0

    if sev_dist["critical"] > 0 or duplicate_salt_groups:
        overall_sev = RiskSeverity.CRITICAL
    elif sev_dist["high"] > 0 or duplicate_hash_groups:
        overall_sev = RiskSeverity.HIGH
    elif sev_dist["medium"] > 0:
        overall_sev = RiskSeverity.MEDIUM
    elif sev_dist["low"] > 0:
        overall_sev = RiskSeverity.LOW
    else:
        overall_sev = RiskSeverity.PASS

    owasp_rate = round((owasp_count / total) * 100.0, 1) if total > 0 else 0.0
    grade = score_to_grade(posture_score)
    summary = (
        f"Audited {total} credential hashes in '{dataset_name}': overall security posture is "
        f"{posture_score}/100 (Grade {grade}). {owasp_count}/{total} ({owasp_rate}%) meet OWASP "
        f"baselines, {memory_hard_count}/{total} use memory-hard KDFs, and {sev_dist['critical'] + sev_dist['high']} "
        "entries require priority remediation."
    )

    return BatchAuditResult(
        dataset_name=dataset_name,
        total_entries=total,
        valid_entries=valid,
        unparsed_lines=unparsed_lines,
        posture_score=posture_score,
        posture_grade=grade,
        overall_severity=overall_sev,
        owasp_compliant_count=owasp_count,
        owasp_compliance_rate=owasp_rate,
        salted_count=salted_count,
        memory_hard_count=memory_hard_count,
        duplicate_hash_groups=len(duplicate_hash_groups),
        duplicate_salt_groups=len(duplicate_salt_groups),
        algorithm_distribution=dict(sorted(algo_dist.items(), key=lambda kv: (-kv[1], kv[0]))),
        severity_distribution=sev_dist,
        cross_entry_findings=cross_findings,
        entries=entries,
        executive_summary=summary,
    )
