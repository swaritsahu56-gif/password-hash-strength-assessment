"""Unit tests for cryptographic auditing, compliance scoring, and batch collision detection."""

from __future__ import annotations

import hashlib

from app.core.auditor import audit_batch, audit_single_hash
from app.core.samples import SAMPLE_PRESETS
from app.models import ComplianceStatus, RiskSeverity


def test_strong_argon2id_passes_owasp_and_nist() -> None:
    sample = "$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQxMjM0NTY3OA$qY7J0kG+7F4M4h2xT9v8K3L1pQ6R5sU2wX9yZ0aB1cD"
    res = audit_single_hash(sample, label="admin_auth")
    assert res.strength_score >= 95
    assert res.grade == "A"
    assert res.severity == RiskSeverity.PASS
    assert res.owasp_compliant is True
    assert res.nist_800_63b_compliant is True
    assert res.memory_hard is True


def test_low_work_factor_argon2id_flagged() -> None:
    weak = "$argon2id$v=19$m=1024,t=1,p=1$c29tZXNhbHQxMjM0NTY3OA$qY7J0kG+7F4M4h2xT9v8K3L1pQ6R5sU2wX9yZ0aB1cD"
    res = audit_single_hash(weak)
    assert res.owasp_compliant is False
    assert res.compliance_status == ComplianceStatus.NON_COMPLIANT
    assert any(f.cwe == "CWE-916" for f in res.findings)


def test_unsalted_md5_is_critical_with_multiple_cwes() -> None:
    md5_hash = hashlib.md5(b"TestDemo123").hexdigest()
    res = audit_single_hash(md5_hash)
    assert res.strength_score < 20
    assert res.grade == "F"
    assert res.severity == RiskSeverity.CRITICAL
    assert res.owasp_compliant is False
    cwes = {f.cwe for f in res.findings if f.cwe}
    assert "CWE-328" in cwes
    assert "CWE-759" in cwes


def test_crack_resistance_scales_with_cost_factor() -> None:
    strong_bcrypt = audit_single_hash("$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")
    weak_bcrypt = audit_single_hash("$2b$06$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234")
    strong_gpu = strong_bcrypt.crack_estimates[1]
    weak_gpu = weak_bcrypt.crack_estimates[1]
    assert strong_gpu.estimated_hashes_per_sec < weak_gpu.estimated_hashes_per_sec
    assert strong_gpu.scenario_8_mixed_seconds > weak_gpu.scenario_8_mixed_seconds * 60


def test_short_salt_penalizes_score() -> None:
    short_salt = "pbkdf2_sha256$600000$ab$vL4mH8qW9xZ2kP7rT5nB3cF6jY1dQ8sA0eG4hJ7kL9mN="
    res = audit_single_hash(short_salt)
    assert res.owasp_compliant is False
    assert any(f.code == "SALT_TOO_SHORT" for f in res.findings)


def test_batch_detects_salt_reuse_and_duplicate_hashes() -> None:
    shared_md5 = hashlib.md5(b"SharedDemo").hexdigest()
    dataset = "\n".join(
        [
            "# Comment line should be ignored",
            "username,hash",
            f"alice:{shared_md5}",
            f"bob,{shared_md5}",
            "carol:pbkdf2_sha256$600000$STATIC_SALT_ABC$aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ0kK1lL2mM3nN4oO=",
            "dave:pbkdf2_sha256$600000$STATIC_SALT_ABC$zZ9yY8xX7wW6vV5uU4tT3sS2rR1qQ0pP9oO8nN7mM6lL=",
        ]
    )
    batch = audit_batch(dataset, dataset_name="Collision Test")
    assert batch.total_entries == 4
    assert batch.duplicate_hash_groups == 1
    assert batch.duplicate_salt_groups == 1
    codes = {f.code for f in batch.cross_entry_findings}
    assert "BATCH_SALT_REUSE" in codes
    assert "BATCH_IDENTICAL_HASHES" in codes


def test_preset_datasets_audit_cleanly() -> None:
    legacy = audit_batch(SAMPLE_PRESETS["legacy_ecommerce"]["content"], "Legacy")
    assert legacy.posture_score < 40
    assert legacy.overall_severity == RiskSeverity.CRITICAL

    hardened = audit_batch(SAMPLE_PRESETS["hardened_fintech"]["content"], "Hardened")
    assert hardened.posture_score >= 85
    assert hardened.owasp_compliance_rate == 100.0
    assert hardened.duplicate_salt_groups == 0
