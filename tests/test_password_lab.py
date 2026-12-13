"""Unit tests for password entropy assessment and live KDF benchmarking."""

from __future__ import annotations

from app.core.hash_identifier import identify_hash
from app.core.password_lab import assess_password_strength, run_kdf_benchmark


def test_weak_common_password_receives_warnings() -> None:
    res = assess_password_strength("Password1234")
    assert res.strength_score < 50
    assert res.warnings
    assert res.nist_800_63b_length_pass is True


def test_short_password_fails_nist_length() -> None:
    res = assess_password_strength("Ab1!x")
    assert res.nist_800_63b_length_pass is False
    assert res.strength_score <= 25


def test_strong_passphrase_scores_high() -> None:
    res = assess_password_strength("Vortex!Timber#9482$Lantern")
    assert res.strength_score >= 80
    assert res.effective_entropy_bits >= 70
    assert res.warnings == []
    assert len(res.crack_times_by_hash) == 5
    assert "Rock solid" in res.review_summary


def test_word_symbol_digits_pattern_receives_review_and_tips() -> None:
    res = assess_password_strength("Swarit@12", hash_algorithm="argon2id")
    assert res.strength_label in {"Weak", "Medium"}
    assert res.selected_hash_algorithm == "argon2id"
    assert any("14+ characters" in tip for tip in res.improvement_tips)
    assert res.review_summary
    by_algo = {item.algorithm_id: item for item in res.crack_times_by_hash}
    assert by_algo["argon2id"].estimated_seconds > by_algo["raw_md5_or_ntlm"].estimated_seconds


def test_live_kdf_benchmark_generates_parseable_hashes() -> None:
    res = run_kdf_benchmark("DemoBenchmark!2026", ["md5", "sha256", "pbkdf2_sha256", "scrypt", "bcrypt", "argon2id"])
    assert len(res.benchmarks) == 6
    by_id = {b.algorithm_id: b for b in res.benchmarks}

    for algo_id, item in by_id.items():
        parsed = identify_hash(item.generated_hash)
        assert parsed.algorithm_id != "unknown", f"Generated hash for {algo_id} failed round-trip parsing"
        assert item.elapsed_ms > 0

    assert by_id["argon2id"].strength_score >= 95
    assert by_id["md5"].strength_score < 20
    assert by_id["argon2id"].elapsed_ms > by_id["md5"].elapsed_ms
