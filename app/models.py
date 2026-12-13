"""Pydantic data models for HashGuard API requests and assessment outputs."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class RiskSeverity(str, Enum):
    """Severity classification for cryptographic audit findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    PASS = "pass"


class ComplianceStatus(str, Enum):
    """Compliance verdict against OWASP and NIST SP 800-63B baselines."""

    COMPLIANT = "compliant"
    HARDEN_RECOMMENDED = "harden_recommended"
    NON_COMPLIANT = "non_compliant"
    DEPRECATED = "deprecated"
    UNIDENTIFIED = "unidentified"


class HardwareProfileEstimate(BaseModel):
    """Estimated brute-force resistance for a single attacker hardware profile."""

    profile_id: str
    profile_name: str
    estimated_hashes_per_sec: float
    scenario_8_lower_seconds: float
    scenario_8_lower_display: str
    scenario_8_mixed_seconds: float
    scenario_8_mixed_display: str
    scenario_12_mixed_seconds: float
    scenario_12_mixed_display: str


class ParsedHashInfo(BaseModel):
    """Structured anatomy extracted from a password hash string."""

    raw_preview: str
    algorithm_id: str
    algorithm_name: str
    family: str
    format_name: str
    confidence: float = Field(ge=0.0, le=1.0)
    is_salted: bool
    salt_preview: str | None = None
    salt_length_bits: int | None = None
    digest_length_bits: int | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    candidates: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class FindingItem(BaseModel):
    """Actionable security finding with optional CWE reference."""

    code: str
    title: str
    severity: RiskSeverity
    cwe: str | None = None
    detail: str
    recommendation: str


class SingleHashAuditRequest(BaseModel):
    """Request payload for auditing a single password hash."""

    hash_value: str = Field(..., min_length=1, max_length=2048)
    label: str | None = Field(default=None, max_length=120)
    explicit_salt: str | None = Field(default=None, max_length=512)


class SingleHashAuditResult(BaseModel):
    """Complete cryptographic strength audit for one password hash."""

    label: str | None = None
    parsed: ParsedHashInfo
    strength_score: int = Field(ge=0, le=100)
    grade: str
    severity: RiskSeverity
    compliance_status: ComplianceStatus
    owasp_compliant: bool
    nist_800_63b_compliant: bool
    memory_hard: bool
    gpu_resistance: str
    findings: list[FindingItem]
    remediation_steps: list[str]
    recommended_target: str
    crack_estimates: list[HardwareProfileEstimate]


class BatchEntryInput(BaseModel):
    """Single entry inside a batch hash audit payload."""

    identifier: str
    hash_value: str


class BatchAuditRequest(BaseModel):
    """Request payload for auditing multiple hashes (raw lines or user:hash)."""

    content: str = Field(..., min_length=1, max_length=2_000_000)
    dataset_name: str = Field(default="Custom Batch Audit", max_length=120)


class BatchFindingSummary(BaseModel):
    """Cross-entry security finding (duplicate hashes, reused salts, legacy algos)."""

    code: str
    title: str
    severity: RiskSeverity
    cwe: str | None = None
    affected_count: int
    affected_identifiers: list[str]
    detail: str
    recommendation: str


class BatchAuditResult(BaseModel):
    """Aggregated security posture report for a batch of password hashes."""

    dataset_name: str
    total_entries: int
    valid_entries: int
    unparsed_lines: int
    posture_score: int = Field(ge=0, le=100)
    posture_grade: str
    overall_severity: RiskSeverity
    owasp_compliant_count: int
    owasp_compliance_rate: float
    salted_count: int
    memory_hard_count: int
    duplicate_hash_groups: int
    duplicate_salt_groups: int
    algorithm_distribution: dict[str, int]
    severity_distribution: dict[str, int]
    cross_entry_findings: list[BatchFindingSummary]
    entries: list[SingleHashAuditResult]
    executive_summary: str


class PasswordAssessRequest(BaseModel):
    """Request payload for defensive password policy & entropy check (never logged)."""

    password: str = Field(..., min_length=1, max_length=256)
    hash_algorithm: str = Field(default="bcrypt")


class HashCrackComparison(BaseModel):
    """Estimated crack time for a password under a specific hash storage algorithm."""

    algorithm_id: str
    algorithm_name: str
    estimated_time_display: str
    estimated_seconds: float
    is_recommended: bool


class PasswordAssessResult(BaseModel):
    """Defensive entropy, pattern risk, crack time, and review output."""

    length: int
    charset_size: int
    character_classes: dict[str, bool]
    pool_entropy_bits: float
    shannon_entropy_bits: float
    effective_entropy_bits: float
    strength_score: int = Field(ge=0, le=100)
    strength_label: str
    nist_800_63b_length_pass: bool
    selected_hash_algorithm: str
    crack_time_display: str
    crack_times_by_hash: list[HashCrackComparison]
    review_summary: str
    improvement_tips: list[str]
    warnings: list[str]
    recommendations: list[str]


class ReviewCreateRequest(BaseModel):
    """Request payload to submit a user or evaluator review for HashGuard."""

    reviewer_name: str = Field(..., min_length=2, max_length=60)
    role_or_org: str = Field(default="Security Evaluator", max_length=80)
    rating: int = Field(..., ge=1, le=5)
    feature_tested: str = Field(default="Password Strength Test", max_length=60)
    comment: str = Field(..., min_length=5, max_length=600)


class ReviewItem(BaseModel):
    """Stored user feedback review entry."""

    id: str
    reviewer_name: str
    role_or_org: str
    rating: int
    feature_tested: str
    comment: str
    created_at: str


class ReviewsSummaryResponse(BaseModel):
    """Aggregated user review list and average rating."""

    total_reviews: int
    average_rating: float
    reviews: list[ReviewItem]


class HashBenchmarkRequest(BaseModel):
    """Request payload for live side-by-side hash generation & timing comparison."""

    sample_password: str = Field(..., min_length=1, max_length=128)
    algorithms: list[str] = Field(
        default_factory=lambda: [
            "md5",
            "sha256",
            "pbkdf2_sha256",
            "scrypt",
            "bcrypt",
            "argon2id",
        ]
    )


class HashBenchmarkItem(BaseModel):
    """Single algorithm execution benchmark from the live hashing lab."""

    algorithm_id: str
    algorithm_name: str
    generated_hash: str
    elapsed_ms: float
    estimated_hashes_per_sec_single_core: float
    strength_score: int
    compliance_status: ComplianceStatus
    note: str


class HashBenchmarkResponse(BaseModel):
    """Comparison output from the live KDF benchmarking lab."""

    password_length: int
    benchmarks: list[HashBenchmarkItem]


class ReportExportRequest(BaseModel):
    """Request payload for exporting a batch audit into JSON, Markdown, or HTML."""

    audit: BatchAuditResult
    format: str = Field(default="html", pattern="^(json|markdown|html)$")
