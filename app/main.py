"""FastAPI web application and REST API for HashGuard."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.core.auditor import audit_batch, audit_single_hash
from app.core.password_lab import assess_password_strength, run_kdf_benchmark
from app.core.reporter import render_html_report, render_json_report, render_markdown_report
from app.core.reviews import add_review, list_reviews
from app.core.samples import SAMPLE_PRESETS, SINGLE_HASH_CHIPS
from app.core.standards import ALGORITHM_SPECS, CWE_REFERENCES, OWASP_BASELINES
from app.models import (
    BatchAuditRequest,
    BatchAuditResult,
    HashBenchmarkRequest,
    HashBenchmarkResponse,
    PasswordAssessRequest,
    PasswordAssessResult,
    ReportExportRequest,
    ReviewCreateRequest,
    ReviewItem,
    ReviewsSummaryResponse,
    SingleHashAuditRequest,
    SingleHashAuditResult,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB guard

app = FastAPI(
    title="HashGuard — Password-Hash Strength Assessment API",
    description=(
        "Defensive cybersecurity auditing platform for cryptographic hash identification, "
        "OWASP/NIST SP 800-63B compliance verification, hardware crack-resistance modeling, "
        "and KDF latency benchmarking."
    ),
    version=__version__,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    """Serve the interactive cybersecurity web dashboard."""
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard assets not found.")
    return FileResponse(str(index_path))


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok", "service": "hashguard", "version": __version__}


@app.get("/api/standards")
def get_standards() -> dict[str, object]:
    """Return reference OWASP, NIST SP 800-63B, and CWE baselines."""
    return {
        "algorithms": {k: asdict(v) for k, v in ALGORITHM_SPECS.items()},
        "owasp_baselines": OWASP_BASELINES,
        "cwe_references": CWE_REFERENCES,
    }


@app.get("/api/samples")
def get_samples() -> dict[str, object]:
    """Return synthetic sample hash presets and quick-audit examples."""
    return {
        "presets": list(SAMPLE_PRESETS.values()),
        "single_chips": SINGLE_HASH_CHIPS,
    }


@app.post("/api/audit/hash", response_model=SingleHashAuditResult)
def api_audit_single_hash(payload: SingleHashAuditRequest) -> SingleHashAuditResult:
    """Audit a single password hash string for algorithm strength and compliance."""
    cleaned = payload.hash_value.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="hash_value must not be blank.")
    return audit_single_hash(
        cleaned,
        label=payload.label.strip() if payload.label else None,
        explicit_salt=payload.explicit_salt.strip() if payload.explicit_salt else None,
    )


@app.post("/api/audit/batch", response_model=BatchAuditResult)
def api_audit_batch(payload: BatchAuditRequest) -> BatchAuditResult:
    """Audit a batch of password hashes (one per line, user:hash, or CSV)."""
    result = audit_batch(payload.content, dataset_name=payload.dataset_name.strip() or "Custom Batch Audit")
    if result.total_entries == 0:
        raise HTTPException(status_code=400, detail="No valid hash lines found in input.")
    return result


@app.post("/api/audit/batch/upload", response_model=BatchAuditResult)
async def api_audit_batch_upload(
    file: UploadFile = File(...),
    dataset_name: str = Form(default=""),
) -> BatchAuditResult:
    """Upload a .txt or .csv file containing hashes for batch posture assessment."""
    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 2 MiB limit.")
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="File must be UTF-8 encoded text.") from exc

    resolved_name = dataset_name.strip() or (file.filename or "Uploaded Hash Audit")
    result = audit_batch(text, dataset_name=resolved_name)
    if result.total_entries == 0:
        raise HTTPException(status_code=400, detail="Uploaded file contained no parseable hash lines.")
    return result


@app.post("/api/password/assess", response_model=PasswordAssessResult)
def api_assess_password(payload: PasswordAssessRequest) -> PasswordAssessResult:
    """Assess password entropy and NIST SP 800-63B policy readiness without persistence."""
    return assess_password_strength(payload.password, hash_algorithm=payload.hash_algorithm)


@app.get("/api/reviews", response_model=ReviewsSummaryResponse)
def api_list_reviews() -> ReviewsSummaryResponse:
    """Return user and evaluator reviews for HashGuard."""
    return list_reviews()


@app.post("/api/reviews", response_model=ReviewItem, status_code=201)
def api_create_review(payload: ReviewCreateRequest) -> ReviewItem:
    """Submit a user or evaluator review for HashGuard."""
    return add_review(payload)


@app.post("/api/lab/benchmark", response_model=HashBenchmarkResponse)
def api_benchmark_kdf(payload: HashBenchmarkRequest) -> HashBenchmarkResponse:
    """Run live side-by-side hash generation and latency comparison."""
    return run_kdf_benchmark(payload.sample_password, payload.algorithms)


@app.post("/api/report/export")
def api_export_report(payload: ReportExportRequest) -> Response:
    """Export a BatchAuditResult as JSON, Markdown, or standalone printable HTML."""
    fmt = payload.format.lower()
    safe_slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in payload.audit.dataset_name.lower()).strip("_")
    slug = safe_slug or "hashguard_audit"

    if fmt == "json":
        content = render_json_report(payload.audit)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{slug}_report.json"'},
        )
    if fmt == "markdown":
        content = render_markdown_report(payload.audit)
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{slug}_report.md"'},
        )
    content = render_html_report(payload.audit)
    return Response(
        content=content,
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{slug}_report.html"'},
    )
