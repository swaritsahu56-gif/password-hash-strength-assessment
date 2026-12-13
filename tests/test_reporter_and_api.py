"""Integration tests for FastAPI REST endpoints and audit report exporters."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.auditor import audit_batch
from app.core.reporter import render_html_report, render_json_report, render_markdown_report
from app.core.reviews import add_review, list_reviews
from app.main import app
from app.models import ReviewCreateRequest

client = TestClient(app)


def test_health_standards_and_samples_endpoints() -> None:
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_root = client.get("/")
    assert r_root.status_code == 200
    assert "HashGuard" in r_root.text

    r_std = client.get("/api/standards")
    assert r_std.status_code == 200
    assert "argon2id" in r_std.json()["algorithms"]

    r_samples = client.get("/api/samples")
    assert r_samples.status_code == 200
    assert len(r_samples.json()["presets"]) == 3


def test_single_hash_audit_endpoint() -> None:
    payload = {
        "hash_value": "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        "label": "api_user",
    }
    resp = client.post("/api/audit/hash", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["parsed"]["algorithm_id"] == "bcrypt"
    assert body["owasp_compliant"] is True


def test_batch_audit_upload_and_report_export() -> None:
    sample_file = b"u1:5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\nu2:$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW\n"
    upload_resp = client.post(
        "/api/audit/batch/upload",
        files={"file": ("audit_sample.txt", sample_file, "text/plain")},
        data={"dataset_name": "<script>alert(1)</script> Audit"},
    )
    assert upload_resp.status_code == 200
    audit_data = upload_resp.json()
    assert audit_data["total_entries"] == 2

    for fmt, expected_ct in [
        ("html", "text/html"),
        ("markdown", "text/markdown"),
        ("json", "application/json"),
    ]:
        exp_resp = client.post("/api/report/export", json={"audit": audit_data, "format": fmt})
        assert exp_resp.status_code == 200
        assert expected_ct in exp_resp.headers["content-type"]
        if fmt == "html":
            assert "<script>alert(1)</script>" not in exp_resp.text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in exp_resp.text


def test_password_and_benchmark_endpoints() -> None:
    pw_resp = client.post(
        "/api/password/assess",
        json={"password": "CyberVault!942#Oak", "hash_algorithm": "bcrypt"},
    )
    assert pw_resp.status_code == 200
    body = pw_resp.json()
    assert body["nist_800_63b_length_pass"] is True
    assert body["review_summary"]
    assert len(body["improvement_tips"]) >= 1
    assert len(body["crack_times_by_hash"]) == 5

    bench_resp = client.post(
        "/api/lab/benchmark",
        json={"sample_password": "TestLabPassword#1", "algorithms": ["md5", "bcrypt"]},
    )
    assert bench_resp.status_code == 200
    assert len(bench_resp.json()["benchmarks"]) == 2


def test_reviews_persistence_and_api(tmp_path: Path, monkeypatch) -> None:
    store = tmp_path / "reviews.json"
    initial = list_reviews(store)
    assert initial.total_reviews == 2

    created = add_review(
        ReviewCreateRequest(
            reviewer_name="Test Auditor",
            role_or_org="QA Team",
            rating=4,
            feature_tested="Password Strength Test",
            comment="Clear crack-time breakdown and improvement checklist.",
        ),
        store_path=store,
    )
    assert created.rating == 4
    updated = list_reviews(store)
    assert updated.total_reviews == 3

    monkeypatch.setattr("app.main.list_reviews", lambda: list_reviews(store))
    monkeypatch.setattr("app.main.add_review", lambda payload: add_review(payload, store_path=store))

    get_resp = client.get("/api/reviews")
    assert get_resp.status_code == 200
    assert get_resp.json()["total_reviews"] == 3

    post_resp = client.post(
        "/api/reviews",
        json={
            "reviewer_name": "HCL Reviewer",
            "role_or_org": "Cybersecurity",
            "rating": 5,
            "feature_tested": "Single Hash Auditor",
            "comment": "Clean UI and accurate OWASP scoring.",
        },
    )
    assert post_resp.status_code == 201
    assert post_resp.json()["reviewer_name"] == "HCL Reviewer"


def test_reporter_outputs_contain_core_sections() -> None:
    audit = audit_batch("acct1:5d41402abc4b2a76b9719d911017c592", "Unit Report")
    assert "Unit Report" in render_json_report(audit)
    assert "# HashGuard Password-Hash Strength Assessment Report" in render_markdown_report(audit)
    assert "HashGuard Password-Hash Strength Assessment Report" in render_html_report(audit)
