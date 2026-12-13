"""Lightweight JSON persistence for evaluator and user reviews of HashGuard."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.models import ReviewCreateRequest, ReviewItem, ReviewsSummaryResponse

_LOCK = threading.Lock()
_DEFAULT_REVIEWS_PATH = Path(__file__).resolve().parents[2] / "data" / "reviews.json"

_SEED_REVIEWS: list[dict[str, object]] = [
    {
        "id": "rev-seed-1",
        "reviewer_name": "Ananya R.",
        "role_or_org": "Cybersecurity Reviewer (Demo)",
        "rating": 5,
        "feature_tested": "Password Strength Test",
        "comment": (
            "Very clean and intuitive interface. Showing crack times side-by-side for MD5 vs Argon2id "
            "immediately explains why proper password hashing matters."
        ),
        "created_at": "2026-12-12 10:30 UTC",
    },
    {
        "id": "rev-seed-2",
        "reviewer_name": "Rohan K.",
        "role_or_org": "AppSec Engineer (Demo)",
        "rating": 5,
        "feature_tested": "Hash & Batch Auditor",
        "comment": (
            "Accurate OWASP & NIST SP 800-63B compliance checks, salt-reuse detection, and instant HTML report export."
        ),
        "created_at": "2026-12-12 14:15 UTC",
    },
]


def _ensure_store(store_path: Path) -> list[dict[str, object]]:
    store_path.parent.mkdir(parents=True, exist_ok=True)
    if not store_path.exists():
        store_path.write_text(json.dumps(_SEED_REVIEWS, indent=2), encoding="utf-8")
        return list(_SEED_REVIEWS)
    try:
        loaded = json.loads(store_path.read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            return loaded
    except (OSError, json.JSONDecodeError):
        pass
    return list(_SEED_REVIEWS)


def list_reviews(store_path: Path = _DEFAULT_REVIEWS_PATH) -> ReviewsSummaryResponse:
    """Return all user reviews along with total count and average star rating."""
    with _LOCK:
        raw_items = _ensure_store(store_path)
    items = [ReviewItem(**entry) for entry in raw_items]
    items.sort(key=lambda r: r.created_at, reverse=True)
    avg = round(sum(r.rating for r in items) / len(items), 1) if items else 0.0
    return ReviewsSummaryResponse(
        total_reviews=len(items),
        average_rating=avg,
        reviews=items,
    )


def add_review(payload: ReviewCreateRequest, store_path: Path = _DEFAULT_REVIEWS_PATH) -> ReviewItem:
    """Persist a new user/evaluator review and return the created record."""
    new_item = ReviewItem(
        id=f"rev-{uuid.uuid4().hex[:8]}",
        reviewer_name=payload.reviewer_name.strip(),
        role_or_org=payload.role_or_org.strip() or "Security Evaluator",
        rating=payload.rating,
        feature_tested=payload.feature_tested.strip() or "Password Strength Test",
        comment=payload.comment.strip(),
        created_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )
    with _LOCK:
        items = _ensure_store(store_path)
        items.insert(0, new_item.model_dump())
        store_path.write_text(json.dumps(items, indent=2), encoding="utf-8")
    return new_item
