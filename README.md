# HashGuard — Password-Hash Strength Assessment & Cryptographic Audit Workbench

**HashGuard** is a defensive cybersecurity application designed to evaluate password-hash implementations, audit credential databases for weak cryptographic primitives, verify compliance against **OWASP Password Storage Cheat Sheet** and **NIST SP 800-63B** guidelines, and model hardware brute-force resistance across CPU and GPU rigs.

## Key Capabilities

1. **Multi-Format Hash Identification & Parameter Auditing**
   - Parses PHC strings (`$argon2id$`, `$argon2i$`, `$argon2d$`, `$scrypt$`, `$pbkdf2-*$`), modular bcrypt (`$2a$/$2b$/$2y$`), Django/Werkzeug KDFs, Unix crypt (`$6$`, `$5$`, `$1$`, `$apr1$`), RFC 2307 LDAP (`{SSHA}`, `{SHA}`, `{MD5}`), MySQL (`*40-hex`, `16-hex`), and raw hex digests (`MD5/NTLM`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`).
   - Extracts salt presence, salt bit-length, digest width, and work factors (`m`, `t`, `p`, `cost`, `N`, `r`, `iterations`, `rounds`).
   - Maps weaknesses to **CWE** identifiers (`CWE-328`, `CWE-759`, `CWE-760`, `CWE-916`) with actionable migration steps.

2. **Batch Credential Store Auditor & Collision Detection**
   - Audits multi-line lists, `username:hash` / `/etc/shadow`-style records, and CSV uploads (`.txt` / `.csv`).
   - Detects **identical hash reuse** across accounts and **static/reused salts** (`CWE-760`).
   - Computes an aggregate **Security Posture Score (0–100, Grade A–F)**, algorithm distribution, and severity breakdown.
   - Exports self-contained **HTML**, **Markdown**, and **JSON** audit reports.

3. **Defensive Hardware Crack-Resistance Modeling**
   - Estimates full-keyspace exhaustion times (`8-char lowercase`, `8-char mixed ASCII`, `12-char mixed ASCII`) across an 8-core CPU, a single RTX 4090 GPU, and an 8× RTX 4090 rig scaled by extracted KDF cost parameters.

4. **Live Password Strength Test, Hardening Tips & Reviews**
   - Instant client-side + in-memory server evaluation (never logged or persisted) for pool entropy, Shannon entropy, pattern-adjusted effective entropy, and NIST SP 800-63B minimum length.
   - Displays crack-time comparison across `MD5 / NTLM`, `SHA-256`, `PBKDF2-SHA256`, `bcrypt`, and `Argon2id`, a conversational security review, and an actionable checklist to harden weak passwords.
   - Executes real-time side-by-side hashing (`MD5`, `SHA-256`, `PBKDF2-HMAC-SHA256`, `scrypt`, `bcrypt`, `Argon2id`) in the KDF Lab and supports user/evaluator reviews via `/api/reviews`.

## Project Structure

```text
password-hash-strength-assessment/
├── app/
│   ├── __init__.py
│   ├── main.py                  # FastAPI REST API & static UI host
│   ├── models.py                # Pydantic v2 schemas & enums
│   ├── core/
│   │   ├── standards.py         # OWASP/NIST baselines, CWE taxonomy, hardware specs
│   │   ├── hash_identifier.py   # Deterministic hash parser & parameter extractor
│   │   ├── auditor.py           # Single/batch strength scoring & crack-time model
│   │   ├── password_lab.py      # Entropy analyzer, crack comparison & live KDF timing lab
│   │   ├── reporter.py          # JSON, Markdown, and HTML report exporters
│   │   ├── reviews.py           # Local JSON persistence for evaluator reviews
│   │   └── samples.py           # Synthetic, safe preset audit datasets
│   └── static/
│       ├── index.html           # Clean five-tab UI (Password Test, Hash Auditor, Batch, KDF Lab, Reviews)
│       ├── styles.css           # Modern light-theme CSS with dynamic strength meters
│       └── app.js               # Frontend controller & charts
├── docs/
│   ├── ARCHITECTURE.md          # System architecture & scoring methodology
│   └── HCLTECH_PROJECT_REPORT.md# Formal HCLTech submission report
├── samples/
│   └── sample_audit_hashes.txt  # Sample upload dataset for batch auditing
├── tests/
│   ├── test_hash_identifier.py
│   ├── test_auditor.py
│   ├── test_password_lab.py
│   └── test_reporter_and_api.py
├── pytest.ini
└── requirements.txt
```

## Quick Start (Windows PowerShell)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run automated test suite
pytest

# 4. Start the FastAPI web dashboard & REST API
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Once running, open:
- **Web Dashboard:** `http://127.0.0.1:8000/`
- **Interactive API Docs (Swagger):** `http://127.0.0.1:8000/docs`

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Service liveness check |
| `GET` | `/api/standards` | Supported algorithms, OWASP baselines, CWE mappings |
| `GET` | `/api/samples` | Built-in synthetic audit datasets and sample hash chips |
| `POST` | `/api/audit/hash` | Audit a single hash string |
| `POST` | `/api/audit/batch` | Audit multi-line / `user:hash` / CSV text |
| `POST` | `/api/audit/batch/upload` | Upload `.txt` / `.csv` hash export (up to 2 MiB) |
| `POST` | `/api/password/assess` | Evaluate password entropy, crack times, review & hardening tips |
| `POST` | `/api/lab/benchmark` | Run live KDF generation & latency comparison |
| `GET` | `/api/reviews` | Fetch submitted user and evaluator reviews |
| `POST` | `/api/reviews` | Submit a new 1–5 star review |
| `POST` | `/api/report/export` | Export batch audit to HTML, Markdown, or JSON |

## Ethical & Security Scope

This tool is strictly built for **defensive cryptographic auditing, compliance assessment, and security engineering education**. It does not perform dictionary/brute-force cracking against unauthorized systems and does not store or log user-entered passwords.
