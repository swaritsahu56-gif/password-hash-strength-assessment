# Project Report: Password-Hash Strength Assessment & Cryptographic Audit Workbench (HashGuard)

**Submitted to:** HCLTech (Cybersecurity Track)  
**Project Name:** HashGuard — Password-Hash Strength Assessment Platform  
**Technology Stack:** Python 3.12, FastAPI, Pydantic v2, Uvicorn, `argon2-cffi`, `bcrypt`, HTML5/CSS3/Vanilla JS, Pytest  

---

## 1. Abstract

Weak credential storage remains a leading root cause of large-scale account compromise after database breaches. Legacy applications frequently store password verifiers using fast, general-purpose cryptographic digests (such as MD5, NTLM, or unsalted SHA-1/SHA-256), fixed-iteration Unix crypt schemes, or under-provisioned Key Derivation Functions (KDFs) with predictable or reused salts.

**HashGuard** is a full-stack, defensive cybersecurity auditing workbench built to identify password hash formats, parse embedded cryptographic parameters, validate configurations against the **OWASP Password Storage Cheat Sheet** and **NIST SP 800-63B**, model brute-force resistance across modern CPU and GPU hardware, detect cross-account hash and salt reuse, and generate actionable migration reports.

---

## 2. Problem Statement & Threat Model

### 2.1 Security Challenge
1. **Fast Hash Vulnerability (`CWE-328`, `CWE-916`):** General-purpose digests (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`) are optimized for throughput rather than memory-bandwidth or sequential work cost. Modern consumer GPUs evaluate tens of billions of fast hashes per second.
2. **Missing or Reused Salts (`CWE-759`, `CWE-760`):** Unsalted or statically salted password stores allow attackers to crack identical passwords simultaneously and leverage precomputed lookup tables.
3. **Configuration Drift:** Even when modern KDFs (`Argon2`, `scrypt`, `bcrypt`, `PBKDF2`) are adopted, developers frequently deploy unsafe defaults (e.g., `bcrypt` cost < 10, `PBKDF2-SHA256` with 10,000 iterations instead of 600,000, or `Argon2i`/`Argon2d` instead of `Argon2id`).

### 2.2 Defensive Scope
HashGuard performs **passive structural auditing, compliance verification, and defensive resistance modeling**. It does not perform unauthorized credential cracking or store user passwords.

---

## 3. System Architecture

HashGuard follows a modular, layered design under `app/`:

- **`app/core/standards.py`**: Stores OWASP Password Storage Cheat Sheet parameter baselines, NIST SP 800-63B length/salt requirements, CWE mappings (`CWE-328`, `CWE-521`, `CWE-759`, `CWE-760`, `CWE-916`), and reference hardware speed profiles.
- **`app/core/hash_identifier.py`**: Deterministic parser supporting PHC strings (`$argon2id$`, `$argon2i$`, `$argon2d$`, `$scrypt$`, `$pbkdf2-*$`), modular `bcrypt` (`$2a$/$2b$/$2y$/$2x$`), Django and Werkzeug formats, Unix crypt (`$6$`, `$5$`, `$1$`, `$apr1$`), RFC 2307 LDAP (`{SSHA}`, `{SHA}`, `{MD5}`), MySQL (`*40-hex`, `16-hex`), and raw hex digests (`32/40/56/64/96/128` hex).
- **`app/core/auditor.py`**: Evaluates individual hashes (`audit_single_hash`) and multi-record exports (`audit_batch`) for work-factor adequacy, salt entropy, cross-account duplicate hashes, salt reuse, and modeled exhaustion times across three hardware tiers:
  - 8-Core Workstation CPU
  - Single RTX 4090 GPU
  - 8× RTX 4090 Auditing Rig
- **`app/core/password_lab.py`**: Evaluates sample test passwords in memory for pool entropy, Shannon entropy, pattern-adjusted entropy (dictionary roots, leetspeak, sequences, keyboard walks, repeats, year patterns), and benchmarks real-time hash generation latency across `MD5`, `SHA-256`, `PBKDF2-HMAC-SHA256`, `scrypt`, `bcrypt`, and `Argon2id`.
- **`app/core/reporter.py`**: Exports batch assessment results into standalone printable **HTML**, **Markdown**, and **JSON** audit reports with strict HTML escaping.
- **`app/core/reviews.py`**: Stores evaluator/user star ratings and review comments locally without persisting any tested passwords.
- **`app/main.py` & `app/static/`**: FastAPI REST service (with OpenAPI `/docs`) and five-tab interactive dashboard (`Password Test`, `Hash Auditor`, `Batch Audit`, `KDF Lab`, `Reviews`).

---

## 4. Assessment & Scoring Methodology

Each audited hash receives a `0–100` strength score and letter grade (`A–F`):

| Score / Grade | Cryptographic Posture | Representative Examples |
| --- | --- | --- |
| **90–100 (A)** | Memory-hard KDF meeting OWASP minimums with unique >=128-bit salt | `Argon2id` (`m=65536, t=3, p=1`), `scrypt` (`N=131072, r=8, p=1`) |
| **80–89 (B)** | OWASP/FIPS-compliant slow KDF (non-memory-hard) | `bcrypt` (`cost >= 10`), `PBKDF2-SHA256` (`>= 600,000` iters) |
| **65–79 (C)** | Sub-optimal variant or work factor requiring hardening | `Argon2i`/`Argon2d`, `scrypt` (`N=32768`) |
| **45–64 (D)** | Insufficient computational effort (`CWE-916`) or legacy PRF | `PBKDF2-SHA1`, `$6$` default 5,000 rounds, `bcrypt` cost 8 |
| **0–44 (F)** | Broken digest or unsalted fast hash (`CWE-328`, `CWE-759`) | `MD5`, `NTLM`, `SHA-1`, `SHA-256` (raw), `$1$`, `{SSHA}`, `MySQL` |

Batch audits apply penalties when cross-entry **duplicate hashes** or **reused salts (`CWE-760`)** are detected across accounts.

---

## 5. Verification & Test Results

### 5.1 Automated Test Suite (`pytest`)
All unit and API integration tests across `tests/test_hash_identifier.py`, `tests/test_auditor.py`, `tests/test_password_lab.py`, and `tests/test_reporter_and_api.py` passed:

- **Command:** `pytest --tb=short`
- **Observed Result:** `24 passed, 1 warning in 1.75s` (100% pass rate; 1 deprecation notice from Starlette regarding `httpx2`).

### 5.2 Live HTTP & End-to-End Preset Verification
Live verification against `uvicorn app.main:app` confirmed:
- `GET /api/health` -> `200 OK` (`status: ok`)
- `GET /`, `/static/app.js`, `/static/styles.css` -> `200 OK`
- `GET /api/samples` -> `3` built-in synthetic audit presets
- `POST /api/audit/batch` on **Legacy E-Commerce Auth Audit** -> **Posture Score `10/100` (Grade `F`)**
- `POST /api/audit/batch` on **Hardened FinTech Baseline** -> **Posture Score `93/100` (Grade `A`)**

---

## 6. Remediation Strategy for Legacy Systems

For organizations migrating legacy password databases to OWASP-compliant **Argon2id**:
1. **Immediate At-Rest Wrapping:** Re-encrypt or hash legacy digests inside `Argon2id(legacy_hash)` without waiting for user logins.
2. **Transparent Upgrade on Login:** Upon successful verification against a legacy verifier, immediately re-hash the submitted plaintext password with `Argon2id` (`m >= 19456 KiB, t >= 2` or `m=65536, t=3, p=1`) and replace the stored record.
3. **Salt & Reuse Hygiene:** Generate unique >=128-bit CSPRNG salts per account and block compromised/common passwords at registration and reset time per NIST SP 800-63B.

---

## 7. Conclusion

HashGuard provides security engineers, auditors, and development teams with a unified, repeatable platform to inspect credential storage posture, quantify hardware crack resistance, benchmark modern KDF performance, and export executive compliance reports aligned with OWASP and NIST standards.
