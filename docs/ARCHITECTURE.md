# HashGuard System Architecture & Scoring Methodology

## 1. Layered Architecture

HashGuard separates cryptographic parsing, risk evaluation, defensive modeling, and presentation into isolated modules:

```text
+-------------------------------------------------------------------+
|                  Web Dashboard (HTML / CSS / JS)                  |
|   Single Auditor | Batch Auditor | Password & KDF Lab | Standards |
+---------------------------------+---------------------------------+
                                  | HTTP / JSON (FastAPI)
+---------------------------------v---------------------------------+
|                     FastAPI Service (app/main.py)                 |
|      Validation (Pydantic v2) · Upload Guards · Export Routes     |
+--------+-----------------+-----------------+----------------------+
         |                 |                 |
         v                 v                 v
+----------------+ +---------------+ +------------------------------+
| Hash Identifier| | Audit Engine  | | Password & KDF Lab           |
| hash_identifier| | auditor.py    | | password_lab.py              |
| PHC/Crypt/Hex  | | OWASP/NIST    | | NIST 800-63B + Live Timing   |
+--------+-------+ +-------+-------+ +--------------+---------------+
         |                 |                        |
         +-----------------+------------------------+
                           |
                           v
              +-------------------------+
              | Standards & Benchmarks  |
              | standards.py / reporter |
              +-------------------------+
```

## 2. Hash Identification Pipeline

`identify_hash()` evaluates candidate formats in strict specificity order to eliminate false positives:
1. **PHC Structured Formats**: `$argon2id$`, `$argon2i$`, `$argon2d$`, `$scrypt$`, `$pbkdf2-*$`
2. **Framework Modular Formats**: bcrypt (`$2a$/$2b$/$2y$/$2x$`), Django (`pbkdf2_sha256$...`), Werkzeug (`scrypt:N:r:p$...`, `pbkdf2:sha256:...`)
3. **Legacy Unix Crypt**: `$6$` (SHA-512), `$5$` (SHA-256), `$1$` / `$apr1$` (MD5)
4. **Directory & Database Formats**: RFC 2307 LDAP (`{SSHA}`, `{SHA}`, `{MD5}`), MySQL 4.1+ (`*40-hex`)
5. **Raw Hexadecimal Digests**: Exact length matching (`16`, `32`, `40`, `56`, `64`, `96`, `128` hex chars) with explicit multi-candidate reporting where digests share bit-widths (e.g., 32-hex MD5/NTLM/MD4).

## 3. Compliance & Strength Scoring Model (0–100)

- **90–100 (Grade A):** Memory-hard KDF (`Argon2id`, `scrypt` with `N >= 2^17`) meeting OWASP minimums and carrying a unique >= 128-bit salt.
- **80–89 (Grade B):** Non-memory-hard OWASP/FIPS-compliant slow KDF (`bcrypt` cost >= 10, `PBKDF2-SHA256` >= 600,000, `PBKDF2-SHA512` >= 210,000).
- **65–79 (Grade C):** Sub-optimal Argon2 variant (`Argon2i`/`Argon2d`), scrypt `N=32768`, or hardened legacy crypt needing parameter tuning.
- **45–64 (Grade D):** Insufficient work factor (`CWE-916`) or legacy PRF (`PBKDF2-SHA1`, default `$6$` 5,000 rounds).
- **0–44 (Grade F):** Broken digests (`MD5`, `NTLM`, `SHA-1`, `$1$`, `{SSHA}`, `MySQL`) or unsalted fast digests (`CWE-328`, `CWE-759`).

Batch audits apply an additional cross-entry penalty when identical hashes or reused salts (`CWE-760`) span multiple user records.

## 4. Defensive Hardware Crack-Resistance Estimation

Throughput scales inversely with extracted work parameters against published reference baselines for:
- **8-Core Workstation CPU**
- **Single RTX 4090 GPU**
- **8× RTX 4090 Auditing Rig**

Exhaustion durations are modeled over three keyspaces:
- 8-character lowercase (`26^8`)
- 8-character mixed printable ASCII (`94^8`)
- 12-character mixed printable ASCII (`94^12`)
