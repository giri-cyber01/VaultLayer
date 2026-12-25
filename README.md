# VaultLayer: A Dual-Layer Access Control Framework for Secure Cloud Data Storage and Sharing

**Your Data. Your Keys. Your Control.**

> **Deployment Status:** Initial public deployment is pending. VaultLayer is an active open-source cybersecurity project and is **not production-ready**.

VaultLayer is a multi-user cloud file-storage and sharing application built with Python, Flask, PostgreSQL (Neon), S3-compatible private object storage, and hybrid encryption (`AES-256-GCM` + `RSA-2048 OAEP-SHA256`). It combines **server-side authorization policies** (`access_policies`) with **per-user cryptographic key grants** (`file_access`) so every file operation is gated by both access-control rules and cryptographic possession of a wrapped Data Encryption Key (DEK).

---

## Table of Contents

- [Overview & Objectives](#overview--objectives)
- [Implemented Features](#implemented-features)
- [Technology Stack](#technology-stack)
- [Project Architecture](#project-architecture)
- [Security & Cryptographic Design](#security--cryptographic-design)
- [Local Windows Setup](#local-windows-setup)
- [Environment Variables](#environment-variables)
- [Database Migration](#database-migration)
- [Running the Application & Tests](#running-the-application--tests)
- [Current Limitations](#current-limitations)
- [Documentation](#documentation)
- [License](#license)

---

## Overview & Objectives

VaultLayer explores a practical, zero-cost architecture for multi-user encrypted cloud storage:

1. Isolate independent user accounts and enforce server-side authorization on every file action.
2. Store opaque encrypted file blobs separately from PostgreSQL metadata.
3. Encrypt filenames as well as file contents so plaintext names are not stored in the database or object keys.
4. Enforce dual-layer access control requiring both an active `file_access` wrapped DEK grant and an active `access_policies` permission (`owner` or `download`).
5. Support owner-controlled file sharing by unwrapping and re-wrapping a file's DEK for another active user without duplicating or re-encrypting the stored blob.
6. Operate on free-tier tools and hosting (Python/Flask, Neon PostgreSQL, Render, GitHub) without paid third-party dependencies.

---

## Implemented Features

- **User registration & authentication** (`GET/POST /register`, `GET/POST /login`, `POST /logout`, `GET /dashboard`):
  - Password hashing with `hashlib.scrypt` (`n=2^14`, `r=8`, `p=1`, `dklen=32`, unique 16-byte CSPRNG salt, constant-time `hmac.compare_digest` verification).
  - Atomic registration inserting the user row and hashed single-use recovery credential (`recovery_codes`) in one PostgreSQL transaction.
  - One-time recovery credential displayed once on the direct registration response with `Cache-Control: no-store`.
  - Minimal Flask sessions holding identity fields only (`user_id`, `username`, `email`, `account_status`) — never passwords or decrypted private keys.
- **Password-protected RSA private keys:**
  - Fixed `RSA-2048` key pairs (public exponent `65537`).
  - Private keys encrypted in memory with a password-derived `scrypt` KEK and `AES-256-GCM` (`format_version || 16B salt || 12B nonce || ciphertext + 16B tag`).
  - Independent recovery-wrapped private-key envelope stored alongside the account.
  - Private-key/public-key correspondence verified during authentication.
- **AES-256-GCM file & filename encryption:**
  - Fresh 32-byte CSPRNG DEK per file with a 12-byte nonce and 128-bit GCM authentication tag (`0` bytes to `5 MiB` plaintext).
  - Filenames encrypted with the same DEK using a separate fresh 12-byte nonce and fixed domain-separation AAD (`VaultLayer:filename:v1`, validated `1..255` UTF-8 bytes, rejecting path separators and control characters).
  - Versioned binary blob format: `0x01 || 12B nonce || ciphertext + 16B tag`, plus SHA-256 hex digest checked in constant time before decryption.
- **RSA-OAEP key wrapping:**
  - Wraps/unwraps each file's 32-byte DEK using `RSA-2048`, `OAEP` with `SHA-256`, `MGF1-SHA-256`, and `label=None` (`256`-byte wrapped DEK stored per user in `file_access`).
- **Encrypted file upload (`POST /files/upload`):**
  - Enforces the `5 MiB` plaintext limit (`5 MiB + 64 KiB` multipart request limit), default `25 MiB` per-user quota, and `4 GiB` global soft cap serialized with a PostgreSQL transaction-level advisory lock (`pg_advisory_xact_lock`).
  - Ignores browser-provided MIME types and stores opaque `application/octet-stream` blobs via a persistent S3-compatible adapter (`boto3`).
  - Performs best-effort compensating blob deletion if database persistence fails.
- **Encrypted file download (`POST /files/<file_id>/download`):**
  - Accessible-file listing on `/dashboard` shows encrypted-filename notice, file ID, access role, sizes, and UTC upload time.
  - Requires per-download password confirmation to unlock the user's RSA private key in memory (never stored in the session).
  - Verifies blob size and SHA-256 digest before decrypting; serves attachments with `application/octet-stream`, `Cache-Control: no-store`, `Pragma: no-cache`, `Expires: 0`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `X-Download-Options: noopen`.
  - Uses bounded `get_object` reads and closes response streams cleanly.
- **Owner-controlled encrypted file sharing (`POST /files/<file_id>/share`):**
  - Restricted strictly to active file owners (`files.owner_id` plus active `file_access` and `'owner'` `access_policies` rows); recipients cannot re-share.
  - Locked ownership re-verification (`FOR SHARE OF f, fa, ap`) and atomic insertion of the recipient's `file_access` wrapped DEK and `'download'` policy, propagating the owner's existing `key_version`.
  - Rejects self-sharing, unknown/inactive recipients, duplicate active shares (`409`), and invalid owner passwords (`401`); returns identical generic `404` responses for missing files and unauthorized attempts.
- **Role / access-policy enforcement:**
  - Parameterized SQL with explicit column lists (no `SELECT *`) across all repositories.
  - Both listing and download require matching active rows in both `file_access` (`status = 'active' AND revoked_at IS NULL`) and `access_policies` (`permission IN ('owner', 'download')`).
- **Production security configuration:**
  - `ProductionConfig.validate()` enforces `SECRET_KEY` presence, `>= 32` characters, character diversity, placeholder rejection, and required `DATABASE_URL`.
  - `DEBUG = False`, `SESSION_COOKIE_SECURE = True`, `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, global `Flask-WTF` CSRF protection, and configurable `Flask-Limiter` rate limits across register, login, upload, download, and share endpoints.
  - Production-only `ProxyFix(x_for=1, x_proto=1, x_host=1)` and HTTPS-only `Strict-Transport-Security: max-age=31536000`.
  - Baseline headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`) and sanitized error responses (`GET /health` returns only `{"status": "ok", "service": "VaultLayer"}`).

---

## Technology Stack

| Layer | Technology |
| --- | --- |
| Language & Runtime | Python (`3.12` configured via `.python-version` for Render) |
| Web Framework | `Flask==3.1.3`, `Flask-WTF==1.3.0`, `Flask-Limiter==4.1.1` |
| WSGI Server | `gunicorn==27.0.1` |
| Database | PostgreSQL (Neon Serverless PostgreSQL), `psycopg[binary]==3.3.11` |
| Cryptography | `cryptography==51.0.1`, Python stdlib (`hashlib.scrypt`, `secrets`, `hmac`) |
| Object Storage | S3-compatible private bucket client (`boto3==1.45.8`) |
| Config | `python-dotenv==1.2.4` |
| Frontend | Server-rendered HTML templates (Jinja2) and CSS |
| Testing | Python `unittest` (offline mocks + optional live Neon `SELECT 1` check) |

---

## Project Architecture

```text
VaultLayer/
├── app/
│   ├── __init__.py                 # Application factory, ProxyFix (prod), security headers, routes
│   ├── extensions.py               # Shared Flask-WTF CSRFProtect and Flask-Limiter instances
│   ├── auth/
│   │   ├── authentication.py       # Login verification, scrypt pacing, private-key unlock
│   │   ├── registration.py         # Atomic registration + RSA/recovery envelope creation
│   │   └── routes.py               # /register, /login, /logout, /dashboard
│   ├── crypto/
│   │   ├── passwords.py            # Self-describing scrypt hashing and verification
│   │   ├── keys.py                 # Fixed RSA-2048 key-pair generation
│   │   ├── private_key_protection.py # Password-derived KEK + AES-256-GCM key envelope
│   │   ├── key_wrapping.py         # RSA-2048 OAEP-SHA256 DEK wrap/unwrap
│   │   ├── file_encryption.py      # AES-256-GCM content encryption/decryption
│   │   ├── file_workflow.py        # Hybrid file encrypt/decrypt helpers
│   │   ├── file_packaging.py       # Versioned blob format + SHA-256 digest checks
│   │   ├── filename_encryption.py  # AES-256-GCM filename encryption with domain AAD
│   │   └── secure_file_workflow.py # Single-DEK content + filename + packaging workflow
│   ├── files/
│   │   ├── upload.py               # Encrypted upload orchestration & compensating cleanup
│   │   ├── download.py             # Authz, password check, integrity verify, in-memory decrypt
│   │   ├── sharing.py              # Owner-only DEK unwrap/re-wrap share service
│   │   └── routes.py               # POST /files/upload, /<id>/download, /<id>/share
│   ├── models/
│   │   ├── database.py             # psycopg connection utility with enforced remote TLS
│   │   ├── user_repository.py      # Public non-sensitive user lookups & creation
│   │   ├── authentication_repository.py # Restricted auth lookup (excludes recovery cols)
│   │   ├── recovery_repository.py  # Hashed single-use recovery credential storage
│   │   └── file_repository.py      # Quota-locked uploads, authz queries, atomic sharing
│   ├── storage/
│   │   └── s3_storage.py           # Private S3-compatible boto3 adapter (bounded get_object)
│   ├── static/css/style.css        # Application stylesheet
│   └── templates/                  # Jinja2 HTML templates
├── docs/
│   ├── cryptographic_integration_review.md
│   └── database-design.md
├── migrations/
│   └── 0001_initial_schema.sql     # PostgreSQL schema (6 tables, constraints, indexes, trigger)
├── tests/                          # Unit & integration tests (unittest)
├── .env.example                    # Placeholder environment variable names
├── .python-version                 # Target Render Python version (3.12)
├── config.py                       # Development, Testing, and Production config classes
├── requirements.txt                # Pinned direct Python dependencies
├── run.py                          # Local entry point (127.0.0.1:5000)
├── LICENSE                         # MIT License
└── README.md
```

---

## Security & Cryptographic Design

- **Database schema** (`migrations/0001_initial_schema.sql`): `users`, `files`, `file_access`, `access_policies`, `audit_logs`, and `recovery_codes`, with UTC `TIMESTAMPTZ` columns, strict `CHECK` constraints, foreign keys, and partial unique indexes (`uq_file_access_active_grant`, `uq_access_policies_active`, `uq_recovery_codes_one_unused_per_user`).
- **Sensitive data handling:** Passwords, plaintext private keys, raw DEKs, wrapped DEKs, and plaintext files are never logged or returned in JSON/HTML/session data. Dataclass `__repr__` methods redact sensitive fields.
- **Database safety:** Remote PostgreSQL connections enforce `sslmode` (`require`, `verify-ca`, or `verify-full`). Raw `psycopg` and storage errors are suppressed (`from None`) and replaced with safe domain errors.
- **HTTP routes:**
  - `GET /` — Landing page
  - `GET /health` — Minimal JSON health check
  - `GET/POST /register` — Registration & one-time recovery credential display
  - `GET/POST /login` — Login
  - `POST /logout` — CSRF-protected session clear
  - `GET /dashboard` — Authenticated profile, upload form, accessible files, download & share controls
  - `POST /files/upload` — Authenticated encrypted upload
  - `POST /files/<file_id>/download` — Authenticated, password-confirmed encrypted download
  - `POST /files/<file_id>/share` — Authenticated, owner-password-confirmed file sharing

---

## Local Windows Setup

1. **Clone the repository and enter the project directory:**
   ```powershell
   git clone <repository-url>
   Set-Location VaultLayer
   ```
2. **Create and activate a Python virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
3. **Install pinned dependencies:**
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
4. **Create a local environment file from the example:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Fill in your local values inside `.env` (or `.env.local` if using the Neon CLI). Never commit `.env` or `.env.local`.

Outside production, `config.py` loads `.env.local` first and then `.env` with `override=False`, so real process environment variables always take precedence. In production (`FLASK_ENV=production`), local `.env` files are ignored.

---

## Environment Variables

Configure these variable **names** locally (`.env` / `.env.local`) or in your hosting provider's environment settings. Do not commit real values.

### Core & Database

| Variable | Purpose | Required in Production |
| --- | --- | --- |
| `FLASK_ENV` | `development`, `testing`, or `production` | Yes (`production`) |
| `SECRET_KEY` | Strong random Flask signing secret (`>= 32` characters, high diversity) | Yes |
| `DATABASE_URL` | PostgreSQL connection string (TLS enforced for remote hosts) | Yes |
| `DB_CONNECT_TIMEOUT` | PostgreSQL connect timeout in seconds (default `10`) | No |

### S3-Compatible Private Object Storage

| Variable | Purpose | Required for Upload / Download |
| --- | --- | --- |
| `S3_ENDPOINT_URL` | HTTPS S3-compatible endpoint URL | Yes |
| `S3_BUCKET_NAME` | Private bucket name | Yes |
| `S3_REGION` | Region identifier (defaults to `auto`) | No |
| `S3_ACCESS_KEY_ID` | Storage access key ID | Yes |
| `S3_SECRET_ACCESS_KEY` | Storage secret access key | Yes |

### Quotas, Sessions & Rate Limits (Optional)

| Variable | Default |
| --- | --- |
| `MAX_UPLOAD_BYTES` | `5242880` (`5 MiB`; request cap adds `64 KiB` multipart overhead) |
| `USER_QUOTA_BYTES` | `26214400` (`25 MiB`) |
| `GLOBAL_QUOTA_BYTES` | `4294967296` (`4 GiB` soft cap) |
| `SESSION_LIFETIME_MINUTES` | `30` |
| `RATELIMIT_STORAGE_URI` | `memory://` (dev/single-worker only; use shared store for multi-worker) |
| `REGISTER_RATE_LIMIT` | `5 per minute;20 per hour` |
| `LOGIN_RATE_LIMIT` | `10 per minute;60 per hour` |
| `UPLOAD_RATE_LIMIT` | `10 per minute;30 per hour` |
| `DOWNLOAD_RATE_LIMIT` | `10 per minute;30 per hour` |
| `SHARE_RATE_LIMIT` | `10 per minute;30 per hour` |

---

## Database Migration

Apply [migrations/0001_initial_schema.sql](migrations/0001_initial_schema.sql) once to an empty PostgreSQL database inside its transaction boundary:

- Using `psql`:
  ```powershell
  psql "$env:DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0001_initial_schema.sql
  ```
- Or using the Neon SQL Editor / a Python `psycopg` script executing the exact file contents.

There is currently no automatic migration runner on app startup.

---

## Running the Application & Tests

### Local Development Server

```powershell
.\.venv\Scripts\python.exe run.py
```

Serves on `http://127.0.0.1:5000` with `DEBUG = True` when `FLASK_ENV` is `development` (default).

### Production WSGI Command (Linux / Render)

```bash
gunicorn "app:create_app()" --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 60
```

*(Note: `gunicorn` runs on Linux/UNIX hosts and is not executed natively on Windows. Starting with `--workers 1` helps stay within Render Free's 512 MB RAM budget and keeps `memory://` rate-limit counters inside one process.)*

### Test Suite

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

- Runs `249` unit and integration tests covering app factory/hardening, crypto modules, repositories, registration, authentication, upload, download, and sharing.
- S3 object storage is mocked in automated tests.
- `tests/test_database.py` includes a live `SELECT 1` connectivity check against `DATABASE_URL` and requires network access to PostgreSQL.

---

## Current Limitations

- **Neon Object Storage not yet live-tested:** No storage bucket is provisioned yet, and all S3 tests run against mocks. Before live Neon Object Storage integration, `app/storage/s3_storage.py` also needs path-style addressing (`s3={"addressing_style": "path"}`) and alignment with Neon's `AWS_*` injected variable names. Until configured, live uploads/downloads fail closed with HTTP `503`.
- **File deletion is not implemented.**
- **Share revocation and DEK rotation are not implemented.**
- **Audit-log writes are not integrated** into application services/routes yet (the `audit_logs` table schema exists only).
- **Password / private-key recovery UI is not implemented** (single-use recovery credential generation and hashed storage occur during registration only).
- **Not zero-knowledge encryption:** Key derivation, private-key unlocking, DEK wrapping/unwrapping, and AES-GCM encryption/decryption happen in server memory.
- **Python memory-zeroing caveat:** Immutable `bytes`/`str` objects prevent guaranteed erasure of key material or plaintext from heap memory after dropping local references.
- **Rate limiting default:** `RATELIMIT_STORAGE_URI` defaults to `memory://`, which does not share state across multiple workers or restarts.
- **Orphan-object cleanup:** A hard crash between S3 `PUT` and PostgreSQL `COMMIT` would require a future background cleanup sweep.
- **Deployment status:** Initial public deployment to Render is pending, and Linux wheel/Gunicorn runtime compatibility has not yet been verified directly on Render.

---

## Documentation

- [Database Design](docs/database-design.md)
- [Cryptographic Integration Review](docs/cryptographic_integration_review.md)

---

## License

Released under the [MIT License](LICENSE).
