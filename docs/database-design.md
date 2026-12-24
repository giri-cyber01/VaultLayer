# VaultLayer Database Design

**Database:** PostgreSQL 14+ (Neon Serverless PostgreSQL Free Tier)
**Migration:** [0001_initial_schema.sql](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/migrations/0001_initial_schema.sql)

> **Design rule:** PostgreSQL stores **metadata, authorization state, wrapped keys, and audit logs only**. Encrypted file contents live exclusively in private Neon Object Storage. No plaintext passwords, recovery codes, RSA private keys, Data Encryption Keys (DEKs), filenames, or file contents are stored in PostgreSQL.

---

## 1. Entity-Relationship Overview

```mermaid
erDiagram
    users ||--o{ files : "owns"
    users ||--o{ file_access : "holds wrapped DEK"
    files ||--o{ file_access : "grants decryption via"
    users ||--o{ access_policies : "has permission"
    files ||--o{ access_policies : "governed by"
    users ||--o{ recovery_codes : "has hashed codes"
    users ||--o{ audit_logs : "acts in (nullable)"
    files ||--o{ audit_logs : "referenced by (nullable)"
```

- **UUID primary keys** use PostgreSQL's built-in `gen_random_uuid()`, so no extra extensions are needed on a fresh Neon database.
- **UTC timestamps** use `TIMESTAMPTZ NOT NULL DEFAULT NOW()`, which PostgreSQL stores internally in UTC.
- **Deletion behavior:**
  - Owned files, grants, policies, and recovery codes cascade-delete (`ON DELETE CASCADE`) when a user or file is removed.
  - `audit_logs` foreign keys use `ON DELETE SET NULL` so tamper-evident audit history survives account or file deletion.

---

## 2. Table Purposes

### `users`
Stores each independent account, public cryptographic identity, encrypted private-key envelopes, and quota counters.

| Sensitive / Key Column | Purpose & Format |
|---|---|
| `password_hash` | Salted slow password hash (e.g., `scrypt` or memory-tuned `Argon2id`). Never plaintext. |
| `rsa_public_key` | PEM-encoded `RSA-2048` public key (SPKI format) used to wrap file DEKs via `RSA-OAEP`. |
| `encrypted_private_key` | Versioned binary envelope (`1-byte version \|\| 12-byte GCM nonce \|\| AES-256-GCM ciphertext \|\| 16-byte tag`) encrypting the user's RSA private key under a **password-derived KEK**. |
| `private_key_salt` | Unique CSPRNG salt (`>= 16 bytes`) for the password-derived KEK (separate from `password_hash`'s salt). |
| `recovery_wrapped_private_key` | Independent binary envelope (same format) encrypting the same RSA private key under a **recovery-derived KEK**. |
| `recovery_salt` | Unique CSPRNG salt (`>= 16 bytes`) for the recovery-derived KEK. |
| `storage_used_bytes` / `storage_quota_bytes` | `BIGINT` counters defaulting to `0` used and `25 MiB` (`26,214,400` bytes) quota. |

### `files`
Stores encrypted metadata describing each object stored in Neon Object Storage.

- **`encrypted_filename` & `encrypted_filename_nonce`** — Filename encrypted with `AES-256-GCM` and a unique 12-byte (96-bit) nonce so filenames are unreadable in the database.
- **File blob encryption nonce** — Each encrypted blob uploaded to Neon Object Storage embeds its own self-describing header (`version || 12-byte GCM nonce || ciphertext || 16-byte tag`), keeping `files` concise while guaranteeing per-file nonces.
- **`mime_type` privacy consideration** — Raw MIME types (e.g., medical imaging or document types) leak metadata even when filenames are encrypted. The column defaults to `'application/octet-stream'`; application code should either store this opaque generic value or store an encrypted Base64 envelope, and always serve downloads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
- **`object_key`** — Unique, non-guessable UUID path in private Neon Object Storage (e.g., `blobs/<owner_uuid>/<file_uuid>.bin`).
- **`file_hash`** — 64-character lowercase SHA-256 hex digest of the stored ciphertext blob for tamper/corruption verification without decrypting.
- **`original_size_bytes` / `encrypted_size_bytes`** — Enforces the approved `5 MiB` (`5,242,880` bytes) plaintext limit and requires `encrypted_size_bytes >= original_size_bytes`.

### `file_access` (Cryptographic Key Grants)
Stores each recipient's copy of a file's 256-bit DEK wrapped with that user's `RSA-2048` public key using `RSA-OAEP (SHA-256, MGF1-SHA-256)`.

- **Owners get a row too:** Both the file owner and shared recipients have rows in `file_access`, keeping key unwrapping and rotation uniform.
- **Lifecycle:** `status` is `'active'`, `'revoked'`, or `'expired'`, with `revoked_at` required when (and only when) `status = 'revoked'`.
- **Key versioning:** `key_version` supports future DEK rotation / re-encryption workflows.

### `access_policies` (Authorization Rules)
Separates *permission checks* from *cryptographic key material*:

| Permission | Meaning |
|---|---|
| `owner` | Full control over the file and its sharing policies. |
| `read` | View encrypted metadata / read access within the app. |
| `download` | Retrieve and decrypt file contents. |
| `share` | Grant access policies and wrapped DEKs to other users. |
| `delete` | Delete the file (and its blob) and reclaim quota. |

A lightweight `BEFORE UPDATE` trigger (`trg_access_policies_updated_at`) keeps `updated_at` current automatically.

### `audit_logs` (Tamper-Evident Security Log)
Records security-relevant actions (`auth.login`, `file.upload`, `file.download`, `file.delete`, `share.grant`, `share.revoke`, `recovery.use`, etc.) with `result` in `('success', 'failure', 'denied')`. The application is designed to append new rows rather than modify existing ones; SHA-256 hash chaining provides tamper evidence (see [Section 6](#6-how-audit-logs-are-linked-hash-chain) for scope and limitations).

### `recovery_codes`
Stores encoded salted slow password-hash representations of each user's single-use, high-entropy recovery credential (`recovery_code_hash`). Each encoded hash must include its algorithm, parameters, and salt. In VaultLayer v1, a partial unique index enforces at most one active (`used_at IS NULL`) recovery credential per user, while previously used records remain retained for historical tracking. `used_at` is populated atomically on redemption to prevent replay.

---

## 3. Important Constraints & Indexes

- **Case-insensitive uniqueness:** Partial/expression unique indexes `uq_users_username_lower` and `uq_users_email_lower` prevent duplicates differing only by letter case.
- **No duplicate active shares:** Partial unique index `uq_file_access_active_grant` on `(file_id, user_id) WHERE status = 'active'` guarantees at most one active wrapped DEK per user per file while preserving revoked/expired history.
- **No duplicate active policies:** Partial unique index `uq_access_policies_active` on `(file_id, user_id, permission) WHERE status = 'active'` prevents duplicate identical permissions.
- **Quota & non-negativity invariants:**
  - `storage_used_bytes >= 0`
  - `storage_quota_bytes > 0`
  - `storage_used_bytes <= storage_quota_bytes`
  - Combined with atomic conditional `UPDATE` statements at upload time, this prevents quota overruns under concurrent requests.
- **Binary & format validation:** Minimum byte lengths on encrypted envelopes and salts (`>= 29` bytes for version + nonce + GCM tag, `>= 16` bytes for salts, exact `12` bytes for filename GCM nonce), lowercase 64-char hex regex on `file_hash`, `previous_hash`, and `entry_hash`.
- **One active recovery credential per user (v1):** Partial unique index `uq_recovery_codes_one_unused_per_user` on `(user_id) WHERE used_at IS NULL` guarantees a user cannot hold multiple unused recovery credentials at the same time while keeping previously used rows for historical tracking.
- **Linear audit hash chain:** `uq_audit_logs_previous_hash` (unique when `NOT NULL`) helps prevent accidental chain forks, and `uq_audit_logs_single_genesis` guarantees at most one genesis (`previous_hash IS NULL`) row.
- **Fast lookup indexes:** Owner file listing (`owner_id, created_at DESC`), active grants/policies per user, and audit log filtering by timestamp, actor, and file.

---

## 4. How File-Sharing Records Work

1. **Upload (owner):**
   - Insert metadata row in `files`.
   - Wrap the file's random 256-bit DEK with the owner's `rsa_public_key` (`RSA-OAEP`) and insert an `'active'` row in `file_access`.
   - Insert an `'active'` `'owner'` row in `access_policies`.
   - Atomically increment `users.storage_used_bytes` inside the same database transaction.
2. **Share with another user (recipient):**
   - Verify the sharer has `'owner'` or `'share'` permission in `access_policies`.
   - Unwrap the DEK in memory with the sharer's RSA private key, then re-wrap that same DEK with the recipient's `rsa_public_key`.
   - Insert `'active'` rows into `file_access` (recipient's wrapped DEK) and `access_policies` (specific least-privilege permission(s), e.g., `'download'`).
   - *No duplicate ciphertext blob is uploaded to Neon Object Storage.*
3. **Revoke access:**
   - Mark the recipient's `access_policies` and `file_access` rows `'revoked'` and set `revoked_at = NOW()`.
   - Server-side authorization immediately blocks future requests.
   - **Cryptographic note:** Because a previously authorized recipient could have cached the DEK or plaintext earlier, true post-revocation cryptographic separation requires rotating the file to a new DEK (`key_version + 1`), re-encrypting the blob, and issuing wrapped DEKs only to remaining authorized users.

---

## 5. How Recovery Information Is Stored

VaultLayer v1 supports **one active, single-use, high-entropy recovery credential per user**, enforced in PostgreSQL by `uq_recovery_codes_one_unused_per_user` (`UNIQUE (user_id) WHERE used_at IS NULL`).

Two independent envelopes in `users` protect the same `RSA-2048` private key:

1. **Normal login path:** `password` + `users.private_key_salt` → KDF → password-derived KEK → decrypts `users.encrypted_private_key`.
2. **Recovery path:** `recovery credential` + `users.recovery_salt` → KDF → recovery-derived KEK → decrypts `users.recovery_wrapped_private_key`.

- **No plaintext recovery credentials:** Neither passwords, plaintext recovery credentials, nor plaintext RSA private keys are ever stored in PostgreSQL.
- **Verification hash format:** Only a salted, slow password-hash representation of the recovery credential is stored in `recovery_codes.recovery_code_hash`. The encoded hash string must contain its algorithm identifier, KDF/hashing parameters, and salt so verification stays self-describing across parameter upgrades.
- **Post-recovery invalidation and rotation:** After successful recovery, the previous recovery credential is invalidated by setting `used_at = NOW()` atomically (retaining the row for historical tracking). A **new** high-entropy recovery credential, fresh `recovery_salt`, new `recovery_wrapped_private_key` envelope, and new `recovery_codes` row must then be generated, along with re-encrypting `encrypted_private_key` under the user's new password and a fresh `private_key_salt`.

---

## 6. How Audit Logs Are Linked (Hash Chain)

The application is designed to append new rows to `audit_logs` rather than update or delete historical rows. Each row links to its predecessor using SHA-256 hash chaining:

1. **Genesis row:** The first entry has `previous_hash = NULL`.
2. **Subsequent rows:** Each new entry sets `previous_hash` to the immediately preceding entry's `entry_hash`.
3. **Digest calculation (in application code, inside a serialized transaction/lock):**
   `entry_hash = SHA-256(canonical_json({previous_hash, actor_user_id, file_id, action, result, timestamp}))`
4. **Tamper evidence:** Modifying a row's fields, deleting an interior row, or reordering rows breaks the `entry_hash` or `previous_hash` link during verification. Database constraints (`uq_audit_logs_previous_hash` and `uq_audit_logs_single_genesis`) help prevent accidental chain forks and duplicate genesis entries.
5. **Security limitation (honest boundary):** This schema does **not** make database tampering impossible. A sufficiently privileged database administrator (or anyone with full write access to PostgreSQL) can still delete, alter, or rewrite the entire chain from the genesis row forward so that all hashes remain internally consistent. Stronger tamper protection requires externally stored signed checkpoints or independently protected (e.g., write-once external) audit records.
6. **Free-tier retention note (Neon 1 GB limit):** Audit logs grow over time. When pruning very old entries to stay well under Neon's 1 GB storage cap, record the pruned cutoff's `entry_hash` as an external checkpoint so verification remains valid for retained entries.
