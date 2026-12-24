# VaultLayer Cryptographic Integration Review (Task 8.10)

**Status:** Review completed against the current codebase (Tasks 8.1–8.9).  
**Important:** VaultLayer is an **in-development server-side hybrid encryption prototype**. It is **not** zero-knowledge end-to-end encrypted and is **not** production-ready.

---

## 1. Modules Reviewed

All 9 modules inside `app/crypto/` were read and audited directly (none were modified in Task 8.10):

1. [passwords.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/passwords.py) — Password hashing & verification (`scrypt`)
2. [keys.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/keys.py) — `RSA-2048` key-pair generation
3. [private_key_protection.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/private_key_protection.py) — Password-derived KEK protection of RSA private-key PEM bytes
4. [key_wrapping.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/key_wrapping.py) — `RSA-OAEP` wrapping/unwrapping of 32-byte DEKs
5. [file_encryption.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/file_encryption.py) — `AES-256-GCM` file-content encryption/decryption and DEK generation
6. [file_workflow.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/file_workflow.py) — Basic hybrid encrypt/decrypt orchestration (`EncryptedFilePackage`)
7. [file_packaging.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/file_packaging.py) — Versioned binary blob framing, parsing, and SHA-256 verification
8. [filename_encryption.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/filename_encryption.py) — `AES-256-GCM` filename encryption/decryption with domain-separation AAD
9. [secure_file_workflow.py](file:///c:/Users/Alpha/OneDrive/Desktop/VaultLayer/app/crypto/secure_file_workflow.py) — Combined artifact preparation (`PreparedSecureFile`)

---

## 2. Verified Algorithms & Parameters

| Purpose | Module | Algorithm & Parameters (Verified in Code) |
|---|---|---|
| Password hashing | `passwords.py` | `hashlib.scrypt`, `n=16384` (`2**14`), `r=8`, `p=1`, `dklen=32`, random `16`-byte salt, ~`16 MiB` RAM/call, `hmac.compare_digest`, self-describing `$scrypt$...` string (max `512` chars) |
| User identity keys | `keys.py` | Fixed `RSA-2048`, exponent `65537` (callers cannot override); PEM `SubjectPublicKeyInfo` public key, PEM `PKCS8` (`NoEncryption()`) private key in memory only |
| Private-key wrapping | `private_key_protection.py` | `hashlib.scrypt` (`n=16384, r=8, p=1, dklen=32`, fresh `16`-byte salt, `maxmem=32 MiB`) + `AES-256-GCM` (fresh `12`-byte nonce, `16`-byte tag, AAD = `version \|\| salt`) |
| DEK wrapping | `key_wrapping.py` | `RSA-2048` only, `RSA-OAEP` (`SHA-256`, `MGF1(SHA-256)`, `label=None`), exact `32`-byte DEK → exact `256`-byte ciphertext |
| File-content encryption | `file_encryption.py` | Fresh `32`-byte DEK (`secrets.token_bytes(32)`), `AES-256-GCM` (fresh `12`-byte nonce, `16`-byte tag, `associated_data=None`), `0 .. 5 MiB` plaintext limit |
| Filename encryption | `filename_encryption.py` | File's `32`-byte DEK, `AES-256-GCM` (separate fresh `12`-byte nonce, `16`-byte tag, AAD = `b"VaultLayer:filename:v1"`), strict UTF-8 `1 .. 255` bytes |
| Blob framing & integrity | `file_packaging.py` | `0x01 (1 byte) \|\| nonce (12 bytes) \|\| ciphertext+tag (16 .. 5 MiB + 16 bytes)` (`29 .. 5,242,909` bytes), SHA-256 lowercase 64-char hex digest compared via `hmac.compare_digest` |

---

## 3. Verified Data Flow (Plaintext → Encrypted Artifact)

```text
User Registration (in memory, future auth layer)
  password ──► passwords.hash_password() ──► $scrypt$... (users.password_hash)
  keys.generate_rsa_keypair() ──► (public_key_pem, private_key_pem)
  private_key_pem + password ──► private_key_protection.encrypt_private_key()
      ──► 0x01 || salt(16) || nonce(12) || AES-GCM(private_key_pem, AAD=0x01||salt)

File Preparation (secure_file_workflow.prepare_secure_file)
  1. Validate plaintext (bytes, <= 5 MiB), filename (str), public_key_pem (bytes)
  2. dek = file_encryption.generate_file_dek()   [generated ONCE, 32 random bytes]
  3. (enc_filename, fname_nonce) = filename_encryption.encrypt_filename(filename, dek)
  4. (ciphertext, file_nonce)    = file_encryption.encrypt_file_data(plaintext, dek)
     [explicit check rejects fname_nonce == file_nonce]
  5. wrapped_dek = key_wrapping.wrap_dek(dek, public_key_pem)   [256 bytes]
  6. artifact = file_packaging.package_encrypted_file(
         EncryptedFilePackage(ciphertext, file_nonce, wrapped_dek), len(plaintext)
     )  [builds version || file_nonce || ciphertext and SHA-256(blob)]
  7. Drop local DEK reference (`del dek`) and return PreparedSecureFile
```

`PreparedSecureFile` maps cleanly onto the approved schema without changing it:
- `blob` → private Neon Object Storage
- `wrapped_dek` → `file_access.wrapped_dek`
- `encrypted_filename`, `encrypted_filename_nonce`, `original_size_bytes`, `encrypted_size_bytes`, `file_hash` → `files.*`

---

## 4. Nonce Usage, Separation & Domain Isolation

- **Verified:**
  - `file_encryption.py` generates a fresh random 12-byte nonce per call via `secrets.token_bytes(12)`.
  - `filename_encryption.py` generates a separate fresh random 12-byte nonce per call via `secrets.token_bytes(12)`.
  - `private_key_protection.py` generates both a fresh 16-byte `scrypt` salt (independent from `passwords.py`) and a fresh 12-byte nonce per call.
  - `secure_file_workflow.py` explicitly verifies `encrypted_filename_nonce != file_nonce` before wrapping and packaging.
  - `filename_encryption.py` binds fixed AAD `b"VaultLayer:filename:v1"`, preventing file-content ciphertext (`associated_data=None`) from being decrypted as a filename (verified in `test_15`).
  - `private_key_protection.py` binds header AAD `version || salt`, preventing tampering with the version byte or salt.
- **Assumption:** Uniqueness of random 96-bit GCM nonces relies on OpenSSL/OS CSPRNG entropy (`secrets.token_bytes`) and keeping encryption counts per single DEK extremely small (one content encryption + one filename encryption per DEK).

---

## 5. Error-Handling & Logging Review

- **Verified:** None of the 9 modules print or log passwords, salts, nonces, DEKs, keys, filenames, or plaintext/ciphertext.
- **Verified:** `RSAKeyPair`, `EncryptedFilePackage`, `PreparedFileArtifact`, and `PreparedSecureFile` override `__repr__` to redact binary/private-key fields.
- **Verified:** `key_wrapping.py`, `file_encryption.py`, `file_workflow.py`, `file_packaging.py`, `filename_encryption.py`, and `secure_file_workflow.py` convert expected failures into module-specific generic exceptions using `from None` (preventing chained tracebacks from leaking backend details).
- **Verified:** `passwords.py` and `private_key_protection.py` enforce input length bounds before calling `scrypt`.
- **Verified:** SHA-256 verification (`verify_file_blob_hash`) uses `hmac.compare_digest` and is explicitly documented as *not* replacing AES-GCM authentication.

---

## 6. Findings & Known Limitations (No Silent Edits Made)

These observations came directly from reading all 9 modules; existing approved modules were **not** modified:

1. **`bytearray` input validation inconsistency (Low):**
   - `private_key_protection.py` accepts `(bytes, bytearray)` and converts via `bytes(...)`, whereas `key_wrapping.py`, `file_encryption.py`, `file_workflow.py`, `file_packaging.py`, `filename_encryption.py`, and `secure_file_workflow.py` strictly reject `bytearray` and require `bytes` only.
2. **Unhandled `OSError`/`MemoryError` on `encrypt_private_key()` (Low):**
   - `private_key_protection.decrypt_private_key()` safely wraps `OSError`/`MemoryError` into `PrivateKeyDecryptionError`, whereas `encrypt_private_key()` lets those exceptions propagate directly (and raises standard `ValueError`/`TypeError` on validation rather than a dedicated error class). Callers in the future registration route should handle them explicitly.
3. **File-content blob lacks AEAD binding to version/owner/file ID (Medium — future enhancement):**
   - `file_encryption.py` calls `AESGCM.encrypt(..., associated_data=None)`. The `0x01` blob version header in `file_packaging.py` is checked on parse and covered by DB-stored `file_hash`, but is not bound directly into the GCM tag. Likewise, binding `(owner_id, file_id, key_version)` into AAD requires database IDs to exist before encryption (a useful hardening step during upload/storage integration).
4. **No unified decrypt orchestration helper yet (Low):**
   - `secure_file_workflow.py` provides `prepare_secure_file()`; decryption currently composes `verify_file_blob_hash`, `parse_encrypted_file_blob`, `unwrap_dek`, `decrypt_file_data`, and `decrypt_filename` directly.
5. **Duplicated constants across isolated modules (Informational):**
   - `passwords.py` and `private_key_protection.py` independently declare `scrypt` parameters (`2**14, 8, 1, 32`); `file_encryption.py` and `filename_encryption.py` independently declare `DEK_LENGTH_BYTES=32`, `NONCE_LENGTH_BYTES=12`, and `TAG_LENGTH_BYTES=16`. Keep them aligned during future upgrades.
6. **`users.private_key_salt` alignment on registration (Important integration note):**
   - `private_key_protection.encrypt_private_key()` embeds the 16-byte salt at bytes `1:17` inside the returned envelope. When inserting into `users`, store `encrypted_private_key = envelope` and `private_key_salt = envelope[1:17]` (and likewise for the recovery envelope/salt) so the DB salt column matches the envelope.
7. **Memory & trust-model limitations (Architectural):**
   - **Not zero-knowledge:** Server-side Flask routes will handle plaintext files, filenames, passwords, DEKs, and unwrapped RSA private keys in RAM.
   - **No guaranteed memory wiping:** Python `bytes` are immutable; `del dek` / `del kek` removes local references only.
   - **Free-tier RAM pressure:** Each `scrypt` call allocates ~`16 MiB`; concurrent auth requests on Render's `512 MiB` RAM tier must be rate-limited and served with bounded Gunicorn workers.

---

## 7. Issues Requiring Attention Before Public Deployment

- Authentication, session hardening, CSRF protection, and DB-backed rate limiting are not implemented yet.
- Recovery-credential derivation, envelope creation, verification, single-use invalidation, and post-recovery rotation are not implemented yet.
- Neon Object Storage integration, atomic upload/quota transactions, ownership authorization (`access_policies` + `file_access`), and orphan-blob cleanup are not implemented yet.
- Security-critical end-to-end tests (cross-user HTTP authorization, CSRF, quota race conditions, upload-size enforcement, recovery replay protection, audit hash-chain verification, and live Render deployment smoke tests) must pass before any public launch.
- Decide on an open-source license in `LICENSE` and update `README.md` to reflect current capabilities accurately.
- **Readiness statement:** VaultLayer is **not** production-ready and must **not** be advertised as zero-knowledge.

---

## 8. Verification Assumptions vs. Verified Behaviour

- **Verified by code inspection & tests:** Algorithm selections, key/nonce/salt/tag lengths, domain-separation AAD on filenames, header AAD on private-key envelopes, single-DEK reuse with separate nonces, SHA-256 verification via `hmac.compare_digest`, bounds checking before `scrypt`, `repr()` redaction, generic exception conversion, and full round-trip compatibility across all 9 modules.
- **Security assumptions (not provable by unit tests alone):** Correctness of OpenSSL/OS CSPRNG entropy, side-channel resistance of the underlying OpenSSL C/Rust primitives, absence of host/RAM compromise, and safe HTTPS/TLS transport termination once deployed.
