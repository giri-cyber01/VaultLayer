-- =============================================================================
-- VaultLayer — Initial PostgreSQL Schema
-- Migration: 0001_initial_schema.sql
-- Target:    PostgreSQL 14+ (Neon Serverless PostgreSQL)
--
-- Security & Privacy Rules:
--   - No plaintext passwords, recovery codes, RSA private keys, DEKs, or files
--     are ever stored in PostgreSQL.
--   - Encrypted file blobs live separately in private Neon Object Storage.
--   - All timestamps use TIMESTAMPTZ (stored internally in UTC by PostgreSQL).
--   - Built-in gen_random_uuid() avoids requiring extra database extensions.
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- Helper trigger function to maintain updated_at timestamps in UTC.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 1. users
-- Stores independent user accounts, public keys, encrypted private-key envelopes,
-- and enforced storage quotas.
-- -----------------------------------------------------------------------------
CREATE TABLE users (
    id                           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username                     TEXT NOT NULL,
    email                        TEXT NOT NULL,
    -- Salted slow password hash (e.g., scrypt / memory-tuned Argon2id).
    -- NEVER store plaintext passwords.
    password_hash                TEXT NOT NULL,
    -- PEM-encoded RSA-2048 public key (SPKI format) used by others to wrap DEKs.
    rsa_public_key               TEXT NOT NULL,
    -- Versioned binary envelope: format_version || 12-byte GCM nonce ||
    -- AES-256-GCM ciphertext of RSA private key || 16-byte GCM tag.
    -- Encrypted using a KEK derived from the user's password + private_key_salt.
    -- NEVER store plaintext RSA private keys.
    encrypted_private_key        BYTEA NOT NULL,
    -- Unique CSPRNG salt for the password-derived KEK (distinct from password_hash salt).
    private_key_salt             BYTEA NOT NULL,
    -- Independent recovery envelope (same binary format) encrypting the same
    -- RSA private key using a KEK derived from the user's recovery key + recovery_salt.
    recovery_wrapped_private_key BYTEA NOT NULL,
    -- Unique CSPRNG salt for the recovery-derived KEK.
    recovery_salt                BYTEA NOT NULL,
    -- Storage counters in bytes. Default quota: 25 MiB (26,214,400 bytes).
    storage_used_bytes           BIGINT NOT NULL DEFAULT 0,
    storage_quota_bytes          BIGINT NOT NULL DEFAULT 26214400,
    account_status               TEXT NOT NULL DEFAULT 'active',
    created_at                   TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_users_username UNIQUE (username),
    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT chk_users_username_length CHECK (char_length(username) BETWEEN 3 AND 32),
    CONSTRAINT chk_users_username_format CHECK (username ~ '^[a-zA-Z0-9_.-]+$'),
    CONSTRAINT chk_users_email_length CHECK (char_length(email) BETWEEN 3 AND 254),
    CONSTRAINT chk_users_email_format CHECK (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
    CONSTRAINT chk_users_password_hash_nonempty CHECK (char_length(password_hash) > 0),
    CONSTRAINT chk_users_rsa_public_key_nonempty CHECK (char_length(rsa_public_key) > 0),
    -- Minimum 29 bytes: 1-byte version + 12-byte nonce + 16-byte GCM tag.
    CONSTRAINT chk_users_encrypted_privkey_len CHECK (octet_length(encrypted_private_key) >= 29),
    CONSTRAINT chk_users_private_key_salt_len CHECK (octet_length(private_key_salt) >= 16),
    CONSTRAINT chk_users_recovery_privkey_len CHECK (octet_length(recovery_wrapped_private_key) >= 29),
    CONSTRAINT chk_users_recovery_salt_len CHECK (octet_length(recovery_salt) >= 16),
    CONSTRAINT chk_users_storage_used_nonneg CHECK (storage_used_bytes >= 0),
    CONSTRAINT chk_users_storage_quota_pos CHECK (storage_quota_bytes > 0),
    CONSTRAINT chk_users_storage_within_quota CHECK (storage_used_bytes <= storage_quota_bytes),
    CONSTRAINT chk_users_account_status CHECK (
        account_status IN ('active', 'suspended', 'pending_verification', 'deleted')
    )
);

-- Prevent case-variant duplicate usernames and emails (e.g., 'Alice' vs 'alice').
CREATE UNIQUE INDEX uq_users_username_lower ON users (LOWER(username));
CREATE UNIQUE INDEX uq_users_email_lower ON users (LOWER(email));
CREATE INDEX idx_users_account_status ON users (account_status);

-- -----------------------------------------------------------------------------
-- 2. files
-- Stores encrypted file metadata only. Ciphertext blobs (carrying their own
-- versioned header + 12-byte AES-256-GCM nonce + ciphertext + 16-byte tag)
-- live exclusively in private Neon Object Storage under non-guessable keys.
-- -----------------------------------------------------------------------------
CREATE TABLE files (
    id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- AES-256-GCM encrypted filename (+ 16-byte tag). Never store plaintext filenames.
    encrypted_filename       BYTEA NOT NULL,
    -- Unique 96-bit (12-byte) AES-256-GCM nonce used to encrypt the filename.
    encrypted_filename_nonce BYTEA NOT NULL,
    -- Metadata privacy note: raw MIME types can reveal sensitive file contents.
    -- Default to opaque 'application/octet-stream' or store an encrypted Base64
    -- envelope here; always serve downloads as attachments with nosniff.
    mime_type                TEXT NOT NULL DEFAULT 'application/octet-stream',
    -- Original plaintext file size (enforced max 5 MiB = 5,242,880 bytes at app layer;
    -- guarded here as positive and within the approved 5 MiB ceiling).
    original_size_bytes      BIGINT NOT NULL,
    -- Ciphertext object size stored in Neon Object Storage (includes header/nonce/tag).
    encrypted_size_bytes     BIGINT NOT NULL,
    -- Opaque UUID-based object storage key (e.g., blobs/<owner_uuid>/<file_uuid>.bin).
    object_key               TEXT NOT NULL,
    -- Lowercase hex SHA-256 digest of the stored encrypted blob for integrity checks.
    file_hash                CHAR(64) NOT NULL,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_files_object_key UNIQUE (object_key),
    CONSTRAINT chk_files_encrypted_filename_len CHECK (octet_length(encrypted_filename) >= 16),
    CONSTRAINT chk_files_filename_nonce_len CHECK (octet_length(encrypted_filename_nonce) = 12),
    CONSTRAINT chk_files_mime_type_nonempty CHECK (char_length(mime_type) BETWEEN 1 AND 255),
    CONSTRAINT chk_files_original_size_range CHECK (
        original_size_bytes >= 0 AND original_size_bytes <= 5242880
    ),
    CONSTRAINT chk_files_encrypted_size_nonneg CHECK (encrypted_size_bytes >= 0),
    CONSTRAINT chk_files_encrypted_covers_orig CHECK (encrypted_size_bytes >= original_size_bytes),
    CONSTRAINT chk_files_object_key_nonempty CHECK (char_length(object_key) BETWEEN 1 AND 512),
    CONSTRAINT chk_files_hash_format CHECK (file_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_files_owner_created ON files (owner_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- 3. file_access
-- Stores per-user RSA-OAEP-wrapped Data Encryption Keys (DEKs) for each file.
-- Both the file owner and shared recipients receive a row here so decryption
-- and key rotation follow one consistent path.
-- -----------------------------------------------------------------------------
CREATE TABLE file_access (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id     UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- File's 256-bit DEK wrapped with recipient's RSA-2048 public key via
    -- RSA-OAEP (SHA-256, MGF1-SHA-256). NEVER store plaintext DEKs.
    wrapped_dek BYTEA NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at  TIMESTAMPTZ NULL,
    status      TEXT NOT NULL DEFAULT 'active',

    CONSTRAINT chk_file_access_wrapped_dek_nonempty CHECK (octet_length(wrapped_dek) > 0),
    CONSTRAINT chk_file_access_key_version_pos CHECK (key_version >= 1),
    CONSTRAINT chk_file_access_status CHECK (status IN ('active', 'revoked', 'expired')),
    CONSTRAINT chk_file_access_revoked_consistency CHECK (
        (status = 'revoked' AND revoked_at IS NOT NULL AND revoked_at >= granted_at)
        OR (status <> 'revoked' AND revoked_at IS NULL)
    )
);

-- Guarantee at most ONE active cryptographic key grant per (file, user).
-- Revoked/expired rows remain allowed for historical tracking.
CREATE UNIQUE INDEX uq_file_access_active_grant
    ON file_access (file_id, user_id)
    WHERE status = 'active';

CREATE INDEX idx_file_access_user_active
    ON file_access (user_id, file_id)
    WHERE status = 'active';

CREATE INDEX idx_file_access_file_id ON file_access (file_id);

-- -----------------------------------------------------------------------------
-- 4. access_policies
-- Stores server-side authorization rules independently from wrapped DEKs.
-- -----------------------------------------------------------------------------
CREATE TABLE access_policies (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id    UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_access_policies_permission CHECK (
        permission IN ('owner', 'read', 'download', 'share', 'delete')
    ),
    CONSTRAINT chk_access_policies_status CHECK (
        status IN ('active', 'revoked', 'expired')
    ),
    CONSTRAINT chk_access_policies_updated_order CHECK (updated_at >= created_at)
);

-- Prevent duplicate active entries for the same (file, user, permission).
CREATE UNIQUE INDEX uq_access_policies_active
    ON access_policies (file_id, user_id, permission)
    WHERE status = 'active';

CREATE INDEX idx_access_policies_user_active
    ON access_policies (user_id, file_id)
    WHERE status = 'active';

CREATE INDEX idx_access_policies_file_id ON access_policies (file_id);

CREATE TRIGGER trg_access_policies_updated_at
    BEFORE UPDATE ON access_policies
    FOR EACH ROW
    EXECUTE FUNCTION set_updated_at();

-- -----------------------------------------------------------------------------
-- 5. audit_logs
-- Tamper-evident security event log using SHA-256 hash chaining.
-- The application is designed to append records; database constraints help
-- prevent accidental chain forks, but a sufficiently privileged database
-- administrator could still rewrite the entire chain.
-- Foreign keys use ON DELETE SET NULL so audit history survives account or
-- file deletion without leaking personal metadata.
-- -----------------------------------------------------------------------------
CREATE TABLE audit_logs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    file_id       UUID NULL REFERENCES files(id) ON DELETE SET NULL,
    -- Canonical dot-notation event name (e.g., 'auth.login', 'file.upload').
    action        TEXT NOT NULL,
    result        TEXT NOT NULL,
    timestamp     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- SHA-256 hex digest of the preceding audit row (NULL only for genesis row).
    previous_hash CHAR(64) NULL,
    -- SHA-256 hex digest of canonical event fields + previous_hash.
    entry_hash    CHAR(64) NOT NULL,

    CONSTRAINT uq_audit_logs_entry_hash UNIQUE (entry_hash),
    CONSTRAINT chk_audit_logs_action_length CHECK (char_length(action) BETWEEN 1 AND 64),
    CONSTRAINT chk_audit_logs_action_format CHECK (action ~ '^[a-z0-9_]+(\.[a-z0-9_]+)*$'),
    CONSTRAINT chk_audit_logs_result CHECK (result IN ('success', 'failure', 'denied')),
    CONSTRAINT chk_audit_logs_prev_hash_format CHECK (
        previous_hash IS NULL OR previous_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT chk_audit_logs_entry_hash_format CHECK (entry_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_audit_logs_timestamp ON audit_logs (timestamp DESC);
CREATE INDEX idx_audit_logs_actor_time ON audit_logs (actor_user_id, timestamp DESC);
CREATE INDEX idx_audit_logs_file_time ON audit_logs (file_id, timestamp DESC);
-- Prevent accidental chain forks while allowing the genesis row (NULL).
CREATE UNIQUE INDEX uq_audit_logs_previous_hash
    ON audit_logs (previous_hash)
    WHERE previous_hash IS NOT NULL;
CREATE UNIQUE INDEX uq_audit_logs_single_genesis
    ON audit_logs ((TRUE))
    WHERE previous_hash IS NULL;

-- -----------------------------------------------------------------------------
-- 6. recovery_codes
-- Stores salted slow password-hash representations of each user's single-use,
-- high-entropy recovery credential (v1 supports one active unused credential
-- per user). Encoded hash strings must contain algorithm, parameters, and salt.
-- Previously used records remain stored for historical tracking.
-- NEVER store plaintext recovery credentials.
-- -----------------------------------------------------------------------------
CREATE TABLE recovery_codes (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- Encoded salted slow password hash (algorithm + parameters + salt + digest).
    recovery_code_hash TEXT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- NULL until redeemed; populated atomically on use to prevent replay.
    used_at            TIMESTAMPTZ NULL,

    CONSTRAINT uq_recovery_codes_hash UNIQUE (recovery_code_hash),
    CONSTRAINT chk_recovery_codes_hash_nonempty CHECK (char_length(recovery_code_hash) > 0),
    CONSTRAINT chk_recovery_codes_used_order CHECK (used_at IS NULL OR used_at >= created_at)
);

-- Enforce at most ONE active (unused) recovery credential per user in v1,
-- while allowing historical used records to remain in the table.
CREATE UNIQUE INDEX uq_recovery_codes_one_unused_per_user
ON recovery_codes (user_id)
WHERE used_at IS NULL;

COMMIT;
