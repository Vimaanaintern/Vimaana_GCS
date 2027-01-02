-- Vimaana GCS account database (PostgreSQL 13 or newer).
--
-- The server runs this file at start-up; every statement is safe to run again.
-- Times are Unix epoch seconds (DOUBLE PRECISION), the same clock the server's rules use.
-- For reading in psql, use the *_readable views at the bottom.

-- ------------------------------------------------------------------ drones
-- One row per drone, created at the factory. drone_id never changes.
CREATE TABLE IF NOT EXISTS drones (
    drone_id            TEXT PRIMARY KEY CHECK (drone_id ~ '^[A-Z0-9-]{4,32}$'),
    signing_key         TEXT NOT NULL CHECK (signing_key ~ '^[0-9a-f]{64}$'),
                        -- test server: stored as hex. Real server: encrypted (KMS / pgcrypto).
    firmware_checksum   TEXT NOT NULL DEFAULT '',
    created_at          DOUBLE PRECISION NOT NULL,
    owner_email         TEXT NOT NULL,               -- buyer's email, linked at sale (lower case)
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'blocked')),

    -- user data: written only while the write flag is open
    username            TEXT,
    password_hash       TEXT,                        -- scrypt$salt$digest
    registered_at       DOUBLE PRECISION,

    -- write flag: opened by a verified OTP, 5 minutes, one phone, one purpose, one-time pass
    write_flag          BOOLEAN NOT NULL DEFAULT FALSE,
    write_until         DOUBLE PRECISION NOT NULL DEFAULT 0,
    write_purpose       TEXT CHECK (write_purpose IN ('register', 'username', 'password')),
    write_pass_hash     TEXT,
    write_device        TEXT,

    -- login protection
    login_failures      INTEGER NOT NULL DEFAULT 0,
    login_locked_until  DOUBLE PRECISION NOT NULL DEFAULT 0
);

-- Usernames are unique without regard to upper/lower case.
CREATE UNIQUE INDEX IF NOT EXISTS drones_username_lower_uq ON drones (lower(username));

-- ------------------------------------------------------------------ otps
-- At most one pending OTP per drone and purpose. Only the hash of the code is kept.
CREATE TABLE IF NOT EXISTS otps (
    drone_id    TEXT NOT NULL REFERENCES drones (drone_id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL CHECK (purpose IN ('register', 'username', 'password', 'login')),
    code_hash   TEXT NOT NULL,
    created_at  DOUBLE PRECISION NOT NULL,
    expires_at  DOUBLE PRECISION NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    ticket_hash TEXT,                                -- login OTP only
    device_id   TEXT,
    PRIMARY KEY (drone_id, purpose)
);

-- ------------------------------------------------------------------ sessions
-- 30-day logins. Only the hash of the token is kept.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    drone_id    TEXT NOT NULL REFERENCES drones (drone_id) ON DELETE CASCADE,
    device_id   TEXT NOT NULL,
    issued_at   DOUBLE PRECISION NOT NULL,
    expires_at  DOUBLE PRECISION NOT NULL,
    revoked     BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS sessions_drone_idx ON sessions (drone_id);

-- ------------------------------------------------------------------ recovery_grants
-- After a username/password recovery, the next login on the same phone (within 15 min) gets the key.
CREATE TABLE IF NOT EXISTS recovery_grants (
    drone_id    TEXT NOT NULL REFERENCES drones (drone_id) ON DELETE CASCADE,
    device_id   TEXT NOT NULL,
    expires_at  DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (drone_id, device_id)
);

-- ------------------------------------------------------------------ audit
-- Every security event. No foreign key, so history stays even if a drone row is removed.
CREATE TABLE IF NOT EXISTS audit (
    id          BIGSERIAL PRIMARY KEY,
    at          DOUBLE PRECISION NOT NULL,
    drone_id    TEXT,
    event       TEXT NOT NULL,
    device_id   TEXT,
    detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS audit_drone_idx ON audit (drone_id, at);

-- ------------------------------------------------------------------ views for people
-- Same data with readable times and without keys or hashes.
CREATE OR REPLACE VIEW drones_readable AS
SELECT drone_id,
       owner_email,
       status,
       username,
       to_timestamp(created_at)                                        AS created,
       to_timestamp(registered_at)                                     AS registered,
       write_flag,
       CASE WHEN write_flag THEN to_timestamp(write_until) END         AS write_open_until,
       write_purpose,
       login_failures,
       CASE WHEN login_locked_until > 0 THEN to_timestamp(login_locked_until) END AS login_locked_until
FROM drones;

CREATE OR REPLACE VIEW audit_readable AS
SELECT id, to_timestamp(at) AS at, drone_id, event, left(device_id, 8) AS device, detail
FROM audit;
