#!/usr/bin/env python3
"""Vimaana GCS account server (TEST server).

Implements the login / registration / recovery rules used by the Vimaana GCS app:

* Every drone is created at the factory with a permanent drone ID, its MAVLink 2
  signing key, the firmware checksum and the creation date. The buyer's email is
  linked to the drone at sale.
* User data (username, email, password) can only be written while the drone's
  write flag is open. The flag opens only when an OTP is verified, stays open for
  5 minutes, accepts only the one-time pass handed to the app that verified the OTP,
  and closes immediately after a successful write.
* The signing key is sent only: when registration completes, after a recovery
  (on the next login from the same phone within 15 minutes), and when logging in
  on a phone that does not hold the key (after an email OTP).
* A login gives a 30-day session.

Standard library only. OTP emails are printed to the console (test server).

Usage:
    python3 vimaana_auth_server.py add-drone --drone-id VT-7K3F-9QX2 --email buyer@example.com
    python3 vimaana_auth_server.py serve --host 0.0.0.0 --port 8000
    python3 vimaana_auth_server.py list
    python3 vimaana_auth_server.py block --drone-id VT-7K3F-9QX2
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

API_PREFIX = "/api/v1"

OTP_TTL_S = 15 * 60  # an OTP can be typed for 15 minutes after it is sent (room for slow email);
# after it is verified, the write window gives a fresh 5 minutes
OTP_MAX_ATTEMPTS = 5  # wrong tries before a new OTP is needed
OTP_RESEND_COOLDOWN_S = 60  # "Resend OTP" at most once a minute
WRITE_WINDOW_S = 5 * 60  # write flag stays open 5 minutes after OTP verification
RECOVERY_GRANT_S = 15 * 60  # after recovery, next login on the same phone gets the key
SESSION_TTL_S = 30 * 24 * 3600  # 30-day session
LOGIN_TICKET_TTL_S = 10 * 60
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_S = 15 * 60

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{4,32}$")
DRONE_ID_RE = re.compile(r"^[A-Z0-9-]{4,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
HEX_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")

PURPOSES_WRITE = ("register", "username", "password")
PURPOSE_LOGIN = "login"


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, extra: dict[str, Any] | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra or {}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def _check_password(password: str, stored: str) -> bool:
    try:
        _, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    candidate = _hash_password(password, bytes.fromhex(salt_hex)).split("$")[2]
    return hmac.compare_digest(candidate, digest_hex)


def _norm_email(email: str) -> str:
    return email.strip().lower()


def _norm_drone(drone_id: str) -> str:
    return drone_id.strip().upper()


SCHEMA = """
CREATE TABLE IF NOT EXISTS drones (
    drone_id            TEXT PRIMARY KEY,
    signing_key         TEXT NOT NULL,          -- test server: stored as hex (real server: encrypted)
    firmware_checksum   TEXT NOT NULL DEFAULT '',
    created_at          REAL NOT NULL,
    owner_email         TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active',   -- active / blocked
    username            TEXT UNIQUE COLLATE NOCASE,
    password_hash       TEXT,
    registered_at       REAL,
    -- write flag
    write_flag          INTEGER NOT NULL DEFAULT 0,
    write_until         REAL NOT NULL DEFAULT 0,
    write_purpose       TEXT,
    write_pass_hash     TEXT,
    write_device        TEXT,
    -- login protection
    login_failures      INTEGER NOT NULL DEFAULT 0,
    login_locked_until  REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS otps (
    drone_id    TEXT NOT NULL,
    purpose     TEXT NOT NULL,
    code_hash   TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    ticket_hash TEXT,
    device_id   TEXT,
    PRIMARY KEY (drone_id, purpose)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    drone_id    TEXT NOT NULL,
    device_id   TEXT NOT NULL,
    issued_at   REAL NOT NULL,
    expires_at  REAL NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS recovery_grants (
    drone_id    TEXT NOT NULL,
    device_id   TEXT NOT NULL,
    expires_at  REAL NOT NULL,
    PRIMARY KEY (drone_id, device_id)
);
CREATE TABLE IF NOT EXISTS audit (
    at          REAL NOT NULL,
    drone_id    TEXT,
    event       TEXT NOT NULL,
    device_id   TEXT,
    detail      TEXT
);
"""


class AuthService:
    """All rules live here; the HTTP layer only translates JSON."""

    def __init__(
        self,
        db_path: str = ":memory:",
        clock: Callable[[], float] = time.time,
        mailer: Callable[[str, str, str], None] | None = None,
    ):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()
        self.clock = clock
        self.outbox: list[dict[str, str]] = []
        self.mailer = mailer or self._console_mailer

    # ---------------------------------------------------------------- helpers
    def _console_mailer(self, to: str, subject: str, body: str) -> None:
        print(
            f"\n===== EMAIL to {to} =====\nSubject: {subject}\n{body}\n==========================\n",
            flush=True,
        )

    def _mail(self, to: str, subject: str, body: str) -> None:
        self.outbox.append({"to": to, "subject": subject, "body": body})
        self.mailer(to, subject, body)

    def _audit(
        self, drone_id: str | None, event: str, device_id: str | None = None, detail: str = ""
    ) -> None:
        self.db.execute(
            "INSERT INTO audit VALUES (?,?,?,?,?)",
            (self.clock(), drone_id, event, device_id, detail),
        )

    def _drone(self, drone_id: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM drones WHERE drone_id=?", (drone_id,)).fetchone()

    @staticmethod
    def _require(body: dict[str, Any], *names: str) -> list[str]:
        values = []
        for name in names:
            value = body.get(name)
            if not isinstance(value, str) or not value.strip():
                raise ApiError(400, "missing_field", f"'{name}' is required.")
            values.append(value.strip())
        return values

    def _matching_drone(self, drone_id: str, email: str) -> sqlite3.Row:
        drone = self._drone(_norm_drone(drone_id))
        # Same answer for unknown drone and wrong email, so the API does not reveal which drone IDs exist.
        if drone is None or not hmac.compare_digest(drone["owner_email"], _norm_email(email)):
            raise ApiError(404, "no_match", "Drone ID and email do not match our records.")
        if drone["status"] != "active":
            raise ApiError(
                403, "drone_blocked", "This drone is blocked. Please contact Vimaana support."
            )
        return drone

    def _send_otp(
        self,
        drone: sqlite3.Row,
        purpose: str,
        ticket_hash: str | None = None,
        device_id: str | None = None,
    ) -> None:
        now = self.clock()
        existing = self.db.execute(
            "SELECT created_at FROM otps WHERE drone_id=? AND purpose=?",
            (drone["drone_id"], purpose),
        ).fetchone()
        if existing and now - existing["created_at"] < OTP_RESEND_COOLDOWN_S:
            wait = int(OTP_RESEND_COOLDOWN_S - (now - existing["created_at"])) + 1
            raise ApiError(
                429,
                "otp_cooldown",
                f"Please wait {wait} s before requesting a new OTP.",
                {"retry_after": wait},
            )
        code = f"{secrets.randbelow(1_000_000):06d}"
        self.db.execute(
            "INSERT OR REPLACE INTO otps VALUES (?,?,?,?,?,0,?,?)",
            (
                drone["drone_id"],
                purpose,
                _sha256(f"{drone['drone_id']}:{purpose}:{code}"),
                now,
                now + OTP_TTL_S,
                ticket_hash,
                device_id,
            ),
        )
        reason = {
            "register": "complete your registration",
            "username": "set a new username",
            "password": "set a new password",
            "login": "log in on a new device",
        }[purpose]
        self._mail(
            drone["owner_email"],
            "Vimaana GCS verification code",
            f"Your OTP to {reason} for drone {drone['drone_id']} is: {code}\n"
            f"It is valid for {OTP_TTL_S // 60} minutes. Do not share it with anyone.",
        )
        self._audit(drone["drone_id"], f"otp_sent:{purpose}", device_id)

    def _check_otp(self, drone_id: str, purpose: str, code: str) -> sqlite3.Row:
        now = self.clock()
        row = self.db.execute(
            "SELECT * FROM otps WHERE drone_id=? AND purpose=?", (drone_id, purpose)
        ).fetchone()
        if row is None:
            raise ApiError(400, "otp_invalid", "No OTP was requested. Please request a new one.")
        if now > row["expires_at"]:
            self.db.execute("DELETE FROM otps WHERE drone_id=? AND purpose=?", (drone_id, purpose))
            raise ApiError(400, "otp_expired", "This OTP has expired. Please request a new one.")
        if row["attempts"] >= OTP_MAX_ATTEMPTS:
            raise ApiError(429, "otp_locked", "Too many wrong attempts. Please request a new OTP.")
        if not hmac.compare_digest(
            row["code_hash"], _sha256(f"{drone_id}:{purpose}:{code.strip()}")
        ):
            self.db.execute(
                "UPDATE otps SET attempts=attempts+1 WHERE drone_id=? AND purpose=?",
                (drone_id, purpose),
            )
            left = OTP_MAX_ATTEMPTS - row["attempts"] - 1
            self._audit(drone_id, f"otp_wrong:{purpose}")
            raise ApiError(
                400,
                "otp_wrong",
                f"Wrong OTP. {left} attempt(s) left."
                if left
                else "Wrong OTP. Please request a new one.",
            )
        self.db.execute("DELETE FROM otps WHERE drone_id=? AND purpose=?", (drone_id, purpose))
        return row

    def _consume_write_pass(
        self, drone_id: str, purpose: str, write_pass: str, device_id: str
    ) -> sqlite3.Row:
        """Write flag check: open, not expired, same purpose, same phone, matching one-time pass."""
        now = self.clock()
        drone = self._drone(_norm_drone(drone_id))
        if drone is None or not drone["write_flag"]:
            raise ApiError(403, "write_closed", "Not allowed. Please verify a new OTP first.")
        if now > drone["write_until"]:
            self._close_write(drone["drone_id"])
            raise ApiError(
                403, "write_expired", "Time is up (5 minutes). Please request a new OTP."
            )
        if (
            drone["write_purpose"] != purpose
            or drone["write_device"] != device_id
            or not hmac.compare_digest(drone["write_pass_hash"] or "", _sha256(write_pass))
        ):
            raise ApiError(403, "write_denied", "Not allowed. Please verify a new OTP first.")
        return drone

    def _close_write(self, drone_id: str) -> None:
        self.db.execute(
            "UPDATE drones SET write_flag=0, write_until=0, write_purpose=NULL, write_pass_hash=NULL, "
            "write_device=NULL WHERE drone_id=?",
            (drone_id,),
        )

    @staticmethod
    def _validate_username(username: str) -> None:
        if not USERNAME_RE.match(username):
            raise ApiError(
                400,
                "bad_username",
                "Username must be 4-32 characters: letters, numbers, '.', '_' or '-'.",
            )

    @staticmethod
    def _validate_password(password: str) -> None:
        if (
            len(password) < 8
            or not re.search(r"[A-Za-z]", password)
            or not re.search(r"\d", password)
        ):
            raise ApiError(
                400,
                "bad_password",
                "Password must be at least 8 characters with letters and numbers.",
            )

    def _new_session(self, drone: sqlite3.Row, device_id: str, with_key: bool) -> dict[str, Any]:
        now = self.clock()
        token = secrets.token_urlsafe(32)
        self.db.execute(
            "INSERT INTO sessions VALUES (?,?,?,?,?,0)",
            (_sha256(token), drone["drone_id"], device_id, now, now + SESSION_TTL_S),
        )
        result: dict[str, Any] = {
            "status": "ok",
            "session": {
                "token": token,
                "issued_at": int(now),
                "expires_at": int(now + SESSION_TTL_S),
            },
            "drone_id": drone["drone_id"],
            "username": drone["username"],
        }
        if with_key:
            result["signing_key"] = drone["signing_key"]
            self._audit(drone["drone_id"], "key_delivered", device_id)
            self._mail(
                drone["owner_email"],
                "Vimaana GCS: drone key delivered to a device",
                f"The signing key for drone {drone['drone_id']} was delivered to a device "
                f"(device {device_id[:8]}...). If this was not you, contact Vimaana support immediately.",
            )
        return result

    # ---------------------------------------------------------------- admin
    def add_drone(
        self,
        drone_id: str,
        owner_email: str,
        signing_key: str | None = None,
        firmware_checksum: str = "",
    ) -> str:
        drone_id = _norm_drone(drone_id)
        if not DRONE_ID_RE.match(drone_id):
            raise ValueError("Drone ID must be 4-32 characters: A-Z, 0-9 and '-'.")
        if not EMAIL_RE.match(owner_email.strip()):
            raise ValueError("Invalid email.")
        key = (signing_key or secrets.token_hex(32)).lower()
        if not HEX_KEY_RE.match(key):
            raise ValueError("Signing key must be 64 hex characters (32 bytes).")
        with self.lock, self.db:
            self.db.execute(
                "INSERT INTO drones (drone_id, signing_key, firmware_checksum, created_at, owner_email) "
                "VALUES (?,?,?,?,?)",
                (drone_id, key, firmware_checksum, self.clock(), _norm_email(owner_email)),
            )
            self._audit(drone_id, "drone_created")
        return key

    def set_drone_status(self, drone_id: str, status: str) -> None:
        with self.lock, self.db:
            self.db.execute(
                "UPDATE drones SET status=? WHERE drone_id=?", (status, _norm_drone(drone_id))
            )
            if status != "active":
                self.db.execute(
                    "UPDATE sessions SET revoked=1 WHERE drone_id=?", (_norm_drone(drone_id),)
                )
            self._audit(_norm_drone(drone_id), f"status:{status}")

    # ---------------------------------------------------------------- API
    def register_start(self, body: dict[str, Any]) -> dict[str, Any]:
        drone_id, email, device_id = self._require(body, "drone_id", "email", "device_id")
        drone = self._matching_drone(drone_id, email)
        if drone["username"]:
            raise ApiError(
                409,
                "already_registered",
                "This drone is already registered. Use Login or Forgot username/password.",
            )
        self._send_otp(drone, "register", device_id=device_id)
        return {"status": "otp_sent", "otp_ttl": OTP_TTL_S, "resend_after": OTP_RESEND_COOLDOWN_S}

    def recover_start(self, body: dict[str, Any]) -> dict[str, Any]:
        drone_id, email, purpose, device_id = self._require(
            body, "drone_id", "email", "purpose", "device_id"
        )
        if purpose not in ("username", "password"):
            raise ApiError(400, "bad_purpose", "purpose must be 'username' or 'password'.")
        drone = self._matching_drone(drone_id, email)
        if not drone["username"]:
            raise ApiError(
                409, "not_registered", "This drone is not registered yet. Please use Register."
            )
        self._send_otp(drone, purpose, device_id=device_id)
        return {"status": "otp_sent", "otp_ttl": OTP_TTL_S, "resend_after": OTP_RESEND_COOLDOWN_S}

    def otp_verify(self, body: dict[str, Any]) -> dict[str, Any]:
        """Verifying a register/username/password OTP opens the write flag for 5 minutes."""
        drone_id, purpose, otp, device_id = self._require(
            body, "drone_id", "purpose", "otp", "device_id"
        )
        if purpose not in PURPOSES_WRITE:
            raise ApiError(400, "bad_purpose", "Unknown OTP purpose.")
        drone = self._drone(_norm_drone(drone_id))
        if drone is None:
            raise ApiError(400, "otp_invalid", "No OTP was requested. Please request a new one.")
        self._check_otp(drone["drone_id"], purpose, otp)
        write_pass = secrets.token_urlsafe(32)
        now = self.clock()
        self.db.execute(
            "UPDATE drones SET write_flag=1, write_until=?, write_purpose=?, write_pass_hash=?, "
            "write_device=? WHERE drone_id=?",
            (now + WRITE_WINDOW_S, purpose, _sha256(write_pass), device_id, drone["drone_id"]),
        )
        self._audit(drone["drone_id"], f"write_open:{purpose}", device_id)
        return {"status": "verified", "write_pass": write_pass, "write_expires_in": WRITE_WINDOW_S}

    def register_complete(self, body: dict[str, Any]) -> dict[str, Any]:
        drone_id, write_pass, username, password, device_id = self._require(
            body, "drone_id", "write_pass", "username", "password", "device_id"
        )
        drone = self._consume_write_pass(drone_id, "register", write_pass, device_id)
        if drone["username"]:
            self._close_write(drone["drone_id"])
            raise ApiError(409, "already_registered", "This drone is already registered.")
        self._validate_username(username)
        self._validate_password(password)
        if self.db.execute("SELECT 1 FROM drones WHERE username=?", (username,)).fetchone():
            raise ApiError(409, "username_taken", "This username is taken. Please choose another.")
        self.db.execute(
            "UPDATE drones SET username=?, password_hash=?, registered_at=? WHERE drone_id=?",
            (username, _hash_password(password), self.clock(), drone["drone_id"]),
        )
        self._close_write(drone["drone_id"])  # close immediately after a successful write
        self._audit(drone["drone_id"], "registered", device_id, username)
        drone = self._drone(drone["drone_id"])
        self._mail(
            drone["owner_email"],
            "Welcome to Vimaana GCS",
            f"Your registration is complete.\n\nUsername: {drone['username']}\nDrone ID: {drone['drone_id']}\n"
            f"Email: {drone['owner_email']}\n\nKeep these details safe.",
        )
        return self._new_session(drone, device_id, with_key=True)

    def recover_complete(self, body: dict[str, Any]) -> dict[str, Any]:
        drone_id, purpose, write_pass, device_id = self._require(
            body, "drone_id", "purpose", "write_pass", "device_id"
        )
        if purpose not in ("username", "password"):
            raise ApiError(400, "bad_purpose", "purpose must be 'username' or 'password'.")
        drone = self._consume_write_pass(drone_id, purpose, write_pass, device_id)
        if purpose == "username":
            (username,) = self._require(body, "username")
            self._validate_username(username)
            taken = self.db.execute(
                "SELECT drone_id FROM drones WHERE username=?", (username,)
            ).fetchone()
            if taken and taken["drone_id"] != drone["drone_id"]:
                raise ApiError(
                    409, "username_taken", "This username is taken. Please choose another."
                )
            self.db.execute(
                "UPDATE drones SET username=? WHERE drone_id=?", (username, drone["drone_id"])
            )
            what = f"Your new username is: {username}"
        else:
            (password,) = self._require(body, "password")
            self._validate_password(password)
            self.db.execute(
                "UPDATE drones SET password_hash=?, login_failures=0, login_locked_until=0 "
                "WHERE drone_id=?",
                (_hash_password(password), drone["drone_id"]),
            )
            self.db.execute("UPDATE sessions SET revoked=1 WHERE drone_id=?", (drone["drone_id"],))
            what = "Your password was changed. All other devices have been logged out."
        self._close_write(drone["drone_id"])  # close immediately after a successful write
        self.db.execute(
            "INSERT OR REPLACE INTO recovery_grants VALUES (?,?,?)",
            (drone["drone_id"], device_id, self.clock() + RECOVERY_GRANT_S),
        )
        self._audit(drone["drone_id"], f"recovered:{purpose}", device_id)
        self._mail(
            drone["owner_email"],
            "Vimaana GCS account updated",
            f"Drone {drone['drone_id']}: {what}\nIf this was not you, contact Vimaana support immediately.",
        )
        return {"status": "updated"}

    def login(self, body: dict[str, Any]) -> dict[str, Any]:
        drone_id, username, password, device_id = self._require(
            body, "drone_id", "username", "password", "device_id"
        )
        need_key = bool(body.get("need_key"))
        now = self.clock()
        drone = self._drone(_norm_drone(drone_id))
        bad = ApiError(401, "bad_credentials", "Drone ID, username or password is wrong.")
        if drone is None or not drone["username"]:
            raise bad
        if drone["status"] != "active":
            raise ApiError(
                403, "drone_blocked", "This drone is blocked. Please contact Vimaana support."
            )
        if now < drone["login_locked_until"]:
            wait = int((drone["login_locked_until"] - now) // 60) + 1
            raise ApiError(
                429, "login_locked", f"Too many wrong attempts. Try again in {wait} minute(s)."
            )
        if drone["username"].lower() != username.lower() or not _check_password(
            password, drone["password_hash"]
        ):
            failures = drone["login_failures"] + 1
            locked = now + LOGIN_LOCK_S if failures >= LOGIN_MAX_FAILURES else 0
            self.db.execute(
                "UPDATE drones SET login_failures=?, login_locked_until=? WHERE drone_id=?",
                (0 if locked else failures, locked, drone["drone_id"]),
            )
            self._audit(drone["drone_id"], "login_failed", device_id)
            raise bad
        self.db.execute(
            "UPDATE drones SET login_failures=0, login_locked_until=0 WHERE drone_id=?",
            (drone["drone_id"],),
        )
        if not need_key:
            self._audit(drone["drone_id"], "login", device_id)
            return self._new_session(drone, device_id, with_key=False)
        grant = self.db.execute(
            "SELECT expires_at FROM recovery_grants WHERE drone_id=? AND device_id=?",
            (drone["drone_id"], device_id),
        ).fetchone()
        if grant and now <= grant["expires_at"]:
            self.db.execute(
                "DELETE FROM recovery_grants WHERE drone_id=? AND device_id=?",
                (drone["drone_id"], device_id),
            )
            self._audit(drone["drone_id"], "login_after_recovery", device_id)
            return self._new_session(drone, device_id, with_key=True)
        # Phone does not hold the key: confirm with an email OTP before sending it.
        ticket = secrets.token_urlsafe(24)
        self._send_otp(drone, PURPOSE_LOGIN, ticket_hash=_sha256(ticket), device_id=device_id)
        return {
            "status": "otp_required",
            "login_ticket": ticket,
            "otp_ttl": OTP_TTL_S,
            "resend_after": OTP_RESEND_COOLDOWN_S,
        }

    def login_verify(self, body: dict[str, Any]) -> dict[str, Any]:
        drone_id, ticket, otp, device_id = self._require(
            body, "drone_id", "login_ticket", "otp", "device_id"
        )
        drone = self._drone(_norm_drone(drone_id))
        if drone is None:
            raise ApiError(400, "otp_invalid", "No OTP was requested. Please log in again.")
        row = self.db.execute(
            "SELECT * FROM otps WHERE drone_id=? AND purpose=?", (drone["drone_id"], PURPOSE_LOGIN)
        ).fetchone()
        if (
            row is None
            or not hmac.compare_digest(row["ticket_hash"] or "", _sha256(ticket))
            or row["device_id"] != device_id
            or self.clock() > row["created_at"] + LOGIN_TICKET_TTL_S
        ):
            raise ApiError(400, "otp_invalid", "This login has expired. Please log in again.")
        self._check_otp(drone["drone_id"], PURPOSE_LOGIN, otp)
        if drone["status"] != "active":
            raise ApiError(
                403, "drone_blocked", "This drone is blocked. Please contact Vimaana support."
            )
        return self._new_session(drone, device_id, with_key=True)

    def _session_row(self, token: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM sessions WHERE token_hash=?", (_sha256(token),)
        ).fetchone()

    def session_check(self, token: str) -> dict[str, Any]:
        row = self._session_row(token)
        if row is None:
            return {"valid": False, "reason": "unknown"}
        drone = self._drone(row["drone_id"])
        if drone is None or drone["status"] != "active":
            return {"valid": False, "reason": "blocked"}
        if row["revoked"]:
            return {"valid": False, "reason": "revoked"}
        if self.clock() > row["expires_at"]:
            return {"valid": False, "reason": "expired"}
        return {
            "valid": True,
            "expires_at": int(row["expires_at"]),
            "server_time": int(self.clock()),
        }

    def logout(self, token: str) -> dict[str, Any]:
        row = self._session_row(token)
        if row is not None:
            self.db.execute("UPDATE sessions SET revoked=1 WHERE token_hash=?", (_sha256(token),))
            self._audit(row["drone_id"], "logout", row["device_id"])
        return {"status": "logged_out"}

    # ---------------------------------------------------------------- dispatch
    def handle(
        self, method: str, path: str, body: dict[str, Any], bearer: str | None
    ) -> tuple[int, dict[str, Any]]:
        routes: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "/register/start": self.register_start,
            "/register/complete": self.register_complete,
            "/recover/start": self.recover_start,
            "/recover/complete": self.recover_complete,
            "/otp/verify": self.otp_verify,
            "/login": self.login,
            "/login/verify": self.login_verify,
        }
        if not path.startswith(API_PREFIX):
            return 404, {"error": "not_found", "message": "Not found."}
        route = path[len(API_PREFIX) :]
        with self.lock:
            try:
                if method == "GET" and route == "/health":
                    return 200, {"status": "ok", "server_time": int(self.clock())}
                if method != "POST":
                    return 405, {"error": "method", "message": "Use POST."}
                if route in ("/session/check", "/logout"):
                    if not bearer:
                        return 401, {"error": "no_token", "message": "Missing session token."}
                    result = (
                        self.session_check(bearer)
                        if route == "/session/check"
                        else self.logout(bearer)
                    )
                else:
                    handler = routes.get(route)
                    if handler is None:
                        return 404, {"error": "not_found", "message": "Not found."}
                    result = handler(body)
                self.db.commit()
                return 200, result
            except ApiError as err:
                # Rule violations are checked before any user data is written, so committing here only
                # keeps the counters that must survive a failed attempt (wrong OTP, failed login).
                self.db.commit()
                return err.status, {"error": err.code, "message": err.message, **err.extra}
            except Exception:
                self.db.rollback()
                raise


class _Handler(BaseHTTPRequestHandler):
    service: AuthService

    def _respond(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _dispatch(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 16 * 1024:
            self._respond(413, {"error": "too_large", "message": "Request too large."})
            return
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw) if raw else {}
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            self._respond(400, {"error": "bad_json", "message": "Body must be a JSON object."})
            return
        auth = self.headers.get("Authorization", "")
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else None
        status, payload = self.service.handle(method, self.path.split("?")[0], body, bearer)
        self._respond(status, payload)

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[{self.log_date_time_string()}] {self.address_string()} {fmt % args}\n")


def make_server(service: AuthService, host: str, port: int) -> ThreadingHTTPServer:
    handler = type("Handler", (_Handler,), {"service": service})
    return ThreadingHTTPServer((host, port), handler)


def main() -> int:
    parser = argparse.ArgumentParser(description="Vimaana GCS account TEST server")
    parser.add_argument("--db", default="vimaana_test.db", help="SQLite database file")
    sub = parser.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve", help="run the HTTP server")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=8000)
    add = sub.add_parser("add-drone", help="factory step: create a drone record")
    add.add_argument("--drone-id", required=True)
    add.add_argument("--email", required=True, help="buyer's email (linked at sale)")
    add.add_argument("--key", help="64 hex chars; random if omitted")
    add.add_argument("--checksum", default="", help="firmware checksum")
    sub.add_parser("list", help="list drones")
    for name in ("block", "unblock"):
        p = sub.add_parser(name)
        p.add_argument("--drone-id", required=True)
    args = parser.parse_args()

    service = AuthService(args.db)
    if args.cmd == "serve":
        server = make_server(service, args.host, args.port)
        print(
            f"Vimaana TEST server on http://{args.host}:{args.port}{API_PREFIX}  (database: {args.db})"
        )
        print("OTP emails are printed here. Press Ctrl+C to stop.")
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
        return 0
    if args.cmd == "add-drone":
        try:
            key = service.add_drone(args.drone_id, args.email, args.key, args.checksum)
        except (ValueError, sqlite3.IntegrityError) as err:
            print(f"Error: {err}")
            return 1
        print(f"Drone {_norm_drone(args.drone_id)} created for {_norm_email(args.email)}.")
        print(f"Signing key (flash this into the drone, keep it secret): {key}")
        return 0
    if args.cmd == "list":
        for row in service.db.execute(
            "SELECT drone_id, owner_email, status, username, write_flag FROM drones"
        ):
            print(
                f"{row['drone_id']:<16} {row['owner_email']:<32} {row['status']:<8} "
                f"user={row['username'] or '-':<16} write_flag={row['write_flag']}"
            )
        return 0
    service.set_drone_status(args.drone_id, "blocked" if args.cmd == "block" else "active")
    print(f"Drone {_norm_drone(args.drone_id)} {args.cmd}ed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
