#!/usr/bin/env python3
"""Tests for every rule of the Vimaana GCS account server.

Needs a PostgreSQL database that the tests may wipe (every table is dropped and created again):
    VIMAANA_TEST_DATABASE_URL  (default: postgresql://vimaana:vimaana-test@localhost:5432/vimaana_gcs_test)

Run:  python3 test_vimaana_auth_server.py -v
"""

from __future__ import annotations

import json
import os
import re
import threading
import unittest
import urllib.error
import urllib.request

import vimaana_auth_server as srv

DRONE = "VT-7K3F-9QX2"
EMAIL = "buyer@example.com"
KEY = "ab" * 32
PHONE = "phone-1111"
PHONE2 = "phone-2222"

TEST_DATABASE_URL = os.environ.get(
    "VIMAANA_TEST_DATABASE_URL", "postgresql://vimaana:vimaana-test@localhost:5432/vimaana_gcs_test"
)
if TEST_DATABASE_URL == srv.DEFAULT_DATABASE_URL:
    raise SystemExit(
        "Refusing to run: the tests would wipe the main database. Use a separate test database."
    )


def fresh_service(clock=None) -> srv.AuthService:
    """A service on an empty test database."""
    kwargs = {"clock": clock} if clock else {}
    svc = srv.AuthService(TEST_DATABASE_URL, mailer=lambda *a: None, **kwargs)
    svc.reset_database()
    return svc


class FakeClock:
    def __init__(self) -> None:
        self.t = 1_800_000_000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.svc = fresh_service(self.clock)
        self.addCleanup(self.svc.db.close)
        self.svc.add_drone(DRONE, EMAIL, KEY, "sha256:fw")

    # helpers ---------------------------------------------------------------
    def call(self, route: str, body: dict | None = None, bearer: str | None = None):
        return self.svc.handle("POST", srv.API_PREFIX + route, body or {}, bearer)

    def ok(self, route: str, body: dict | None = None, bearer: str | None = None) -> dict:
        status, payload = self.call(route, body, bearer)
        self.assertEqual(status, 200, payload)
        return payload

    def err(self, route: str, body: dict, status: int, code: str) -> dict:
        got_status, payload = self.call(route, body)
        self.assertEqual((got_status, payload.get("error")), (status, code), payload)
        return payload

    def last_otp(self) -> str:
        match = re.search(r"is: (\d{6})", self.svc.outbox[-1]["body"])
        self.assertIsNotNone(match, self.svc.outbox[-1])
        return match.group(1)

    def last_otp_mail(self) -> str:
        for mail in reversed(self.svc.outbox):
            m = re.search(r"is: (\d{6})", mail["body"])
            if m:
                return m.group(1)
        self.fail("no OTP mail")

    def drone(self):
        return self.svc._drone(DRONE)

    def register(self, username="pilot01", password="Secret123", device=PHONE) -> dict:
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": device})
        v = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": self.last_otp(), "device_id": device},
        )
        return self.ok(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": v["write_pass"],
                "username": username,
                "password": password,
                "device_id": device,
            },
        )


class RegistrationTests(Base):
    def test_full_registration_sends_key_session_and_welcome_mail(self):
        res = self.register()
        self.assertEqual(res["signing_key"], KEY)
        self.assertEqual(res["session"]["expires_at"] - res["session"]["issued_at"], 30 * 24 * 3600)
        bodies = "\n".join(m["body"] for m in self.svc.outbox)
        self.assertIn("Username: pilot01", bodies)
        self.assertIn(f"Drone ID: {DRONE}", bodies)
        self.assertIn(f"Email: {EMAIL}", bodies)
        self.assertNotIn("Secret123", bodies)  # password never mailed
        self.assertNotIn(KEY, bodies)  # key never mailed

    def test_drone_id_and_email_are_case_insensitive(self):
        self.ok(
            "/register/start",
            {"drone_id": DRONE.lower(), "email": EMAIL.upper(), "device_id": PHONE},
        )

    def test_unknown_drone_and_wrong_email_give_same_answer(self):
        a = self.err(
            "/register/start",
            {"drone_id": "VT-0000-0000", "email": EMAIL, "device_id": PHONE},
            404,
            "no_match",
        )
        b = self.err(
            "/register/start",
            {"drone_id": DRONE, "email": "x@y.com", "device_id": PHONE},
            404,
            "no_match",
        )
        self.assertEqual(a["message"], b["message"])

    def test_already_registered_drone_cannot_register_again(self):
        self.register()
        self.err(
            "/register/start",
            {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE2},
            409,
            "already_registered",
        )

    def test_blocked_drone_cannot_register(self):
        self.svc.set_drone_status(DRONE, "blocked")
        self.err(
            "/register/start",
            {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE},
            403,
            "drone_blocked",
        )

    def test_username_and_password_rules(self):
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE})
        v = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": self.last_otp(), "device_id": PHONE},
        )
        base = {"drone_id": DRONE, "write_pass": v["write_pass"], "device_id": PHONE}
        self.err(
            "/register/complete",
            {**base, "username": "ab", "password": "Secret123"},
            400,
            "bad_username",
        )
        self.err(
            "/register/complete",
            {**base, "username": "pilot01", "password": "short1"},
            400,
            "bad_password",
        )
        self.err(
            "/register/complete",
            {**base, "username": "pilot01", "password": "lettersonly"},
            400,
            "bad_password",
        )
        self.assertEqual(self.drone()["write_flag"], 1)  # rule errors do not close the window
        self.ok("/register/complete", {**base, "username": "pilot01", "password": "Secret123"})

    def test_username_must_be_unique_across_drones(self):
        self.register(username="pilot01")
        self.svc.add_drone("VT-AAAA-BBBB", "other@example.com", None)
        self.ok(
            "/register/start",
            {"drone_id": "VT-AAAA-BBBB", "email": "other@example.com", "device_id": PHONE2},
        )
        v = self.ok(
            "/otp/verify",
            {
                "drone_id": "VT-AAAA-BBBB",
                "purpose": "register",
                "otp": self.last_otp(),
                "device_id": PHONE2,
            },
        )
        self.err(
            "/register/complete",
            {
                "drone_id": "VT-AAAA-BBBB",
                "write_pass": v["write_pass"],
                "username": "PILOT01",
                "password": "Secret123",
                "device_id": PHONE2,
            },
            409,
            "username_taken",
        )


class OtpTests(Base):
    def test_wrong_otp_counts_attempts_and_locks_after_five(self):
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE})
        good = self.last_otp()
        wrong = "000000" if good != "000000" else "111111"
        for _ in range(5):
            self.err(
                "/otp/verify",
                {"drone_id": DRONE, "purpose": "register", "otp": wrong, "device_id": PHONE},
                400,
                "otp_wrong",
            )
        # even the right code is refused now
        self.err(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": good, "device_id": PHONE},
            429,
            "otp_locked",
        )

    def test_otp_still_valid_just_before_15_minutes(self):
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE})
        code = self.last_otp()
        self.clock.advance(15 * 60 - 1)
        self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": code, "device_id": PHONE},
        )

    def test_otp_expires_after_15_minutes(self):
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE})
        code = self.last_otp()
        self.clock.advance(15 * 60 + 1)
        self.err(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": code, "device_id": PHONE},
            400,
            "otp_expired",
        )

    def test_resend_allowed_once_per_minute(self):
        body = {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE}
        self.ok("/register/start", body)
        res = self.err("/register/start", body, 429, "otp_cooldown")
        self.assertEqual(res["retry_after"], 61)
        self.clock.advance(61)
        self.ok("/register/start", body)

    def test_otp_is_single_use(self):
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE})
        code = self.last_otp()
        self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": code, "device_id": PHONE},
        )
        self.err(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": code, "device_id": PHONE},
            400,
            "otp_invalid",
        )

    def test_otp_purpose_cannot_be_swapped(self):
        self.register()
        self.ok(
            "/recover/start",
            {"drone_id": DRONE, "email": EMAIL, "purpose": "password", "device_id": PHONE},
        )
        code = self.last_otp()
        # a password OTP cannot open the window for a username change
        self.err(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "username", "otp": code, "device_id": PHONE},
            400,
            "otp_invalid",
        )


class WriteFlagTests(Base):
    def open_register_window(self, device=PHONE) -> str:
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": device})
        return self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": self.last_otp(), "device_id": device},
        )["write_pass"]

    def test_flag_closed_by_default_blocks_writes(self):
        self.assertEqual(self.drone()["write_flag"], 0)
        self.err(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": "guess",
                "username": "pilot01",
                "password": "Secret123",
                "device_id": PHONE,
            },
            403,
            "write_closed",
        )

    def test_flag_opens_on_otp_and_closes_right_after_write(self):
        wp = self.open_register_window()
        self.assertEqual(self.drone()["write_flag"], 1)
        self.ok(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": wp,
                "username": "pilot01",
                "password": "Secret123",
                "device_id": PHONE,
            },
        )
        self.assertEqual(self.drone()["write_flag"], 0)
        self.assertIsNone(self.drone()["write_pass_hash"])

    def test_window_is_5_minutes(self):
        wp = self.open_register_window()
        self.clock.advance(5 * 60 + 1)
        self.err(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": wp,
                "username": "pilot01",
                "password": "Secret123",
                "device_id": PHONE,
            },
            403,
            "write_expired",
        )
        self.assertEqual(self.drone()["write_flag"], 0)

    def test_late_email_still_gets_full_5_minutes_after_verify(self):
        # Email arrives late: OTP typed at 14:30 after sending; the write window still starts at verification.
        self.ok("/register/start", {"drone_id": DRONE, "email": EMAIL, "device_id": PHONE})
        code = self.last_otp()
        self.clock.advance(14 * 60 + 30)
        res = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "register", "otp": code, "device_id": PHONE},
        )
        self.assertEqual(res["write_expires_in"], 5 * 60)
        self.clock.advance(5 * 60 - 1)
        self.ok(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": res["write_pass"],
                "username": "pilot01",
                "password": "Secret123",
                "device_id": PHONE,
            },
        )

    def test_write_at_4_59_still_works(self):
        wp = self.open_register_window()
        self.clock.advance(5 * 60 - 1)
        self.ok(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": wp,
                "username": "pilot01",
                "password": "Secret123",
                "device_id": PHONE,
            },
        )

    def test_wrong_pass_or_other_phone_refused_while_open(self):
        wp = self.open_register_window()
        self.err(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": "wrong",
                "username": "attacker",
                "password": "Secret123",
                "device_id": PHONE,
            },
            403,
            "write_denied",
        )
        self.err(
            "/register/complete",
            {
                "drone_id": DRONE,
                "write_pass": wp,
                "username": "attacker",
                "password": "Secret123",
                "device_id": PHONE2,
            },
            403,
            "write_denied",
        )

    def test_pass_cannot_be_reused(self):
        self.register()
        self.ok(
            "/recover/start",
            {"drone_id": DRONE, "email": EMAIL, "purpose": "username", "device_id": PHONE},
        )
        wp = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "username", "otp": self.last_otp(), "device_id": PHONE},
        )["write_pass"]
        self.ok(
            "/recover/complete",
            {
                "drone_id": DRONE,
                "purpose": "username",
                "write_pass": wp,
                "username": "pilot02",
                "device_id": PHONE,
            },
        )
        self.err(
            "/recover/complete",
            {
                "drone_id": DRONE,
                "purpose": "username",
                "write_pass": wp,
                "username": "pilot03",
                "device_id": PHONE,
            },
            403,
            "write_closed",
        )

    def test_pass_for_username_cannot_change_password(self):
        self.register()
        self.ok(
            "/recover/start",
            {"drone_id": DRONE, "email": EMAIL, "purpose": "username", "device_id": PHONE},
        )
        wp = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "username", "otp": self.last_otp(), "device_id": PHONE},
        )["write_pass"]
        self.err(
            "/recover/complete",
            {
                "drone_id": DRONE,
                "purpose": "password",
                "write_pass": wp,
                "password": "Hacked123",
                "device_id": PHONE,
            },
            403,
            "write_denied",
        )


class LoginTests(Base):
    def login(self, device=PHONE, need_key=False, username="pilot01", password="Secret123"):
        return self.call(
            "/login",
            {
                "drone_id": DRONE,
                "username": username,
                "password": password,
                "device_id": device,
                "need_key": need_key,
            },
        )

    def test_login_with_key_on_phone_gives_30_day_session_without_key(self):
        self.register()
        status, res = self.login()
        self.assertEqual(status, 200)
        self.assertNotIn("signing_key", res)
        self.assertEqual(res["session"]["expires_at"] - res["session"]["issued_at"], 30 * 24 * 3600)

    def test_wrong_credentials_same_message(self):
        self.register()
        a = self.login(password="Wrong1234")[1]
        b = self.login(username="nobody99")[1]
        self.assertEqual(a["message"], b["message"])
        self.assertEqual(a["error"], "bad_credentials")

    def test_five_wrong_passwords_lock_15_minutes(self):
        self.register()
        for _ in range(5):
            self.assertEqual(self.login(password="Wrong1234")[0], 401)
        self.assertEqual(self.login()[1]["error"], "login_locked")
        self.clock.advance(15 * 60 + 1)
        self.assertEqual(self.login()[0], 200)

    def test_new_phone_needs_email_otp_then_gets_key(self):
        self.register()
        status, res = self.login(device=PHONE2, need_key=True)
        self.assertEqual((status, res["status"]), (200, "otp_required"))
        self.assertNotIn("signing_key", res)
        out = self.ok(
            "/login/verify",
            {
                "drone_id": DRONE,
                "login_ticket": res["login_ticket"],
                "otp": self.last_otp_mail(),
                "device_id": PHONE2,
            },
        )
        self.assertEqual(out["signing_key"], KEY)
        self.assertTrue(any("delivered to a device" in m["subject"] for m in self.svc.outbox))

    def test_login_otp_bound_to_ticket_and_phone(self):
        self.register()
        res = self.login(device=PHONE2, need_key=True)[1]
        code = self.last_otp_mail()
        self.err(
            "/login/verify",
            {"drone_id": DRONE, "login_ticket": "fake", "otp": code, "device_id": PHONE2},
            400,
            "otp_invalid",
        )
        self.err(
            "/login/verify",
            {
                "drone_id": DRONE,
                "login_ticket": res["login_ticket"],
                "otp": code,
                "device_id": PHONE,
            },
            400,
            "otp_invalid",
        )

    def test_recovery_then_login_on_same_phone_gets_key_without_second_otp(self):
        self.register()
        self.ok(
            "/recover/start",
            {"drone_id": DRONE, "email": EMAIL, "purpose": "password", "device_id": PHONE2},
        )
        wp = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "password", "otp": self.last_otp(), "device_id": PHONE2},
        )["write_pass"]
        self.ok(
            "/recover/complete",
            {
                "drone_id": DRONE,
                "purpose": "password",
                "write_pass": wp,
                "password": "NewPass456",
                "device_id": PHONE2,
            },
        )
        _status, res = self.login(device=PHONE2, need_key=True, password="NewPass456")
        self.assertEqual(res.get("signing_key"), KEY, res)
        # the grant is single-use and expires
        _status, res = self.login(device=PHONE2, need_key=True, password="NewPass456")
        self.assertEqual(res["status"], "otp_required")

    def test_recovery_grant_expires_after_15_minutes(self):
        self.register()
        self.ok(
            "/recover/start",
            {"drone_id": DRONE, "email": EMAIL, "purpose": "username", "device_id": PHONE2},
        )
        wp = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "username", "otp": self.last_otp(), "device_id": PHONE2},
        )["write_pass"]
        self.ok(
            "/recover/complete",
            {
                "drone_id": DRONE,
                "purpose": "username",
                "write_pass": wp,
                "username": "pilot02",
                "device_id": PHONE2,
            },
        )
        self.clock.advance(15 * 60 + 1)
        self.assertEqual(
            self.login(device=PHONE2, need_key=True, username="pilot02")[1]["status"],
            "otp_required",
        )

    def test_password_reset_logs_out_other_phones(self):
        token = self.register()["session"]["token"]
        self.ok(
            "/recover/start",
            {"drone_id": DRONE, "email": EMAIL, "purpose": "password", "device_id": PHONE2},
        )
        wp = self.ok(
            "/otp/verify",
            {"drone_id": DRONE, "purpose": "password", "otp": self.last_otp(), "device_id": PHONE2},
        )["write_pass"]
        self.ok(
            "/recover/complete",
            {
                "drone_id": DRONE,
                "purpose": "password",
                "write_pass": wp,
                "password": "NewPass456",
                "device_id": PHONE2,
            },
        )
        self.assertEqual(
            self.ok("/session/check", bearer=token), {"valid": False, "reason": "revoked"}
        )


class SessionTests(Base):
    def test_check_valid_expired_blocked_logout(self):
        token = self.register()["session"]["token"]
        self.assertTrue(self.ok("/session/check", bearer=token)["valid"])
        self.clock.advance(30 * 24 * 3600 + 1)
        self.assertEqual(self.ok("/session/check", bearer=token)["reason"], "expired")

        token = LoginTests.login(self)[1]["session"]["token"]  # type: ignore[arg-type]
        self.svc.set_drone_status(DRONE, "blocked")
        self.assertEqual(self.ok("/session/check", bearer=token)["reason"], "blocked")
        self.svc.set_drone_status(DRONE, "active")

        token = LoginTests.login(self)[1]["session"]["token"]  # type: ignore[arg-type]
        self.ok("/logout", bearer=token)
        self.assertEqual(self.ok("/session/check", bearer=token)["reason"], "revoked")

    def test_check_without_token(self):
        self.assertEqual(self.call("/session/check")[0], 401)


class PostgresTests(Base):
    """Things the PostgreSQL database itself guarantees."""

    def test_data_survives_server_restart(self):
        self.register()
        again = srv.AuthService(TEST_DATABASE_URL, clock=self.clock, mailer=lambda *a: None)
        self.addCleanup(again.db.close)
        self.assertEqual(again._drone(DRONE)["username"], "pilot01")

    def test_username_unique_ignoring_case_in_database(self):
        self.register(username="Pilot01")
        self.svc.add_drone("VT-SECOND-0002", "other@example.com", "cd" * 32)
        with self.assertRaises(srv.psycopg.IntegrityError):
            self.svc.db.execute(
                "UPDATE drones SET username='pilot01' WHERE drone_id='VT-SECOND-0002'"
            )
        self.svc.db.rollback()

    def test_database_rejects_bad_values(self):
        for sql in (
            "UPDATE drones SET status='deleted'",
            "UPDATE drones SET signing_key='not-hex'",
            "UPDATE drones SET write_purpose='anything'",
        ):
            with self.subTest(sql=sql), self.assertRaises(srv.psycopg.IntegrityError):
                self.svc.db.execute(sql)
            self.svc.db.rollback()

    def test_duplicate_drone_refused(self):
        with self.assertRaises(srv.psycopg.IntegrityError):
            self.svc.add_drone(DRONE, EMAIL)

    def test_readable_views_hide_keys(self):
        self.register()
        row = self.svc.db.execute("SELECT * FROM drones_readable").fetchone()
        self.assertEqual(row["username"], "pilot01")
        self.assertNotIn("signing_key", row)
        self.assertNotIn("password_hash", row)
        events = [r["event"] for r in self.svc.db.execute("SELECT event FROM audit_readable")]
        self.assertIn("registered", events)

    def test_reconnects_after_database_connection_is_lost(self):
        self.register()
        pid = self.svc.db.info.backend_pid
        with srv.psycopg.connect(TEST_DATABASE_URL, autocommit=True) as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
        status, payload = self.call(
            "/login",
            {"drone_id": DRONE, "username": "pilot01", "password": "Secret123", "device_id": PHONE},
        )
        if status == 503:  # the lost connection is noticed on this request; the next one reconnects
            self.assertEqual(payload["error"], "db_unavailable")
            status, payload = self.call(
                "/login",
                {
                    "drone_id": DRONE,
                    "username": "pilot01",
                    "password": "Secret123",
                    "device_id": PHONE,
                },
            )
        self.assertEqual(status, 200, payload)
        self.assertNotEqual(self.svc.db.info.backend_pid, pid)

    def test_reset_database_empties_everything(self):
        self.register()
        self.svc.reset_database()
        self.assertIsNone(self.svc._drone(DRONE))


class HttpTests(unittest.TestCase):
    """One real round trip over HTTP, the way the app talks to the server."""

    def test_http_round_trip(self):
        svc = fresh_service()
        self.addCleanup(svc.db.close)
        svc.add_drone(DRONE, EMAIL, KEY)
        server = srv.make_server(svc, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}{srv.API_PREFIX}"
        try:
            with urllib.request.urlopen(base + "/health") as r:
                self.assertEqual(json.load(r)["status"], "ok")
            req = urllib.request.Request(
                base + "/register/start",
                method="POST",
                data=json.dumps({"drone_id": DRONE, "email": EMAIL, "device_id": PHONE}).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req) as r:
                self.assertEqual(json.load(r)["status"], "otp_sent")
            bad = urllib.request.Request(base + "/register/start", method="POST", data=b"not json")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
