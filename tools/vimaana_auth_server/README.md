# Vimaana GCS account server (TEST server)

`vimaana_auth_server.py` is a **test** version of the Vimaana account server. It follows the exact API and rules
the Vimaana GCS app uses, so the APK can be tested before the real server exists. It stores everything in
**PostgreSQL** (tables in `schema.sql`) and needs Python 3.10+ with the `psycopg` driver.
OTP emails are **printed in the server window** instead of being emailed.

Do not use it for customers: signing keys are stored unencrypted in the database and there is no HTTPS.

## Database

| Table | What it holds |
|---|---|
| `drones` | one row per drone: drone ID, signing key, firmware checksum, created, buyer email, status, username, password hash, write flag, login lock |
| `otps` | pending OTP per drone and purpose (only the hash of the code) |
| `sessions` | 30-day logins (only the hash of the token) |
| `recovery_grants` | "next login on this phone gets the key" after a recovery |
| `audit` | every security event (OTP sent, key delivered, login failed, ...) |
| `drones_readable`, `audit_readable` | views with readable times and no keys or hashes, for looking at the data |

The server creates the tables when it starts (safe to run again). Usernames are unique ignoring upper/lower case,
and the database itself refuses bad values (unknown status, key that is not 64 hex characters, ...).

## Rules it enforces

| Rule | Value |
|---|---|
| Drone record | created at the factory: drone ID, signing key, firmware checksum, date; buyer email linked at sale |
| Register | drone ID + matching email -> OTP -> username + password -> key + 30-day session |
| Already registered drone | cannot register again |
| Write flag | closed by default; opens only after a correct OTP; 5 minutes; only the phone that verified the OTP (one-time pass); closes right after a successful write |
| OTP | 6 digits, can be typed for 15 min after sending (slow email), then a fresh 5 min write window, 5 wrong tries max, resend once per minute, separate per purpose |
| Login | drone ID + username + password -> 30-day session. Phone without the key -> email OTP first |
| After forgot username/password | next login on the same phone (within 15 min) gets the key without a second OTP |
| Password reset | logs out all other phones |
| Login protection | 5 wrong passwords -> locked 15 minutes |
| Blocked drone | logins refused, sessions ended, app logs out at next online check |

## Set up PostgreSQL on your laptop (once)

1. Install PostgreSQL from https://www.postgresql.org/download/windows/ (the EDB installer). Remember the
   password you give the `postgres` user; keep port 5432. Stack Builder is not needed.
2. Install the Python driver:
   ```bash
   python -m pip install -r requirements.txt
   ```
3. Create the database user and the database (Git Bash; change `17` to your PostgreSQL version and put
   the `postgres` password from step 1 after `PGPASSWORD=`):
   ```bash
   PSQL="/c/Program Files/PostgreSQL/17/bin/psql.exe"
   PGPASSWORD='postgres-password' "$PSQL" -U postgres -c "CREATE USER vimaana PASSWORD 'vimaana-test'"
   PGPASSWORD='postgres-password' "$PSQL" -U postgres -c "CREATE DATABASE vimaana_gcs OWNER vimaana"
   ```

The server connects to `postgresql://vimaana:vimaana-test@localhost:5432/vimaana_gcs` by default. To use
another user, password or database, set it once per Git Bash window:

```bash
export VIMAANA_DATABASE_URL='postgresql://USER:PASSWORD@localhost:5432/DATABASE'
```

## Run it on your laptop

```bash
cd tools/vimaana_auth_server

# Factory step: create a test drone (prints its signing key - flash this into a TEST flight controller only)
python3 vimaana_auth_server.py add-drone --drone-id VT-TEST-0001 --email you@example.com

# Start the server (laptop and phone on the same Wi-Fi)
python3 vimaana_auth_server.py serve --host 0.0.0.0 --port 8000
```

Find the laptop's IP address (Windows: `ipconfig`, look for IPv4 Address, e.g. `192.168.1.20`).
On the phone, the login screen of a **test build** shows "Test server address": enter
`http://192.168.1.20:8000` and tap **Save**. Windows Firewall may ask to allow Python: allow it on private networks.

Other commands:

```bash
python3 vimaana_auth_server.py list                               # drones, owners, write flag
python3 vimaana_auth_server.py block --drone-id VT-TEST-0001      # stolen drone: ends all sessions
python3 vimaana_auth_server.py unblock --drone-id VT-TEST-0001
python3 vimaana_auth_server.py reset-db --yes                     # delete everything, start fresh
```

Look at the data with psql:

```bash
PGPASSWORD='vimaana-test' "$PSQL" -U vimaana -d vimaana_gcs -c "SELECT * FROM drones_readable"
PGPASSWORD='vimaana-test' "$PSQL" -U vimaana -d vimaana_gcs -c "SELECT * FROM audit_readable ORDER BY id DESC LIMIT 20"
```

## API (all POST, JSON, prefix /api/v1)

| Route | Body | Reply |
|---|---|---|
| `/register/start` | drone_id, email, device_id | otp_sent / 404 no_match / 409 already_registered |
| `/recover/start` | drone_id, email, purpose (username/password), device_id | otp_sent |
| `/otp/verify` | drone_id, purpose, otp, device_id | write_pass, write_expires_in (300) |
| `/register/complete` | drone_id, write_pass, username, password, device_id | session + signing_key |
| `/recover/complete` | drone_id, purpose, write_pass, username or password, device_id | updated |
| `/login` | drone_id, username, password, device_id, need_key | session, or status otp_required + login_ticket |
| `/login/verify` | drone_id, login_ticket, otp, device_id | session + signing_key |
| `/session/check` | (Authorization: Bearer token) | valid, or reason: expired / revoked / blocked |
| `/logout` | (Authorization: Bearer token) | logged_out |

## Tests

The tests wipe their database, so they use a separate one (never the main `vimaana_gcs`):

```bash
PGPASSWORD='postgres-password' "$PSQL" -U postgres -c "CREATE DATABASE vimaana_gcs_test OWNER vimaana"
python3 test_vimaana_auth_server.py -v        # every server rule (fake clock for 5 min / 15 min / 30 days)
```

Another test database can be given with `VIMAANA_TEST_DATABASE_URL`.

`app_logic_test/` builds the app's real `src/Vimaana/VimaanaAuthManager` and drives it against this server
(registration, offline restart, clock moved back, 30-day expiry, logout, new-phone OTP, recovery, blocked drone).
`login_ui_test/` runs the real `VimaanaLoginScreen.qml` with simple stand-ins for QGC controls and saves a
screenshot of every step. Both use the same test database and need Qt 6 development packages:

```bash
cmake -S app_logic_test -B /tmp/b1 && cmake --build /tmp/b1 && /tmp/b1/vimaana_auth_logic_test
cmake -S login_ui_test -B /tmp/b2 && cmake --build /tmp/b2 && QT_QPA_PLATFORM=offscreen /tmp/b2/vimaana_login_ui_test /tmp/screens
```
