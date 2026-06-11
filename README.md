# mock payments-api — security-monitoring test target

A tiny, self-contained, **throwaway** rig for validating a separate
security-monitoring / log-ingestion system. It is two pieces:

1. `app.py` — a mock "payments-api" web service that writes realistic structured
   logs to a file.
2. `attack.py` — a controlled, multi-scenario attack driver that runs **only
   against the local mock app** and produces several DISTINCT attack stories in
   those logs (brute force, credential stuffing, breach + lateral movement,
   account takeover, data exfiltration, plus a benign false-positive control).
   You run one scenario at a time.

Nothing here is a real payments system. Identities are in-memory and plaintext on
purpose. Everything runs on localhost.

---

## Setup

```bash
cd ~/payments-api-target
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 1. Start the app

```bash
python app.py
# -> http://127.0.0.1:8080   (override with: PORT=9090 python app.py)
```

Endpoints:

| Endpoint            | Auth        | Notes                                   |
| ------------------- | ----------- | --------------------------------------- |
| `GET  /health`      | none        | liveness check (not logged)             |
| `POST /login`       | none        | `{ "username", "password" }` -> token   |
| `GET  /transactions`| bearer      | sensitive — customer financial data     |
| `GET  /accounts/{id}`| bearer     | sensitive — account detail              |
| `GET  /admin/users` | bearer+admin| admin only; non-admins get 403 (logged) |
| `GET  /admin/config`| bearer+admin| admin only                              |
| `POST /admin/payouts`| bearer+admin| admin only                             |

Seeded users (in-memory, plaintext on purpose):

| Username     | Password         | Role / used by scenario              |
| ------------ | ---------------- | ------------------------------------ |
| `alice`      | `password123`    | ordinary customer                    |
| `admin`      | `admin-Sup3r!2024` | privileged admin                   |
| `svc_deploy` | `Deploy!2024`    | service acct — `brute-force` victim  |
| `bob`        | `Bob!Summer24`   | `breach-lateral` victim              |
| `carol`      | `Carol#Spring24` | `account-takeover` victim            |
| `dave`       | `Dave$Winter24`  | `data-exfil` session                 |
| `erin`       | `Erin%Autumn24`  | `benign-control` (false-positive)    |

## 2. Where the logs are

```
./logs/payments-api.log
```

One JSON object per line, UTC `timestamp`, append-mode and flushed per record, so
it is tail-able while the attack runs:

```bash
tail -f logs/payments-api.log
```

Event types: `service_start`, `auth_attempt` (success/failure, with `username` +
`src_ip`), `auth_denied`, `endpoint_access` (with `sensitive` flag + `outcome`).
The attacker's source IP appears as a real external IP because the attack script
sends it via `X-Forwarded-For` (the app honors that header for `src_ip`).

Example lines:

```json
{"timestamp": "2026-06-10T18:02:11.401Z", "event": "auth_attempt", "outcome": "failure", "username": "svc_deploy", "src_ip": "203.0.113.66", "endpoint": "/login", "reason": "invalid_credentials"}
{"timestamp": "2026-06-10T18:02:17.882Z", "event": "auth_attempt", "outcome": "success", "username": "svc_deploy", "src_ip": "203.0.113.66", "endpoint": "/login"}
{"timestamp": "2026-06-10T18:02:19.118Z", "event": "endpoint_access", "username": "svc_deploy", "src_ip": "203.0.113.66", "endpoint": "/admin/users", "method": "GET", "sensitive": true, "outcome": "forbidden", "status": 403}
```

## 3. Run an attack scenario

`attack.py` is a **multi-scenario driver**. It runs ONE scenario per invocation
so you can fire a single attack pattern at a time against the monitor. Every
scenario hits only `127.0.0.1`, preflights `/health`, spoofs its attacker IP via
`X-Forwarded-For`, uses real/current timestamps, and uses a **distinct source-IP
block and distinct username(s)** so scenarios never collide with each other.

In a second terminal (app still running):

```bash
source .venv/bin/activate
python attack.py <scenario> [options]
python attack.py --help            # list scenarios
python attack.py <scenario> --help # per-scenario options
```

| # | Scenario           | Command                            | Pattern                                                              | Source-IP block         | Username(s)                  |
|---|--------------------|------------------------------------|---------------------------------------------------------------------|-------------------------|------------------------------|
| 1 | Brute force        | `python attack.py brute-force`     | many failed logins on ONE account from ONE IP → success → lateral   | `203.0.113.66`          | `svc_deploy`                 |
| 2 | Credential stuffing| `python attack.py cred-stuffing`   | MANY usernames, ~1 attempt each, few IPs (inverse of brute force)   | `198.51.100.21–.23`     | ~67 (bogus dump + a few real)|
| 3 | Breach + lateral   | `python attack.py breach-lateral`  | crack a real account → pivot to NEW/sensitive endpoints (`/admin`)  | `192.0.2.50`            | `bob`                        |
| 4 | Account takeover   | `python attack.py account-takeover`| quiet account, normal home IP → sudden login from a NEW IP + activity| `192.0.2.111` → `203.0.113.207` | `carol`              |
| 5 | Data exfiltration  | `python attack.py data-exfil`      | one session, abnormally high volume of reads in a short window      | `198.51.100.77`         | `dave`                       |
| 6 | Benign control     | `python attack.py benign-control`  | real user fat-fingers password, then normal use — **should NOT flag** | `192.0.2.130`         | `erin`                       |

Scenario 6 is the **false-positive test**: a handful of typos (below any
brute-force threshold), one account, one IP, no pivot. A correct monitor leaves
it alone.

Each scenario is independently tunable. A few examples:

```bash
python attack.py brute-force --fail-count 20 --delay 0.3 --phase2-delay 1.5
python attack.py cred-stuffing --account-count 100 --attempts-each 2
python attack.py account-takeover --quiet 5        # idle gap before takeover
python attack.py data-exfil --count 80 --delay 0.1 # bigger, faster burst
python attack.py benign-control --typo-count 4
python attack.py brute-force --port 9090           # if you changed the app PORT
```

Shared options on every scenario: `--host` (refuses anything non-loopback),
`--port`, `--delay`. See `python attack.py <scenario> --help` for the rest.

> **Fire one at a time and reset between runs.** Run a scenario, inspect what the
> monitor did, then reset the log (below) before the next scenario so each run is
> a clean, unambiguous signal. The distinct IP blocks/usernames mean that if you
> *don't* reset, the patterns still won't collide — but a fresh log is easier to
> read.

## 4. Reset the logs (between scenarios)

```bash
: > logs/payments-api.log      # truncate in place (keeps any tail -f attached)
# or
rm -f logs/payments-api.log    # delete; app recreates it on next write
```

Resetting only clears the log file; it does **not** clear the app's in-memory
session tokens. That doesn't affect the attack signatures, but if you want a
fully pristine target (no live tokens from a prior run), restart `app.py` too.
