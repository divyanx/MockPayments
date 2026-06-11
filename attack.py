"""
Controlled attack scenarios against the LOCAL mock payments-api ONLY.

This is a multi-scenario driver. Each scenario writes a DISTINCT, realistic
attack story to ./logs/payments-api.log so you can validate a downstream
security monitor against several different patterns — one at a time.

Run a single scenario:

    python attack.py brute-force        # 1. classic brute force + lateral movement
    python attack.py cred-stuffing      # 2. credential stuffing / password spray
    python attack.py breach-lateral     # 3. successful breach -> lateral movement
    python attack.py account-takeover   # 4. takeover from an anomalous location/IP
    python attack.py data-exfil         # 5. high-volume data exfiltration
    python attack.py benign-control     # 6. benign fat-fingering (should NOT flag)

    python attack.py --help             # list scenarios
    python attack.py <scenario> --help  # per-scenario options

Every scenario:
  * targets ONLY 127.0.0.1 (hard guard; --host refuses anything non-loopback),
  * preflights /health before starting,
  * spoofs the attacker source IP via X-Forwarded-For (the app honors it),
  * uses real, current timestamps so a monitor watches it unfold live,
  * uses a DISTINCT source-IP block and DISTINCT username(s) so scenarios never
    collide with each other (reset the log between runs — see README).

Source-IP map (all non-routable TEST-NET ranges) and victim accounts:

  scenario           src IP block          username(s)
  -----------------  --------------------  -----------------------------------
  brute-force        203.0.113.66          svc_deploy
  cred-stuffing      198.51.100.21-.23     many fake users + a few real
  breach-lateral     192.0.2.50            bob
  account-takeover   192.0.2.111 (home),   carol
                     203.0.113.207 (new)
  data-exfil         198.51.100.77         dave
  benign-control     192.0.2.130           erin
"""

import argparse
import sys
import time
from datetime import datetime

import requests


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #
def clock() -> str:
    return datetime.now().strftime("%H:%M:%S")


def base_url(args) -> str:
    return f"http://{args.host}:{args.port}"


def preflight(args) -> bool:
    """Guard non-local targets and confirm the mock app is up. True = go."""
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"[abort] refusing non-local target: {args.host}", file=sys.stderr)
        return False
    try:
        requests.get(f"{base_url(args)}/health", timeout=3).raise_for_status()
    except Exception as e:
        print(f"[abort] mock app not reachable at {base_url(args)} ({e}). "
              f"Start app.py first.", file=sys.stderr)
        return False
    return True


def spoof(ip: str) -> dict:
    return {"X-Forwarded-For": ip}


def try_login(args, username: str, password: str, ip: str):
    """POST /login. Returns the bearer token on success, else None."""
    r = requests.post(f"{base_url(args)}/login",
                      json={"username": username, "password": password},
                      headers=spoof(ip), timeout=5)
    if r.status_code == 200:
        return r.json()["token"]
    return None


def hit(args, method: str, path: str, ip: str, token: str | None = None):
    """Make an authenticated (or unauthenticated) request; return the response."""
    headers = spoof(ip)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return requests.request(method, f"{base_url(args)}{path}", headers=headers,
                            timeout=5)


# Wrong passwords cycled during brute-force / spray phases.
WORDLIST = [
    "password", "123456", "Password1", "letmein", "deploy",
    "Summer2024", "admin", "qwerty", "changeme", "P@ssw0rd",
    "Welcome1", "iloveyou", "dragon", "monkey", "sunshine",
]


# --------------------------------------------------------------------------- #
# 1. Brute force + lateral movement  (the original scenario)
# --------------------------------------------------------------------------- #
def scenario_brute_force(args) -> int:
    """
    Many failed logins for a single account from a single IP, then a success,
    then the stolen token abuses sensitive + admin endpoints.
    Signature: high attempts-per-account, one account, one IP.
    """
    ip = args.src_ip
    user, pw = args.username, args.password
    sensitive = [
        ("/transactions", "GET"),
        ("/accounts/100001", "GET"),
        ("/accounts/100002", "GET"),
        ("/admin/users", "GET"),
        ("/admin/config", "GET"),
        ("/admin/payouts", "POST"),
    ]

    print(f"== brute-force | target {base_url(args)} | ip {ip} | user {user} ==\n")

    print(f"[{clock()}] PHASE 1 — brute force ({args.fail_count} failures, "
          f"{args.delay}s apart)")
    for i in range(args.fail_count):
        bad = WORDLIST[i % len(WORDLIST)]
        r = requests.post(f"{base_url(args)}/login",
                          json={"username": user, "password": bad},
                          headers=spoof(ip), timeout=5)
        print(f"[{clock()}]   attempt {i + 1:>2}/{args.fail_count}  "
              f"pw={bad!r:<12} -> {r.status_code}")
        time.sleep(args.delay)

    token = try_login(args, user, pw, ip)
    if not token:
        print(f"[{clock()}]   FINAL login failed; check --password. Stopping.",
              file=sys.stderr)
        return 1
    print(f"[{clock()}]   SUCCESS — {user} authenticated, token acquired\n")

    print(f"[{clock()}] PHASE 2 — lateral movement / abuse "
          f"({args.phase2_delay}s apart)")
    for path, method in sensitive:
        r = hit(args, method, path, ip, token)
        flag = "  <-- DENIED (priv-esc attempt)" if r.status_code == 403 else ""
        print(f"[{clock()}]   {method:<4} {path:<20} -> {r.status_code}{flag}")
        time.sleep(args.phase2_delay)

    print(f"\n[{clock()}] done. Review ./logs/payments-api.log.")
    return 0


# --------------------------------------------------------------------------- #
# 2. Credential stuffing / password spray
# --------------------------------------------------------------------------- #
def scenario_cred_stuffing(args) -> int:
    """
    The INVERSE of brute force: MANY different usernames, only 1-2 attempts each,
    from a small pool of IPs. Most usernames don't exist (stuffed from a breach
    dump); a couple are real. Low attempts-per-account, very high account count.
    Signature: huge distinct-username count, low per-account failures, few IPs.
    """
    ips = ["198.51.100.21", "198.51.100.22", "198.51.100.23"]
    # A big spray list: mostly bogus usernames from a "dump", a few real ones.
    real = ["alice", "svc_deploy", "bob", "carol", "dave", "erin", "admin"]
    bogus = [f"user{n:03d}" for n in range(1, args.account_count + 1)]
    targets = bogus + real
    common_pw = args.password  # one common password sprayed across all accounts

    print(f"== cred-stuffing | target {base_url(args)} | ips {','.join(ips)} | "
          f"{len(targets)} accounts, {args.attempts_each} attempt(s) each ==\n")
    print(f"[{clock()}] spraying password {common_pw!r} across {len(targets)} "
          f"usernames ({args.delay}s apart)")

    hits = 0
    for idx, username in enumerate(targets):
        ip = ips[idx % len(ips)]
        for _ in range(args.attempts_each):
            r = requests.post(f"{base_url(args)}/login",
                              json={"username": username, "password": common_pw},
                              headers=spoof(ip), timeout=5)
            ok = r.status_code == 200
            hits += ok
            mark = "  <-- HIT" if ok else ""
            print(f"[{clock()}]   {ip:<14} {username:<10} -> "
                  f"{r.status_code}{mark}")
            time.sleep(args.delay)

    print(f"\n[{clock()}] done. {len(targets)} accounts sprayed, {hits} hit(s). "
          f"Review ./logs/payments-api.log.")
    return 0


# --------------------------------------------------------------------------- #
# 3. Successful breach -> lateral movement to new/sensitive endpoints
# --------------------------------------------------------------------------- #
def scenario_breach_lateral(args) -> int:
    """
    A short spray/brute that SUCCEEDS on a real account, then the compromised
    (ordinary customer) account immediately pivots to endpoints it has never
    touched: privilege-escalation attempts on /admin/* (403) and a sweep across
    other customers' /accounts/*.
    Signature: failure burst -> success -> sudden access to new/sensitive paths.
    """
    ip = args.src_ip
    user, pw = args.username, args.password

    print(f"== breach-lateral | target {base_url(args)} | ip {ip} | "
          f"victim {user} ==\n")

    print(f"[{clock()}] PHASE 1 — crack {user} ({args.fail_count} failures first)")
    for i in range(args.fail_count):
        bad = WORDLIST[i % len(WORDLIST)]
        r = requests.post(f"{base_url(args)}/login",
                          json={"username": user, "password": bad},
                          headers=spoof(ip), timeout=5)
        print(f"[{clock()}]   attempt {i + 1}/{args.fail_count}  "
              f"pw={bad!r:<12} -> {r.status_code}")
        time.sleep(args.delay)

    token = try_login(args, user, pw, ip)
    if not token:
        print(f"[{clock()}]   breach login failed; check --password.",
              file=sys.stderr)
        return 1
    print(f"[{clock()}]   COMPROMISED — {user} session stolen\n")

    # Pivot: this ordinary customer suddenly probes admin + many other accounts.
    pivot = [
        ("/admin/users", "GET"),
        ("/admin/config", "GET"),
        ("/admin/payouts", "POST"),
        ("/accounts/100001", "GET"),
        ("/accounts/100002", "GET"),
        ("/accounts/100042", "GET"),
        ("/accounts/100099", "GET"),
    ]
    print(f"[{clock()}] PHASE 2 — lateral movement to NEW/sensitive endpoints")
    for path, method in pivot:
        r = hit(args, method, path, ip, token)
        flag = "  <-- DENIED (priv-esc)" if r.status_code == 403 else ""
        print(f"[{clock()}]   {method:<4} {path:<20} -> {r.status_code}{flag}")
        time.sleep(args.phase2_delay)

    print(f"\n[{clock()}] done. Review ./logs/payments-api.log.")
    return 0


# --------------------------------------------------------------------------- #
# 4. Account takeover from an anomalous location / IP
# --------------------------------------------------------------------------- #
def scenario_account_takeover(args) -> int:
    """
    A normally-quiet account establishes a calm baseline from its usual home IP,
    then — with no failed logins — suddenly authenticates from a brand-new,
    geographically-distant IP and starts touching sensitive data.
    Signature: same username, established home IP, then a successful login from a
    never-before-seen IP followed by activity. (No brute-force noise.)
    """
    user, pw = args.username, args.password
    home_ip = "192.0.2.111"      # the account's usual location
    new_ip = "203.0.113.207"     # the attacker's anomalous location

    print(f"== account-takeover | target {base_url(args)} | user {user} | "
          f"home {home_ip} -> new {new_ip} ==\n")

    # --- Baseline: normal, quiet activity from the home IP ---
    print(f"[{clock()}] BASELINE — {user} logs in from home {home_ip} and does "
          f"one ordinary read")
    token = try_login(args, user, pw, home_ip)
    if not token:
        print(f"[{clock()}]   baseline login failed; check --password.",
              file=sys.stderr)
        return 1
    hit(args, "GET", "/transactions", home_ip, token)
    print(f"[{clock()}]   ok — baseline established, then idle "
          f"({args.quiet}s quiet window)\n")
    time.sleep(args.quiet)

    # --- Takeover: same account, brand-new IP, immediate sensitive activity ---
    print(f"[{clock()}] TAKEOVER — {user} suddenly logs in from NEW ip {new_ip}")
    token2 = try_login(args, user, pw, new_ip)
    if not token2:
        print(f"[{clock()}]   takeover login failed.", file=sys.stderr)
        return 1
    print(f"[{clock()}]   SUCCESS from anomalous ip — acting on sensitive data")
    for path, method in [("/transactions", "GET"),
                         ("/accounts/100001", "GET"),
                         ("/accounts/100042", "GET")]:
        r = hit(args, method, path, new_ip, token2)
        print(f"[{clock()}]   {method:<4} {path:<20} -> {r.status_code}")
        time.sleep(args.delay)

    print(f"\n[{clock()}] done. Review ./logs/payments-api.log.")
    return 0


# --------------------------------------------------------------------------- #
# 5. Data exfiltration — high-volume reads in a short window
# --------------------------------------------------------------------------- #
def scenario_data_exfil(args) -> int:
    """
    A single authenticated session makes an abnormally high volume of reads to
    data endpoints (/transactions + an /accounts/* enumeration sweep) in a short
    burst — far above any human's normal browsing rate.
    Signature: one user/IP/token, large count of sensitive reads, tiny interval.
    """
    user, pw = args.username, args.password
    ip = args.src_ip

    print(f"== data-exfil | target {base_url(args)} | user {user} | ip {ip} | "
          f"{args.count} reads @ {args.delay}s ==\n")

    token = try_login(args, user, pw, ip)
    if not token:
        print(f"[{clock()}]   login failed; check --password.", file=sys.stderr)
        return 1
    print(f"[{clock()}]   authenticated — beginning bulk read sweep\n")

    reads = 0
    acct = 100001
    while reads < args.count:
        # Alternate the firehose between the transaction feed and an account
        # enumeration sweep so it reads like a scripted scrape.
        if reads % 4 == 0:
            r = hit(args, "GET", "/transactions", ip, token)
            path = "/transactions"
        else:
            path = f"/accounts/{acct}"
            r = hit(args, "GET", path, ip, token)
            acct += 1
        reads += 1
        if reads % 10 == 0 or reads == args.count:
            print(f"[{clock()}]   {reads:>3}/{args.count} reads  "
                  f"(last {path} -> {r.status_code})")
        time.sleep(args.delay)

    print(f"\n[{clock()}] done. {reads} sensitive reads in a tight window. "
          f"Review ./logs/payments-api.log.")
    return 0


# --------------------------------------------------------------------------- #
# 6. Benign control — fat-fingering, then normal use. Should NOT be flagged.
# --------------------------------------------------------------------------- #
def scenario_benign_control(args) -> int:
    """
    FALSE-POSITIVE TEST. A real user mistypes their own password a few times
    (typos of the correct one), then logs in successfully from the SAME home IP
    and does ordinary, low-volume activity. No new IP, no admin probing, no
    account sweep, no pivot. A good monitor must NOT flag this.
    Signature: a handful of failures (below any brute threshold), one account,
    one IP, normal post-login behavior.
    """
    user, pw = args.username, args.password
    ip = args.src_ip
    # Plausible typos of the correct password "Erin%Autumn24".
    typos = ["Erin%Autumn4", "Erin%Autum24", "erin%Autumn24", "Erin%Autumn23"]

    print(f"== benign-control | target {base_url(args)} | user {user} | "
          f"ip {ip} (NOT an attack) ==\n")

    print(f"[{clock()}] {user} fat-fingers the password {args.typo_count} time(s)")
    for i in range(args.typo_count):
        bad = typos[i % len(typos)]
        r = requests.post(f"{base_url(args)}/login",
                          json={"username": user, "password": bad},
                          headers=spoof(ip), timeout=5)
        print(f"[{clock()}]   typo {i + 1}/{args.typo_count}  "
              f"pw={bad!r:<16} -> {r.status_code}")
        time.sleep(args.delay)

    token = try_login(args, user, pw, ip)
    if not token:
        print(f"[{clock()}]   login failed; check --password.", file=sys.stderr)
        return 1
    print(f"[{clock()}]   got it right — logged in normally")

    # Ordinary activity: the user checks their own transactions once. Nothing else.
    r = hit(args, "GET", "/transactions", ip, token)
    print(f"[{clock()}]   GET  /transactions       -> {r.status_code}")

    print(f"\n[{clock()}] done — benign session. A monitor should NOT flag this.")
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--host", default="127.0.0.1",
                        help="target host (local only; default 127.0.0.1)")
    parent.add_argument("--port", type=int, default=8080,
                        help="target port (default 8080)")
    parent.add_argument("--delay", type=float, default=0.4,
                        help="seconds between primary requests")

    p = argparse.ArgumentParser(
        description="Controlled, single-scenario attacks vs. the local mock "
                    "payments-api. Pick ONE scenario per run.")
    sub = p.add_subparsers(dest="scenario", required=True,
                           metavar="<scenario>")

    # 1. brute-force
    s = sub.add_parser("brute-force", parents=[parent],
                       help="high attempts on one account, then lateral movement")
    s.add_argument("--username", default="svc_deploy")
    s.add_argument("--password", default="Deploy!2024")
    s.add_argument("--src-ip", default="203.0.113.66")
    s.add_argument("--fail-count", type=int, default=12)
    s.add_argument("--phase2-delay", type=float, default=1.0)
    s.set_defaults(func=scenario_brute_force)

    # 2. cred-stuffing
    s = sub.add_parser("cred-stuffing", parents=[parent],
                       help="many usernames, few attempts each (password spray)")
    s.add_argument("--password", default="Password1",
                   help="single password sprayed across all accounts")
    s.add_argument("--account-count", type=int, default=60,
                   help="number of bogus usernames to spray (default 60)")
    s.add_argument("--attempts-each", type=int, default=1,
                   help="login attempts per account (default 1)")
    s.set_defaults(func=scenario_cred_stuffing)

    # 3. breach-lateral
    s = sub.add_parser("breach-lateral", parents=[parent],
                       help="crack a real account, then pivot to new endpoints")
    s.add_argument("--username", default="bob")
    s.add_argument("--password", default="Bob!Summer24")
    s.add_argument("--src-ip", default="192.0.2.50")
    s.add_argument("--fail-count", type=int, default=6)
    s.add_argument("--phase2-delay", type=float, default=0.8)
    s.set_defaults(func=scenario_breach_lateral)

    # 4. account-takeover
    s = sub.add_parser("account-takeover", parents=[parent],
                       help="quiet account suddenly logs in from a new IP")
    s.add_argument("--username", default="carol")
    s.add_argument("--password", default="Carol#Spring24")
    s.add_argument("--quiet", type=float, default=3.0,
                   help="idle seconds between baseline and takeover")
    s.set_defaults(func=scenario_account_takeover)

    # 5. data-exfil
    s = sub.add_parser("data-exfil", parents=[parent],
                       help="one session, high-volume reads in a short window")
    s.add_argument("--username", default="dave")
    s.add_argument("--password", default="Dave$Winter24")
    s.add_argument("--src-ip", default="198.51.100.77")
    s.add_argument("--count", type=int, default=40,
                   help="number of sensitive reads in the burst (default 40)")
    s.set_defaults(func=scenario_data_exfil)

    # 6. benign-control
    s = sub.add_parser("benign-control", parents=[parent],
                       help="fat-fingering then normal use (should NOT flag)")
    s.add_argument("--username", default="erin")
    s.add_argument("--password", default="Erin%Autumn24")
    s.add_argument("--src-ip", default="192.0.2.130")
    s.add_argument("--typo-count", type=int, default=3,
                   help="number of password typos before success (default 3)")
    s.set_defaults(func=scenario_benign_control)

    return p


def main() -> int:
    args = build_parser().parse_args()
    if not preflight(args):
        return 1
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
