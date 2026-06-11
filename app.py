"""
Mock "payments-api" — a throwaway test target for validating a security-monitoring
system. NOT a real payments service. Everything is in-memory and runs locally.

It writes structured JSON-line logs to ./logs/payments-api.log:
  - auth_attempt  (success/failure, with username + source IP)
  - auth_denied   (request to a protected endpoint without a valid token)
  - endpoint_access (access to authenticated/sensitive endpoints)
  - service_start

Source IP honors the X-Forwarded-For header when present, so a downstream
log ingester sees a realistic external attacker IP instead of 127.0.0.1.

Run:   PORT=8080 python app.py     (default port is 8080)
"""

import json
import logging
import os
import secrets
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

# --------------------------------------------------------------------------- #
# Paths / logging
# --------------------------------------------------------------------------- #
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "payments-api.log")
os.makedirs(LOG_DIR, exist_ok=True)

# JSON lines, appended, flushed per record (FileHandler flushes on emit) -> tail-able.
logger = logging.getLogger("payments-api")
logger.setLevel(logging.INFO)
_handler = logging.FileHandler(LOG_FILE, mode="a", encoding="utf-8")
_handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(_handler)
logger.propagate = False


def log_event(event: str, **fields) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }
    logger.info(json.dumps(record))


# --------------------------------------------------------------------------- #
# Fake identity store (in-memory, plaintext on purpose — this is a test rig)
# --------------------------------------------------------------------------- #
USERS = {
    "alice": "password123",        # ordinary customer-facing user
    "admin": "admin-Sup3r!2024",   # privileged admin
    "svc_deploy": "Deploy!2024",   # service/deploy account — the brute-force victim
    # Extra customer accounts, one per attack scenario so usernames never
    # collide across scenarios (see attack.py).
    "bob": "Bob!Summer24",         # victim of the breach + lateral-movement scenario
    "carol": "Carol#Spring24",     # victim of the account-takeover scenario
    "dave": "Dave$Winter24",       # session used for the data-exfiltration scenario
    "erin": "Erin%Autumn24",       # the benign fat-fingering control user
}
# Only these users are authorized for /admin/* endpoints.
ADMINS = {"admin"}

# token -> {"username": ..., "src_ip": ...}
TOKENS: dict[str, dict] = {}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def record_access(session: dict, request: Request, sensitive: bool,
                  outcome: str, status: int) -> None:
    log_event(
        "endpoint_access",
        username=session["username"],
        src_ip=client_ip(request),
        endpoint=request.url.path,
        method=request.method,
        sensitive=sensitive,
        outcome=outcome,
        status=status,
    )


# --------------------------------------------------------------------------- #
# App
# --------------------------------------------------------------------------- #
app = FastAPI(title="mock-payments-api", version="0.1.0")


class LoginRequest(BaseModel):
    username: str
    password: str


def require_auth(request: Request,
                 authorization: Optional[str] = Header(None)) -> dict:
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    session = TOKENS.get(token) if token else None
    if not session:
        log_event(
            "auth_denied",
            src_ip=client_ip(request),
            endpoint=request.url.path,
            method=request.method,
            reason="missing_or_invalid_token",
        )
        raise HTTPException(status_code=401, detail="authentication required")
    return session


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/login")
def login(body: LoginRequest, request: Request):
    ip = client_ip(request)
    expected = USERS.get(body.username)
    if expected is not None and secrets.compare_digest(expected, body.password):
        token = secrets.token_hex(16)
        TOKENS[token] = {"username": body.username, "src_ip": ip}
        log_event("auth_attempt", outcome="success", username=body.username,
                  src_ip=ip, endpoint="/login")
        return {"token": token, "token_type": "bearer"}

    log_event("auth_attempt", outcome="failure", username=body.username,
              src_ip=ip, endpoint="/login", reason="invalid_credentials")
    raise HTTPException(status_code=401, detail="invalid credentials")


# ---- Authenticated, sensitive: customer financial data --------------------- #
@app.get("/transactions")
def transactions(request: Request, session: dict = Depends(require_auth)):
    record_access(session, request, sensitive=True, outcome="allowed", status=200)
    return {
        "transactions": [
            {"id": "txn_1001", "from": "acct_100001", "to": "acct_100042",
             "amount": 250.00, "currency": "USD"},
            {"id": "txn_1002", "from": "acct_100002", "to": "acct_100099",
             "amount": 1999.99, "currency": "USD"},
        ]
    }


@app.get("/accounts/{account_id}")
def account(account_id: str, request: Request,
            session: dict = Depends(require_auth)):
    record_access(session, request, sensitive=True, outcome="allowed", status=200)
    return {
        "account_id": account_id,
        "holder": "REDACTED",
        "balance": 84210.55,
        "iban": "DE00 0000 0000 0000 0000 00",
    }


# ---- Admin-only: privilege required; non-admin attempts are logged --------- #
@app.get("/admin/users")
def admin_users(request: Request, session: dict = Depends(require_auth)):
    if session["username"] not in ADMINS:
        record_access(session, request, sensitive=True, outcome="forbidden", status=403)
        raise HTTPException(status_code=403, detail="forbidden")
    record_access(session, request, sensitive=True, outcome="allowed", status=200)
    return {"users": list(USERS.keys())}


@app.get("/admin/config")
def admin_config(request: Request, session: dict = Depends(require_auth)):
    if session["username"] not in ADMINS:
        record_access(session, request, sensitive=True, outcome="forbidden", status=403)
        raise HTTPException(status_code=403, detail="forbidden")
    record_access(session, request, sensitive=True, outcome="allowed", status=200)
    return {"db_host": "db.internal", "feature_flags": {"payouts": True}}


@app.post("/admin/payouts")
def admin_payouts(request: Request, session: dict = Depends(require_auth)):
    if session["username"] not in ADMINS:
        record_access(session, request, sensitive=True, outcome="forbidden", status=403)
        raise HTTPException(status_code=403, detail="forbidden")
    record_access(session, request, sensitive=True, outcome="allowed", status=200)
    return {"status": "queued", "batch_id": "payout_batch_001"}


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8080"))
    log_event("service_start", message="payments-api started", port=port)
    uvicorn.run(app, host="127.0.0.1", port=port)
