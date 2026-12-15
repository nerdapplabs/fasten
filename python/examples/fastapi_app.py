"""
Minimal FastAPI service wired to fasten.

  - fasten.init() reading FASTEN_SERVICE_ID, FASTEN_NODE_ID and
    FASTEN_AUDIT_DSN.
  - One audit code (USER_CREATED) registered at startup.
  - RequestIDMiddleware mints / honours X-Request-ID per request.
  - APILogger pushes one api-log row per request (no extra wiring).
  - POST /users emits an audit row with the in-context request_id.
  - GET  /users/<id> emits a read-side audit row + a structured sys log.
  - The mountable /logs/{audit,sys,api} reader is wired under /logs.

Run:

    pip install './python[fastapi]' uvicorn
    export DEMO_READER_TOKEN="$(openssl rand -hex 16)"   # the reader's Bearer token
    FASTEN_SERVICE_ID=demo FASTEN_NODE_ID=host-01 \\
      FASTEN_AUDIT_DSN=sqlite:///./demo-audit.db \\
      uvicorn examples.fastapi_app:app --port 8000

    curl -X POST http://localhost:8000/users \\
         -H 'content-type: application/json' \\
         -d '{"email":"alice@example.com"}'
    curl http://localhost:8000/users/u-42
    # The reader needs the Bearer token; without DEMO_READER_TOKEN it answers 401.
    curl -H "authorization: Bearer $DEMO_READER_TOKEN" http://localhost:8000/logs/audit
"""
from __future__ import annotations

import hmac
import os

import fasten
from fasten.codes import register, Meta, Severity, RetentionClass
from fasten.shim.http import RequestIDMiddleware, APILogger
from fasten.reader import router as reader_router

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

# Code catalog, registered once at startup

register("user", {
    "USER_CREATED": Meta(
        domain="user", category="account", action="create",
        severity=Severity.INFO,
        description="New user account created",
        emitter="demo-svc",
        retention_class=RetentionClass.LONG,
    ),
    "USER_VIEWED": Meta(
        domain="user", category="account", action="view",
        severity=Severity.INFO,
        description="User profile read",
        emitter="demo-svc",
        retention_class=RetentionClass.SHORT,
    ),
})

# Reads FASTEN_SERVICE_ID / FASTEN_NODE_ID / FASTEN_AUDIT_DSN. "email" isn't
# in the default redact keys, so name it here. Passing extra_redact_keys
# means FASTEN_REDACT_KEYS is not read.
fasten.init(extra_redact_keys=["email"])

# Auth on the reader router.
# The reader endpoints return audit rows, tenant ids and queue stats, so put
# them behind your app's own auth (see docs §"Wire your existing auth").
# Replace require_admin with your real auth dependency.
_bearer = HTTPBearer(auto_error=False)
def require_admin(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> None:
    expected = os.environ.get("DEMO_READER_TOKEN")
    if not expected or creds is None or not hmac.compare_digest(
        creds.credentials.encode(), expected.encode()
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="reader requires Bearer token; set DEMO_READER_TOKEN env",
        )

app = FastAPI(title="fasten demo")
app.add_middleware(RequestIDMiddleware)                       # mints / honours X-Request-ID
app.add_middleware(APILogger, skip={"/health", "/metrics"})   # one api-log row per req
app.include_router(
    reader_router(dependencies=[Depends(require_admin)]),
    prefix="/logs",
)


@app.post("/users")
async def create_user(req: Request):
    body = await req.json()
    email = body.get("email", "")
    user_id = f"u-{abs(hash(email)) % 10_000:04d}"
    fasten.emit(
        code="USER_CREATED",
        target=user_id,
        actor="admin",                              # usually from auth
        detail={"email": email},                    # redacted: see extra_redact_keys
    )
    return {"user_id": user_id}


@app.get("/users/{user_id}")
def read_user(user_id: str):
    fasten.emit(code="USER_VIEWED", target=user_id, actor="admin")
    fasten.log.info("user_lookup", user_id=user_id, source="demo")
    return {"user_id": user_id, "exists": True}


@app.get("/health")
def health():
    return {"ok": True}


@app.on_event("shutdown")
def _shutdown():
    """Drain pending audit rows before the process exits."""
    fasten.flush(timeout=5.0)
