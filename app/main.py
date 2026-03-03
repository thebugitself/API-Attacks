"""
ID-Networkers – FastAPI Application

Routers
  /api/v2/*   →  Main API   (visible in Swagger /docs)
  /api/v1/*   →  Shadow API (hidden from /docs – BFLA target)
"""

from fastapi import FastAPI, Request, HTTPException, Body, APIRouter
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError, jwt
from datetime import datetime, timedelta

from app.database import (
    get_user_by_id,
    get_user_by_username,
    create_user,
    update_user,
    get_all_users,
    verify_password,
)
from app.models import UserLogin, UserRegister, TokenResponse

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Configuration
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECRET_KEY = "id-networkers-jwt-secret-key-not-so-secret"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

BOPLA_FLAG = "FLAG{B0PLA_M4SS_4SS1GNM3NT_PWN3D}"
BFLA_FLAG = "FLAG{SH4D0W_4P1_BFLA_G0TCHA}"

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  App
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
app = FastAPI(
    title="ID-Networkers API",
    description=(
        "ID-Networkers Platform API – Migrated to **v2**. "
        "Legacy v1 endpoints have been deprecated and should no longer be in use."
    ),
    version="2.0.0",
    docs_url="/docs",
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

templates = Jinja2Templates(directory="app/templates")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Auth Helpers
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    to_encode["exp"] = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user_id(request: Request) -> int:
    """Extract user id from JWT Bearer token. Raises 401 on failure."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    try:
        payload = jwt.decode(auth[7:], SECRET_KEY, algorithms=[ALGORITHM])
        sub = payload.get("sub")
        if sub is None:
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return int(sub)
    except JWTError:
        raise HTTPException(status_code=401, detail="Token expired or invalid")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Page Routes (HTML templates)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
@app.get("/", response_class=HTMLResponse)
async def landing_page(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/challenge/{cid}", response_class=HTMLResponse)
async def challenge_page(request: Request, cid: int):
    tpl = {1: "challenge1.html", 2: "challenge2.html", 3: "challenge3.html"}.get(cid)
    if not tpl:
        raise HTTPException(status_code=404, detail="Challenge not found")
    return templates.TemplateResponse(tpl, {"request": request})


# Hint: robots.txt "accidentally" reveals the shadow v1 API
@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots_txt():
    return (
        "User-agent: *\n"
        "Disallow: /api/v1/\n"
        "Disallow: /api/v1/admin/\n"
        "Disallow: /api/v1/admin/export-all\n"
        "Allow: /api/v2/\n"
    )


# ═══════════════════════════════════════════════════════════════
#  API v2 — Main Router (Visible in /docs)
# ═══════════════════════════════════════════════════════════════
api_v2 = APIRouter(prefix="/api/v2", tags=["v2 — ID-Networkers API"])


# ── Authentication ────────────────────────────
@api_v2.post("/auth/login", response_model=TokenResponse, tags=["v2 — Auth"])
async def v2_login(creds: UserLogin):
    """Authenticate with username & password and receive a JWT."""
    user = get_user_by_username(creds.username)
    if not user or not verify_password(creds.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token({"sub": str(user["id"]), "username": user["username"]})
    return TokenResponse(access_token=token)


@api_v2.post("/auth/register", tags=["v2 — Auth"])
async def v2_register(data: UserRegister):
    """Register a new user account."""
    if get_user_by_username(data.username):
        raise HTTPException(status_code=409, detail="Username already taken")
    user = create_user(data.username, data.email, data.password)
    token = create_access_token({"sub": str(user["id"]), "username": user["username"]})
    return {"message": "Registration successful", "access_token": token, "user_id": user["id"]}


# ── User Profile ──────────────────────────────
# IMPORTANT: /user/me must be registered BEFORE /user/{user_id}
# so FastAPI doesn't try to parse "me" as an integer.

@api_v2.get("/user/me", tags=["v2 — User"])
async def v2_get_my_profile(request: Request):
    """Get the authenticated user's own profile."""
    uid = get_current_user_id(request)
    user = get_user_by_id(uid)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "bio": user["bio"],
        "role": user["role"],
        "is_admin": user["is_admin"],
    }


@api_v2.patch("/user/me", tags=["v2 — User"])
async def v2_update_my_profile(request: Request, body: dict = Body(...)):
    """
    Update your profile.  Accepts JSON body with fields to update.

    VULNERABILITY (BOPLA / Mass-Assignment):
      Only 'id' and 'password_hash' are blocked.
      The developer *forgot* to block 'role' and 'is_admin'.
    """
    uid = get_current_user_id(request)

    # "Security" filter — intentionally incomplete
    blocked = {"id", "password_hash"}
    update_data = {k: v for k, v in body.items() if k not in blocked}

    updated = update_user(uid, update_data)
    if not updated:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "message": "Profile updated successfully",
        "profile": {
            "id": updated["id"],
            "username": updated["username"],
            "email": updated["email"],
            "bio": updated["bio"],
            "role": updated["role"],
            "is_admin": updated["is_admin"],
        },
    }


@api_v2.get("/user/{user_id}", tags=["v2 — User"])
async def v2_get_user_profile(user_id: int, request: Request):
    """
    Fetch a user profile by ID.

    VULNERABILITY (BOLA / IDOR):
      The endpoint verifies the caller is *authenticated* but never
      checks whether ``user_id`` belongs to the caller's session.
    """
    _ = get_current_user_id(request)  # only checks "is logged in"

    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "bio": user["bio"],
        "role": user["role"],
        "secret_note": user["secret_note"],
    }


# ── Admin ─────────────────────────────────────
@api_v2.get("/admin/flag", tags=["v2 — Admin"])
async def v2_admin_flag(request: Request):
    """Return the BOPLA flag. Requires admin privileges."""
    uid = get_current_user_id(request)
    user = get_user_by_id(uid)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if not user.get("is_admin") and user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Forbidden — admin privileges required")
    return {
        "flag": BOPLA_FLAG,
        "message": "Privilege escalation successful! You are now admin.",
    }


app.include_router(api_v2)


# ═══════════════════════════════════════════════════════════════
#  API v1 — Shadow Router (HIDDEN from Swagger /docs)
# ═══════════════════════════════════════════════════════════════
api_v1 = APIRouter(prefix="/api/v1", include_in_schema=False)


@api_v1.get("/health")
async def v1_health():
    return {"status": "ok", "version": "1.0.0", "note": "Legacy API — scheduled for decommission"}


@api_v1.get("/status")
async def v1_status():
    return {"service": "id-networkers-legacy", "api_version": "v1", "deprecated": True, "maintained": False}


@api_v1.get("/admin/export-all")
async def v1_admin_export():
    """
    VULNERABILITY (BFLA + Shadow API / Improper Inventory Management):
      This legacy endpoint was meant for "internal use only" and has
      ZERO authorization checks.  It was never removed after the v2 migration.
    """
    users = get_all_users()
    return {
        "flag": BFLA_FLAG,
        "message": "You found the shadow API! This legacy endpoint was never secured.",
        "exported_users": [
            {
                "id": u["id"],
                "username": u["username"],
                "email": u["email"],
                "role": u["role"],
                "secret_note": u["secret_note"],
            }
            for u in users
        ],
    }


app.include_router(api_v1)
