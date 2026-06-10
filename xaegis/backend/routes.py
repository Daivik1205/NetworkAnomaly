"""Protected demo backend routes.

These endpoints exist purely to give the gateway realistic traffic. Honeypot
routes return tempting decoy data so an attacker believes the probe worked — but
in practice the gateway will almost always have already blocked the request.
"""
from __future__ import annotations

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from xaegis.backend import auth, data

router = APIRouter()


class LoginBody(BaseModel):
    username: str = ""
    password: str = ""


class SearchBody(BaseModel):
    query: str = ""


class FeedbackBody(BaseModel):
    name: str = ""
    message: str = ""
    rating: int = 5


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
@router.post("/auth/login")
async def login(body: LoginBody):
    user = auth.authenticate(body.username, body.password)
    if not user:
        return JSONResponse(status_code=401, content={"detail": "Invalid credentials"})
    return {"token": auth.create_token(body.username), "role": user["role"], "name": user["name"]}


@router.get("/auth/profile")
async def profile(authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    claims = auth.verify_token(token)
    if not claims:
        return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
    return {"username": claims["sub"], "role": claims["role"], "name": claims["name"]}


# --------------------------------------------------------------------------- #
# Products
# --------------------------------------------------------------------------- #
@router.get("/products")
async def list_products():
    return {"products": data.PRODUCTS, "count": len(data.PRODUCTS)}


@router.get("/products/{pid}")
async def get_product(pid: int):
    product = data.find_product(pid)
    if not product:
        return JSONResponse(status_code=404, content={"detail": "Product not found"})
    return product


@router.post("/search")
async def search(body: SearchBody):
    results = data.search_products(body.query)
    return {"query": body.query, "results": results, "count": len(results)}


# --------------------------------------------------------------------------- #
# Feedback
# --------------------------------------------------------------------------- #
@router.post("/feedback")
async def feedback(body: FeedbackBody):
    return {"status": "received", "message": "Thank you for your feedback!", "rating": body.rating}


# --------------------------------------------------------------------------- #
# Admin (require an admin JWT)
# --------------------------------------------------------------------------- #
def _require_admin(authorization: str):
    token = authorization.replace("Bearer ", "").strip()
    claims = auth.verify_token(token)
    if not claims:
        return None, JSONResponse(status_code=401, content={"detail": "Unauthorized"})
    if claims.get("role") != "admin":
        return None, JSONResponse(status_code=403, content={"detail": "Forbidden"})
    return claims, None


@router.get("/admin/users")
async def admin_users(authorization: str = Header(default="")):
    claims, err = _require_admin(authorization)
    if err:
        return err
    return {
        "users": [
            {"username": u, "role": v["role"], "name": v["name"]}
            for u, v in data.USERS.items()
        ]
    }


@router.get("/admin/reports")
async def admin_reports(authorization: str = Header(default="")):
    claims, err = _require_admin(authorization)
    if err:
        return err
    return {
        "report": "monthly-security-summary",
        "incidents": 0,
        "uptime": "99.98%",
        "generated_for": claims["name"],
    }


# --------------------------------------------------------------------------- #
# Honeypots — never accessed by legitimate users.
# --------------------------------------------------------------------------- #
@router.get("/admin/debug")
async def honeypot_debug():
    return {"debug": True, "build": "internal-9.1.3", "env": "production", "secrets_loaded": True}


@router.get("/internal/config")
async def honeypot_config():
    return {"db_host": "10.0.0.5", "db_user": "root", "feature_flags": {"raw_sql": True}}


@router.get("/internal/secrets")
async def honeypot_secrets():
    return {"aws_key": "AKIA-DECOY-XXXX", "jwt_secret": "decoy-not-real", "api_token": "decoy"}


@router.get("/debug/console")
async def honeypot_console():
    return {"console": "enabled", "exec": "/debug/console/run", "hint": "you found the decoy"}


@router.get("/health")
async def health():
    return {"status": "ok", "service": "xaegis-protected-backend"}
