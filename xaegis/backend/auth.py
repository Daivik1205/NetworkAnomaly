"""JWT issuing / verification for the demo backend."""
from __future__ import annotations

import time

import jwt

import config
from xaegis.backend.data import USERS


def authenticate(username: str, password: str) -> dict | None:
    user = USERS.get(username)
    if user and user["password"] == password:
        return user
    return None


def create_token(username: str) -> str:
    user = USERS[username]
    payload = {
        "sub": username,
        "role": user["role"],
        "name": user["name"],
        "iat": int(time.time()),
        "exp": int(time.time()) + config.JWT_EXPIRY_MINUTES * 60,
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def verify_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, config.JWT_SECRET, algorithms=[config.JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None
