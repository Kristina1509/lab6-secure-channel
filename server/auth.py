import os

import jwt
from fastapi import Header, HTTPException
from jwt import PyJWKClient

KEYCLOAK_URL = os.getenv("KEYCLOAK_URL", "http://localhost:8080")
REALM = os.getenv("KEYCLOAK_REALM", "oidc-lab")
AUDIENCE = os.getenv("API_AUDIENCE", "lab-api")
ISSUER = f"{KEYCLOAK_URL}/realms/{REALM}"
JWKS_URL = f"{ISSUER}/protocol/openid-connect/certs"

_jwks = PyJWKClient(JWKS_URL, cache_keys=True)


def require_auth(authorization: str | None = Header(default=None)) -> dict:
    """Спільна політика: Bearer access token від Keycloak."""
    unauthorized = {"WWW-Authenticate": "Bearer"}
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token", headers=unauthorized)
    token = authorization[7:].strip()
    try:
        signing_key = _jwks.get_signing_key_from_jwt(token).key
        return jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iss", "aud"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token", headers=unauthorized)