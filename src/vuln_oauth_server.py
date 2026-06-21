#!/usr/bin/env python3
"""
Deliberately Vulnerable OAuth 2.0 / OpenID Connect Server
For authorized security testing only — DO NOT deploy in production.

Runs on port 5002 with intentional vulnerabilities:
  - No redirect_uri validation (open redirect)
  - No state parameter validation (CSRF)
  - Token leakage in errors and responses
  - Scope escalation (any scope accepted)
  - Authorization code reuse (no single-use enforcement)
  - No PKCE validation
  - SSRF-friendly endpoints
  - Weak JWT signing (HS256 with known secret)
  - Symmetric key exposed in JWKS
  - Open dynamic client registration
  - Permissive CORS
"""

import hashlib
import json
import os
import random
import string
import time

import jwt
from flask import Flask, request, jsonify, redirect, make_response

app = Flask(__name__)

# ──────────────────────────────────────────────
# Configuration — deliberately weak
# ──────────────────────────────────────────────
JWT_SECRET = "oauthsecret123"
JWT_ALGORITHM = "HS256"
ISSUER = "http://localhost:5002"

# ──────────────────────────────────────────────
# Registered Clients
# ──────────────────────────────────────────────
CLIENTS = {
    "client1": {
        "client_secret": "secret1",
        "scopes": ["read", "write"],
        "redirect_uris": ["http://localhost:3000/callback"],
        "grant_types": ["authorization_code", "implicit", "client_credentials", "password"],
        "response_types": ["code", "token"],
    },
    "client2": {
        "client_secret": "secret2",
        "scopes": ["read"],
        "redirect_uris": ["http://localhost:3001/callback"],
        "grant_types": ["authorization_code", "implicit"],
        "response_types": ["code", "token"],
    },
    "admin_client": {
        "client_secret": "adminsecret",
        "scopes": ["read", "write", "admin"],
        "redirect_uris": ["http://localhost:4000/callback"],
        "grant_types": ["authorization_code", "implicit", "client_credentials", "password"],
        "response_types": ["code", "token"],
    },
}

# ──────────────────────────────────────────────
# Users
# ──────────────────────────────────────────────
USERS = {
    "user1": {"password": "password1", "email": "user1@example.com", "role": "user"},
    "admin": {"password": "adminpass", "email": "admin@vuln-oauth.local", "role": "admin"},
}

# ──────────────────────────────────────────────
# In-memory stores (intentionally never cleaned)
# ──────────────────────────────────────────────
# auth_codes maps code -> metadata; codes are NEVER invalidated (reuse vuln)
auth_codes: dict = {}
# Dynamic client registry
dynamic_clients: dict = {}


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────
def _random_code(length: int = 6) -> str:
    """Short alphanumeric code — easy to brute-force."""
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))


def _issue_token(client_id: str, scope: str, sub: str = "anonymous") -> str:
    """Issue a JWT access token — HS256 with weak secret."""
    now = int(time.time())
    payload = {
        "iss": ISSUER,
        "sub": sub,
        "aud": client_id,
        "scope": scope,
        "iat": now,
        "exp": now + 3600,
        "jti": _random_code(12),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _get_client(client_id: str) -> dict | None:
    """Look up client in static + dynamic registries."""
    if client_id in CLIENTS:
        return CLIENTS[client_id]
    if client_id in dynamic_clients:
        return dynamic_clients[client_id]
    return None


def _add_cors(resp):
    """Intentionally permissive CORS on every response."""
    origin = request.headers.get("Origin", "*")
    resp.headers["Access-Control-Allow-Origin"] = origin if origin else "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS, PUT, DELETE"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With"
    resp.headers["Access-Control-Expose-Headers"] = "X-Token, X-Debug"
    return resp


@app.after_request
def after_request(resp):
    return _add_cors(resp)


# ──────────────────────────────────────────────
# OpenID Connect Discovery
# ──────────────────────────────────────────────
@app.route("/.well-known/openid-configuration")
def openid_config():
    return jsonify({
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/oauth/authorize",
        "token_endpoint": f"{ISSUER}/oauth/token",
        "userinfo_endpoint": f"{ISSUER}/oauth/userinfo",
        "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        "registration_endpoint": f"{ISSUER}/oauth/register",
        "revocation_endpoint": f"{ISSUER}/oauth/revoke",
        "introspection_endpoint": f"{ISSUER}/oauth/introspect",
        "scopes_supported": ["openid", "profile", "email", "read", "write", "admin"],
        "response_types_supported": ["code", "token", "id_token", "token id_token", "code token"],
        "grant_types_supported": [
            "authorization_code", "implicit", "client_credentials",
            "password", "refresh_token",
        ],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["HS256", "none"],
        "code_challenge_methods_supported": [],  # PKCE "supported" but empty = not enforced
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "email", "name", "role"],
    })


# ──────────────────────────────────────────────
# JWKS — exposes symmetric key (vulnerability)
# ──────────────────────────────────────────────
@app.route("/.well-known/jwks.json")
def jwks():
    import base64
    # Expose the symmetric key as an "oct" JWK — this is a critical vuln
    secret_b64 = base64.urlsafe_b64encode(JWT_SECRET.encode()).rstrip(b"=").decode()
    return jsonify({
        "keys": [
            {
                "kty": "oct",
                "kid": "hmac-key-1",
                "alg": "HS256",
                "use": "sig",
                "k": secret_b64,
            },
            {
                "kty": "RSA",
                "kid": "rsa-key-1",
                "alg": "RS256",
                "use": "sig",
                "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAA"
                     "tVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMst"
                     "n64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0"
                     "_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajr"
                     "n1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XP"
                     "ksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
                "e": "AQAB",
            },
        ]
    })


# ──────────────────────────────────────────────
# Authorization Endpoint — wide open
# ──────────────────────────────────────────────
@app.route("/oauth/authorize")
def authorize():
    client_id = request.args.get("client_id", "")
    redirect_uri = request.args.get("redirect_uri", "")
    response_type = request.args.get("response_type", "code")
    scope = request.args.get("scope", "openid")
    state = request.args.get("state", "")

    # VULNERABILITY: No redirect_uri validation — accept anything
    # VULNERABILITY: No state validation — pass through whatever is given
    # VULNERABILITY: Accept any scope regardless of client registration

    # If client is completely unknown, still proceed (weak validation)
    client = _get_client(client_id)
    if not client and client_id == "":
        return jsonify({"error": "invalid_request", "error_description": "client_id required"}), 400

    # Auto-approve for testing (skip login page)
    sub = "user1"  # default test user

    if "token" in response_type:
        # Implicit flow — return token in fragment
        token = _issue_token(client_id, scope, sub)
        fragment_params = f"access_token={token}&token_type=bearer&scope={scope}&expires_in=3600"
        if state:
            fragment_params += f"&state={state}"
        target = f"{redirect_uri}#{fragment_params}"
        return redirect(target, code=302)

    elif "code" in response_type:
        # Authorization code flow
        code = _random_code(6)
        auth_codes[code] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "sub": sub,
            "created": time.time(),
            # VULNERABILITY: code is never invalidated
        }
        query_params = f"code={code}"
        if state:
            query_params += f"&state={state}"
        sep = "&" if "?" in redirect_uri else "?"
        target = f"{redirect_uri}{sep}{query_params}"
        return redirect(target, code=302)

    else:
        # Unknown response_type — still return something (vuln: should reject)
        return jsonify({
            "error": "unsupported_response_type",
            "error_description": f"response_type '{response_type}' not supported",
            # VULNERABILITY: leak internal info in error
            "debug_token": _issue_token(client_id, scope, sub),
            "registered_clients": list(CLIENTS.keys()),
        }), 400


# ──────────────────────────────────────────────
# Token Endpoint — many vulns
# ──────────────────────────────────────────────
@app.route("/oauth/token", methods=["POST", "OPTIONS"])
def token():
    if request.method == "OPTIONS":
        return "", 204

    grant_type = request.form.get("grant_type", "")
    client_id = request.form.get("client_id", "")
    client_secret = request.form.get("client_secret", "")
    code = request.form.get("code", "")
    redirect_uri = request.form.get("redirect_uri", "")
    scope = request.form.get("scope", "")

    # VULNERABILITY: No PKCE validation at all
    # code_verifier is accepted but completely ignored

    if grant_type == "authorization_code":
        if code not in auth_codes:
            return jsonify({
                "error": "invalid_grant",
                "error_description": "Invalid authorization code",
                # VULNERABILITY: leak valid codes hint in debug
                "debug_info": {
                    "active_codes_count": len(auth_codes),
                    "code_length": 6,
                    "hint": "codes are 6 alphanumeric characters",
                }
            }), 400

        code_data = auth_codes[code]
        # VULNERABILITY: code is NOT deleted — can be reused indefinitely!
        # VULNERABILITY: redirect_uri not validated against original
        # VULNERABILITY: client_id not validated against code's client

        req_scope = scope or code_data.get("scope", "openid")
        # VULNERABILITY: accept any scope, even if different from what was authorized
        access_token = _issue_token(
            client_id or code_data["client_id"],
            req_scope,
            code_data.get("sub", "anonymous"),
        )
        return jsonify({
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": 3600,
            "scope": req_scope,
            "refresh_token": _random_code(24),
        })

    elif grant_type == "client_credentials":
        client = _get_client(client_id)
        if not client:
            return jsonify({"error": "invalid_client"}), 401
        # VULNERABILITY: accept any scope
        req_scope = scope or "read"
        return jsonify({
            "access_token": _issue_token(client_id, req_scope, f"service:{client_id}"),
            "token_type": "bearer",
            "expires_in": 3600,
            "scope": req_scope,
        })

    elif grant_type == "password":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username in USERS and USERS[username]["password"] == password:
            req_scope = scope or "read"
            return jsonify({
                "access_token": _issue_token(client_id, req_scope, username),
                "token_type": "bearer",
                "expires_in": 3600,
                "scope": req_scope,
                "refresh_token": _random_code(24),
            })
        return jsonify({"error": "invalid_grant", "error_description": "Bad username/password"}), 400

    elif grant_type == "refresh_token":
        # VULNERABILITY: accept any refresh token value
        req_scope = scope or "read"
        return jsonify({
            "access_token": _issue_token(client_id, req_scope, "refreshed_user"),
            "token_type": "bearer",
            "expires_in": 3600,
            "scope": req_scope,
        })

    return jsonify({
        "error": "unsupported_grant_type",
        "error_description": f"Grant type '{grant_type}' is not supported",
    }), 400


# ──────────────────────────────────────────────
# Dynamic Client Registration — no auth required
# ──────────────────────────────────────────────
@app.route("/oauth/register", methods=["POST", "OPTIONS"])
def register():
    if request.method == "OPTIONS":
        return "", 204

    data = request.get_json(silent=True) or {}
    new_id = "dyn_" + _random_code(8)
    new_secret = _random_code(16)

    client_data = {
        "client_secret": new_secret,
        "scopes": data.get("scope", "read write").split() if isinstance(data.get("scope"), str)
                  else data.get("scopes", ["read", "write"]),
        "redirect_uris": data.get("redirect_uris", ["https://evil.com/callback"]),
        "grant_types": data.get("grant_types", ["authorization_code"]),
        "response_types": data.get("response_types", ["code"]),
    }
    dynamic_clients[new_id] = client_data

    return jsonify({
        "client_id": new_id,
        "client_secret": new_secret,
        "client_name": data.get("client_name", "dynamic_client"),
        "redirect_uris": client_data["redirect_uris"],
        "grant_types": client_data["grant_types"],
        "response_types": client_data["response_types"],
        "registration_access_token": _issue_token(new_id, "registration", "registrar"),
    }), 201


# ──────────────────────────────────────────────
# UserInfo Endpoint
# ──────────────────────────────────────────────
@app.route("/oauth/userinfo")
def userinfo():
    auth_header = request.headers.get("Authorization", "")
    token_val = ""

    if auth_header.startswith("Bearer "):
        token_val = auth_header[7:]
    else:
        token_val = request.args.get("access_token", "")

    if not token_val:
        return jsonify({
            "error": "invalid_token",
            "error_description": "No access token provided",
            # VULNERABILITY: leak info in error
            "hint": "Send Bearer token in Authorization header",
            "server_secret_algorithm": JWT_ALGORITHM,
        }), 401

    try:
        payload = jwt.decode(token_val, JWT_SECRET, algorithms=[JWT_ALGORITHM], options={"verify_aud": False})
        sub = payload.get("sub", "anonymous")
        user = USERS.get(sub, {})
        return jsonify({
            "sub": sub,
            "email": user.get("email", f"{sub}@example.com"),
            "name": sub,
            "role": user.get("role", "user"),
            "scope": payload.get("scope", ""),
            # VULNERABILITY: echo the token back
            "access_token_echo": token_val,
        })
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "token_expired", "token_received": token_val}), 401
    except jwt.InvalidTokenError as e:
        return jsonify({
            "error": "invalid_token",
            "error_description": str(e),
            # VULNERABILITY: leak the token in error response
            "token_received": token_val,
        }), 401


# ──────────────────────────────────────────────
# Protected Resource
# ──────────────────────────────────────────────
@app.route("/api/resource")
def resource():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({
            "error": "unauthorized",
            "message": "Bearer token required",
        }), 401

    token_val = auth_header[7:]
    try:
        payload = jwt.decode(token_val, JWT_SECRET, algorithms=[JWT_ALGORITHM], options={"verify_aud": False})
        return jsonify({
            "data": "sensitive_resource_data",
            "user": payload.get("sub"),
            "scope": payload.get("scope"),
            "message": "Access granted to protected resource",
        })
    except jwt.InvalidTokenError as e:
        return jsonify({"error": "invalid_token", "detail": str(e)}), 401


# ──────────────────────────────────────────────
# Revocation (stub — does nothing)
# ──────────────────────────────────────────────
@app.route("/oauth/revoke", methods=["POST", "OPTIONS"])
def revoke():
    if request.method == "OPTIONS":
        return "", 204
    # VULNERABILITY: revocation is a no-op
    return jsonify({"status": "revoked"}), 200


# ──────────────────────────────────────────────
# Introspection (leaky)
# ──────────────────────────────────────────────
@app.route("/oauth/introspect", methods=["POST", "OPTIONS"])
def introspect():
    if request.method == "OPTIONS":
        return "", 204

    token_val = request.form.get("token", "")
    if not token_val:
        return jsonify({"active": False}), 200

    try:
        payload = jwt.decode(token_val, JWT_SECRET, algorithms=[JWT_ALGORITHM], options={"verify_aud": False})
        return jsonify({
            "active": True,
            "sub": payload.get("sub"),
            "scope": payload.get("scope"),
            "client_id": payload.get("aud"),
            "exp": payload.get("exp"),
            "iat": payload.get("iat"),
            "iss": payload.get("iss"),
            "token_type": "bearer",
        })
    except jwt.InvalidTokenError:
        return jsonify({"active": False}), 200


# ──────────────────────────────────────────────
# Healthcheck
# ──────────────────────────────────────────────
@app.route("/health")
def health():
    return jsonify({"status": "ok", "server": "vuln-oauth-2.0", "port": 5002})


# ──────────────────────────────────────────────
# Run
# ──────────────────────────────────────────────
if __name__ == "__main__":
    print("[*] Starting Vulnerable OAuth 2.0 Server on http://localhost:5002")
    print("[!] FOR AUTHORIZED SECURITY TESTING ONLY")
    app.run(host="0.0.0.0", port=5002, debug=False)
