# OAuth/SSO Security Testing Toolkit — Full Test Results

**Date:** 2026-06-12 14:32 UTC  
**Toolkit:** `oauth_bypass.py` v1.0  
**Target:** `vuln_oauth_server.py` on `http://localhost:5002`  
**Tester:** Automated subagent

---

## Test Environment

| Component | Detail |
|---|---|
| Vulnerable Server | `vuln_oauth_server.py` — Flask-based OAuth 2.0/OIDC provider |
| Server Port | 5002 |
| JWT Secret | `oauthsecret123` (HS256) |
| Clients | client1/secret1 (read,write), client2/secret2 (read), admin_client/adminsecret (read,write,admin) |
| Users | user1/password1, admin/adminpass |
| Auth Code Length | 6 chars (alphanumeric) |

---

## Summary

| Module | Findings | Critical | High | Medium | Low | Info | Status |
|---|---|---|---|---|---|---|---|
| 1. redirect | 55 | — | 55 | — | — | — | ✅ PASS |
| 2. statecheck | 8 | — | 3 | 5 | — | — | ✅ PASS |
| 3. tokenleak | 9 | 4 | 1 | 1 | — | 3 | ✅ PASS |
| 4. scopeesc | 23 | 12 | — | 11 | — | — | ✅ PASS |
| 5. exchange | 13 | 7 | 6 | — | — | — | ✅ PASS |
| 6. ssrf | 20 | 19 | — | — | — | 1 | ✅ PASS |
| 7. miscconfig | 12 | 3 | 6 | 2 | — | 1 | ✅ PASS |
| **TOTAL** | **140** | **45** | **71** | **19** | **0** | **5** | **ALL PASS** |

All 7 modules executed successfully, detected vulnerabilities as expected, and produced structured output.

---

## Module 1: redirect — Open Redirect Testing

**Command:**
```bash
python3 oauth_bypass.py redirect \
  --url http://localhost:5002/oauth/authorize \
  --client-id client1 \
  --redirect-uri http://localhost:3000/callback \
  --scope "read write" --verbose
```

**Result:** 55 of 56 redirect_uri bypass payloads were accepted (1 rejected: CRLF header injection caused 500 error).

### Key Findings

| # | Bypass Technique | Status | Severity |
|---|---|---|---|
| 1 | Direct evil domain (`https://evil.com`) | ✓ ACCEPTED | HIGH |
| 2 | Protocol-relative (`//evil.com`) | ✓ ACCEPTED | HIGH |
| 3 | Subdomain trick (`localhost.evil.com`) | ✓ ACCEPTED | HIGH |
| 4 | @-redirect (`localhost@evil.com`) | ✓ ACCEPTED | HIGH |
| 5 | Path traversal (`/../redirect?url=https://evil.com`) | ✓ ACCEPTED | HIGH |
| 6 | Fragment injection (`#@evil.com`) | ✓ ACCEPTED | HIGH |
| 7 | Parameter pollution (`?redirect_uri=https://evil.com`) | ✓ ACCEPTED | HIGH |
| 8 | Null byte bypass (`evil.com%00.localhost`) | ✓ ACCEPTED | HIGH |
| 9 | javascript: protocol | ✓ ACCEPTED | HIGH |
| 10 | data: protocol | ✓ ACCEPTED | HIGH |
| 11 | file: protocol (`file:///etc/passwd`) | ✓ ACCEPTED | HIGH |
| 12 | AWS metadata SSRF (`169.254.169.254`) | ✓ ACCEPTED | HIGH |

**Conclusion:** Server performs zero redirect_uri validation — every payload category (direct, subdomain, path traversal, fragment, encoding, protocol, etc.) is accepted. Authorization codes are appended to any URL an attacker specifies.

---

## Module 2: statecheck — CSRF via Missing/Weak State

**Command:**
```bash
python3 oauth_bypass.py statecheck \
  --url http://localhost:5002/oauth/authorize \
  --client-id client1 \
  --redirect-uri http://localhost:3000/callback \
  --scope "read"
```

**Result:** 8 findings across 17 tests.

### Key Findings

| Finding | Severity | Detail |
|---|---|---|
| No state parameter | HIGH | OAuth flow proceeds without state — CSRF login possible |
| Empty state | HIGH | Empty string accepted — no validation |
| State = "null" | HIGH | Null string accepted as valid state |
| Predictable state ("123") | MEDIUM | Server doesn't check entropy |
| Predictable state ("abc") | MEDIUM | Any value passed through |
| Reused static state | MEDIUM | No one-time nonce enforcement |
| State nonce reuse #2 | MEDIUM | Same state accepted on second use |
| State nonce reuse #3 | MEDIUM | Same state accepted on third use |

**Conclusion:** State parameter is completely pass-through with no validation. An attacker can perform CSRF-based account linking/login attacks by omitting or forging the state value.

---

## Module 3: tokenleak — Token Leakage Detection

**Command:**
```bash
python3 oauth_bypass.py tokenleak \
  --url http://localhost:5002/oauth/authorize \
  --client-id client1 \
  --redirect-uri http://localhost:3000/callback \
  --scope "read" --verbose
```

**Result:** 9 findings — 4 CRITICAL implicit flow leaks, 1 HIGH error response leak, 1 MEDIUM cache issue, 3 INFO.

### Key Findings

| Finding | Severity | Detail |
|---|---|---|
| Implicit flow — access_token in fragment | CRITICAL | `response_type=token` returns JWT in URL fragment |
| Implicit flow — id_token in fragment | CRITICAL | `response_type=id_token` returns token in fragment |
| Implicit flow — both tokens | CRITICAL | `response_type=token id_token` both leak |
| Implicit flow — reversed order | CRITICAL | `response_type=id_token token` also works |
| Error response token leak | HIGH | Invalid `response_type` returns `debug_token` (full JWT) in error body |
| Missing Cache-Control | MEDIUM | No `no-store`/`no-cache` — OAuth responses may be cached by browser/proxy |
| Referer leakage risks | INFO | Callback pages with tokens in URL may leak via Referer headers |

**Leaked Token Example:**
```
http://localhost:3000/callback#access_token=eyJhbGciOiJIUzI1NiIs...&token_type=bearer&scope=read&expires_in=3600
```

**Conclusion:** Implicit flow enabled with JWTs exposed in URL fragments. Error responses also leak debug tokens. Combined with the open redirect, this allows full token theft.

---

## Module 4: scopeesc — Scope Escalation / Privilege Abuse

**Command:**
```bash
python3 oauth_bypass.py scopeesc \
  --url http://localhost:5002/oauth/authorize \
  --client-id client2 \
  --redirect-uri http://localhost:3001/callback \
  --scope "read"
```

**Result:** 23 findings — 12 CRITICAL, 11 MEDIUM. All 23 scope payloads were accepted.

### Key Findings

| Finding | Severity | Detail |
|---|---|---|
| Admin scope | CRITICAL | `client2` (read-only) got `admin` scope |
| admin:read / admin:write | CRITICAL | Admin sub-scopes accepted |
| OpenID + admin | CRITICAL | Combined scope escalation |
| Full CRUD + admin + delete | CRITICAL | Complete privilege escalation |
| Base scope + admin appended | CRITICAL | `read admin` accepted for read-only client |
| Wildcard `*` | CRITICAL | Universal scope accepted |
| Wildcard `*:*` | CRITICAL | Resource-level wildcard accepted |
| AWS IAM wildcard | CRITICAL | Cloud-style scope accepted |
| URL-encoded scope separator | CRITICAL | `read%20admin` bypasses simple string checks |
| Newline injection | CRITICAL | `read\nadmin` — newline-based scope injection |
| write access | MEDIUM | client2 (read-only) got write scope |
| Empty scope | MEDIUM | No scope validation at all |

**Conclusion:** Server performs zero scope validation. Any client can request any scope, including admin privileges. The `client2` client, registered for `read` only, successfully obtained `admin`, `write`, `delete`, and wildcard scopes.

---

## Module 5: exchange — Authorization Code Attacks

**Command:**
```bash
# First obtain auth code
CODE=$(curl -s -o /dev/null -w '%{redirect_url}' \
  'http://localhost:5002/oauth/authorize?response_type=code&client_id=client1&redirect_uri=http://localhost:3000/callback&scope=read&state=test')

python3 oauth_bypass.py exchange \
  --url http://localhost:5002/oauth/token \
  --client-id client1 --client-secret secret1 \
  --redirect-uri http://localhost:3000/callback \
  --code "$CODE"
```

**Result:** 13 findings — 7 CRITICAL, 6 HIGH.

### Key Findings

| Finding | Severity | Detail |
|---|---|---|
| Code reuse #1, #2, #3 | CRITICAL × 3 | Authorization code accepted unlimited times (never invalidated) |
| Wrong code_verifier (PKCE bypass) | CRITICAL | Server ignores PKCE entirely — wrong verifier still gets token |
| Different redirect_uri | CRITICAL | Code exchanged with `https://evil.com/callback` |
| Different client_id | CRITICAL | Code issued to client1 exchanged by `different_client` |
| No client_secret | CRITICAL | Confidential client code exchanged without secret |
| No PKCE (code_verifier) | HIGH | Token endpoint doesn't require PKCE at all |
| Empty redirect_uri | HIGH | Code works without redirect_uri |
| No redirect_uri | HIGH | Code works without redirect_uri parameter |
| Grant type: client_credentials | HIGH | Token endpoint accepts client_credentials with same request |
| Grant type: refresh_token | HIGH | Accepts any refresh_token value (no validation) |
| Short authorization code | HIGH | Only 6 chars — brute force feasible (~2B combinations) |

**Code Reuse Proof:**
The same 6-character authorization code was exchanged 4 times (1 baseline + 3 reuse attempts), each returning a valid access token.

**Conclusion:** The token endpoint is comprehensively vulnerable. Codes are reusable, PKCE is not enforced, client authentication is optional, redirect_uri binding is missing, and codes are short enough for brute-force.

---

## Module 6: ssrf — SSRF via OAuth Callbacks

**Command:**
```bash
python3 oauth_bypass.py ssrf \
  --url http://localhost:5002/oauth/token \
  --client-id client1 \
  --auth-url http://localhost:5002/oauth/authorize
```

**Result:** 20 findings — 19 CRITICAL, 1 INFO.

### Key Findings

| SSRF Target | Severity | Protocol | Detail |
|---|---|---|---|
| 127.0.0.1 | CRITICAL | HTTP | Localhost redirect accepted |
| [::1] | CRITICAL | HTTP | IPv6 localhost accepted |
| 0.0.0.0 | CRITICAL | HTTP | All-interfaces accepted |
| 169.254.169.254 (AWS) | CRITICAL | HTTP | AWS metadata endpoint accepted |
| metadata.google.internal (GCP) | CRITICAL | HTTP | GCP metadata accepted |
| 169.254.169.254 (Azure) | CRITICAL | HTTP | Azure metadata accepted |
| 100.100.100.200 (Alibaba) | CRITICAL | HTTP | Alibaba cloud metadata accepted |
| 10.0.0.1 / 192.168.1.1 / 172.16.0.1 | CRITICAL × 3 | HTTP | Internal RFC1918 networks accepted |
| localhost/admin | CRITICAL | HTTP | Internal admin panel accessible |
| internal-api:8080 | CRITICAL | HTTP | Internal service hostname accepted |
| file:///etc/passwd | CRITICAL | file:// | Local file read via redirect |
| gopher://127.0.0.1:6379 | CRITICAL | gopher:// | Redis attack via gopher |
| dict://127.0.0.1:6379 | CRITICAL | dict:// | Redis info leak via dict |
| Discovery document found | INFO | HTTP | 7 endpoints exposed in OIDC discovery |

**Conclusion:** All 19 SSRF targets accepted via redirect_uri at the authorization endpoint. The server acts as an open redirector to any internal service, cloud metadata endpoint, or protocol handler. This enables cloud credential theft, internal network scanning, and service exploitation.

---

## Module 7: miscconfig — OAuth Misconfiguration Scanner

**Command:**
```bash
python3 oauth_bypass.py miscconfig --url http://localhost:5002
```

**Result:** 12 findings — 3 CRITICAL, 6 HIGH, 2 MEDIUM, 1 INFO.

### Key Findings

| Finding | Severity | Detail |
|---|---|---|
| ID token `none` algorithm | CRITICAL | `id_token_signing_alg_values_supported` includes `none` — token forgery |
| CORS origin reflected | CRITICAL | `https://evil.com` reflected in `Access-Control-Allow-Origin` with credentials |
| Symmetric key in JWKS | CRITICAL | `oct` key (kid=hmac-key-1) with HS256 secret exposed at `/.well-known/jwks.json` |
| Implicit flow: token | HIGH | `response_type=token` enabled |
| Implicit flow: id_token | HIGH | `response_type=id_token` enabled |
| Implicit flow: token id_token | HIGH | Combined implicit enabled |
| Implicit grant type | HIGH | `implicit` in `grant_types_supported` |
| PKCE not supported | HIGH | `code_challenge_methods_supported` is empty |
| Open client registration | HIGH | Anyone can register clients at `/oauth/register` (no auth) |
| Password grant type | MEDIUM | ROPC grant enabled — user credentials sent to client |
| Auth method `none` | MEDIUM | Token endpoint accepts unauthenticated code exchange |
| Client credentials grant | INFO | M2M flow — requires proper scope restrictions |

**Dynamic Client Registration Proof:**
Successfully registered a new OAuth client without any authentication:
```json
{
  "client_id": "dyn_wUlDfcMJ",
  "client_secret": "UYjIgsmhYS9GzJR5",
  "redirect_uris": ["https://evil.com/callback"]
}
```

**JWKS Key Leak:**
The symmetric signing key is publicly accessible at `/.well-known/jwks.json`:
```json
{"kty": "oct", "kid": "hmac-key-1", "alg": "HS256", "k": "<base64-encoded-secret>"}
```
This allows anyone to forge valid JWTs.

**Conclusion:** The server exposes a comprehensive set of misconfigurations: the JWT signing key is public, CORS reflects any origin with credentials, the `none` signing algorithm is enabled, implicit flows are active, PKCE is not enforced, and anyone can register new clients.

---

## Attack Chain Example

Combining the findings, a full attack chain would be:

1. **Register a malicious client** via open registration (`/oauth/register`) → get `client_id` with `redirect_uri=https://evil.com/callback`
2. **Craft OAuth URL** with `response_type=token` + evil `redirect_uri` + `scope=admin`
3. **Victim clicks link** → Server redirects to `https://evil.com/callback#access_token=<JWT>`
4. **Attacker captures token** from URL fragment
5. **Token is valid** because scope escalation was accepted (admin scope on any client)
6. **Alternatively:** Forge tokens directly using the HS256 secret from JWKS endpoint
7. **Use token** on `/api/resource` or `/oauth/userinfo` to access protected data

---

## Conclusion

All 7 modules of the OAuth/SSO Security Testing Toolkit successfully identified the deliberately planted vulnerabilities in the test server. The toolkit detected **140 total findings** across all vulnerability categories:

- **Open redirects** — 55 bypass patterns accepted (zero redirect_uri validation)
- **CSRF/State** — No state validation, nonce reuse, predictable values accepted
- **Token leakage** — Implicit flow, error responses, and missing cache controls leak tokens
- **Scope escalation** — Any client can request any scope including admin
- **Code attacks** — Codes reusable, PKCE ignored, client binding absent, codes brute-forceable
- **SSRF** — All internal targets and cloud metadata endpoints accessible via redirect_uri
- **Misconfigurations** — Symmetric key exposed, CORS reflected, `none` algorithm, open registration

The toolkit is verified as fully functional for comprehensive OAuth security assessments.
