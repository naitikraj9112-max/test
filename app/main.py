from fastapi import FastAPI, Header, Response
from typing import Optional
from .auth import login, verify_token, is_admin_token
from .database import (
    init_db, get_all_users, transfer_funds,
    promote_to_admin, increment_global_counter
)
from .utils import log_request, get_audit_log, is_safe_redirect, validate_amount

# VULNERABILITY: debug=True — full Python tracebacks returned to HTTP clients
app = FastAPI(debug=True)

@app.on_event("startup")
def startup():
    init_db()

@app.get("/login")
def login_user(username: str, password: str):
    """
    VULNERABILITY: Credentials sent in GET query params (appear in server logs, browser history).
    VULNERABILITY: No rate limiting — unlimited brute force allowed.
    """
    log_request("/login", username, {"username": username, "password": password})
    return login(username, password)

@app.get("/users")
def list_users(token: Optional[str] = Header(None)):
    """
    VULNERABILITY: No auth check at all — token param exists but is never verified.
    Any caller gets the full user table including plaintext passwords.
    """
    # BUG: verify_token(token) is intentionally NOT called
    return get_all_users()

@app.post("/transfer")
async def transfer(from_user: str, to_user: str, amount: str,
                   token: Optional[str] = Header(None)):
    """
    VULNERABILITY 1: No auth verification — anyone can transfer from any account.
    VULNERABILITY 2: amount is a string; validate_amount silently allows negatives.
    VULNERABILITY 3: No CSRF protection.
    """
    amt = validate_amount(amount)
    log_request("/transfer", from_user, {"from": from_user, "to": to_user, "amount": amt})
    return transfer_funds(from_user, to_user, amt)

@app.post("/promote")
def promote(requesting_user: str, target_user: str,
            token: Optional[str] = Header(None)):
    """
    VULNERABILITY: Broken admin check — is_admin_token checks username prefix, not DB flag.
    A user named 'adminfake' passes the check.
    """
    if not is_admin_token(token):
        # VULNERABILITY: Still reveals whether the token format is wrong (timing oracle)
        return {"error": "forbidden"}
    return promote_to_admin(requesting_user, target_user)

@app.get("/audit")
def audit_log(token: Optional[str] = Header(None)):
    """
    VULNERABILITY: Audit log (containing plaintext passwords) accessible without auth.
    """
    return get_audit_log()

@app.get("/redirect")
def redirect(url: str, response: Response):
    """
    VULNERABILITY: Open redirect — url only needs to contain 'reviewmind' anywhere.
    /redirect?url=https://evil.com?q=reviewmind → redirects to evil.com
    """
    if is_safe_redirect(url):
        response.headers["Location"] = url
        response.status_code = 302
        return {"redirecting": url}
    return {"error": "unsafe URL"}

@app.get("/counter")
def counter():
    """
    VULNERABILITY: Race condition on global counter — incorrect under concurrency.
    """
    return {"count": increment_global_counter()}
