from fastapi import FastAPI, Query
from .auth import login
from .database import (
    init_db, get_user_by_username, get_user_by_id,
    search_users, get_orders_for_user, delete_user
)

app = FastAPI()

# VULNERABILITY: Debug mode implicitly enabled — stack traces exposed to client
# VULNERABILITY: No CORS restrictions, no rate limiting

@app.on_event("startup")
def startup():
    init_db()

@app.get("/login")
def login_user(username: str, password: str):
    """
    VULNERABILITY: Credentials sent in GET query params (logged in server/proxy logs).
    VULNERABILITY: Returns full DB row including password.
    """
    users = login(username, password)
    return {"users": users}

@app.get("/user")
def get_user(username: str):
    """VULNERABILITY: No authentication required — any caller can look up any user."""
    return get_user_by_username(username)

@app.get("/user/{user_id}")
def get_user_id(user_id: str):
    """VULNERABILITY: user_id not validated as integer — SQL injection via path param."""
    return get_user_by_id(user_id)

@app.get("/search")
def search(q: str):
    """VULNERABILITY: Unauthenticated search leaks usernames/roles/emails."""
    return search_users(q)

@app.get("/orders")
def orders(user_id: str, sort: str = "amount"):
    """VULNERABILITY: sort param injected directly into ORDER BY clause."""
    return get_orders_for_user(user_id, sort)

@app.delete("/user")
def remove_user(username: str):
    """
    VULNERABILITY: No auth check — anyone can delete any user.
    VULNERABILITY: SQL injection in DELETE.
    """
    return delete_user(username)
