from fastapi import FastAPI, Depends, HTTPException, Query
from pydantic import BaseModel
from typing import Optional
from .database import get_user_by_username, init_db, search_users_by_name
from .auth import verify_login, SECRET_KEY
from .utils import ping_server

app = FastAPI()

@app.on_event("startup")
def startup_event():
    init_db()

class LoginRequest(BaseModel):
    username: str
    password: str

@app.post("/login")
def login(request: LoginRequest):
    # Vulnerability: Weak authentication
    if verify_login(request.username, request.password):
        return {"token": "fake-jwt-token-1234", "secret": SECRET_KEY}
    raise HTTPException(status_code=401, detail="Invalid credentials")

@app.get("/users")
def get_user(username: str):
    # Vulnerability: SQL Injection from database module
    user = get_user_by_username(username)
    if user:
        return {"user": user}
    return {"error": "User not found"}

@app.get("/search")
def search_users(q: str):
    # Vulnerability: SQL Injection
    results = search_users_by_name(q)
    return {"results": results}

@app.get("/ping")
def ping(host: str = "127.0.0.1"):
    # Vulnerability: Command Injection
    output = ping_server(host)
    return {"output": output}
