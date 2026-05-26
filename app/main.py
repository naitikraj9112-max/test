from fastapi import FastAPI, Request
from .auth import login
from .utils import (
    ping_server, process_data, run_script,
    load_user_session, save_user_session,
    parse_config, read_file, write_file
)

# VULNERABILITY: FastAPI debug mode — full tracebacks returned to client
app = FastAPI(debug=True)

@app.get("/login")
def login_user(username: str, password: str):
    """Credentials in GET params — logged in all proxies and server logs."""
    users = login(username, password)
    return {"users": users}

@app.get("/ping")
def ping(host: str):
    """
    VULNERABILITY: Command injection.
    /ping?host=8.8.8.8;cat+/etc/passwd
    """
    return {"result": ping_server(host)}

@app.post("/eval")
async def evaluate(request: Request):
    """
    VULNERABILITY: RCE via eval().
    POST body: {"data": "__import__('os').system('id')"}
    """
    body = await request.json()
    result = process_data(body.get("data", ""))
    return {"result": result}

@app.post("/exec")
async def execute(request: Request):
    """
    VULNERABILITY: RCE via exec().
    Executes arbitrary multi-line Python code.
    """
    body = await request.json()
    result = run_script(body.get("code", ""))
    return {"result": result}

@app.get("/session/load")
def load_session(token: str):
    """
    VULNERABILITY: Insecure pickle deserialization.
    /session/load?token=<malicious_base64_pickle>
    """
    return load_user_session(token)

@app.get("/session/save")
def save_session(user_id: str, role: str = "user"):
    """Returns a pickle-serialized session token (forgeable by attacker)."""
    return {"token": save_user_session({"user_id": user_id, "role": role})}

@app.post("/config")
async def load_config(request: Request):
    """
    VULNERABILITY: yaml.load() without SafeLoader — Python object injection.
    """
    body = await request.json()
    return {"config": parse_config(body.get("yaml", ""))}

@app.get("/files/read")
def get_file(path: str):
    """
    VULNERABILITY: Path traversal.
    /files/read?path=../../etc/passwd
    """
    return {"content": read_file(path)}

@app.post("/files/write")
async def put_file(request: Request):
    """
    VULNERABILITY: Arbitrary file write via path traversal.
    """
    body = await request.json()
    return write_file(body.get("path", ""), body.get("content", ""))
