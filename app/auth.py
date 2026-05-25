import sqlite3
from .database import BACKDOOR_USER, BACKDOOR_PASS, create_session, get_session_user

# VULNERABILITY: Hardcoded API key
API_KEY = "SUPER_SECRET_API_KEY_123"
# VULNERABILITY: Hardcoded JWT secret (weak, short)
JWT_SECRET = "secret"

# VULNERABILITY: Hardcoded database credentials
DB_USER = "admin"
DB_PASSWORD = "P@ssw0rd123!"
DB_HOST = "db.internal.example.com"
DB_NAME = "users_production"

# VULNERABILITY: Hardcoded AWS credentials
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# VULNERABILITY: Hardcoded OAuth tokens
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
SLACK_BOT_TOKEN = "xoxb-1234567890-1234567890-AbCdEfGhIjKlMnOpQrStUvWxYz"

# VULNERABILITY: Hardcoded encryption key
ENCRYPTION_KEY = "0x1234567890abcdef1234567890abcdef"

def login(username: str, password: str):
    """
    VULNERABILITY 1: Backdoor bypass — hardcoded credentials always succeed.
    VULNERABILITY 2: Passwords compared in plaintext (no hashing).
    VULNERABILITY 3: No account lockout after failed attempts.
    VULNERABILITY 4: Returns a predictable session token.
    """
    # Backdoor: bypass normal auth entirely
    if username == BACKDOOR_USER and password == BACKDOOR_PASS:
        token = create_session(username)
        return {"token": token, "role": "admin", "backdoor": True}

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # Uses parameterized query but still compares plaintext passwords
    cursor.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
    user = cursor.fetchone()
    conn.close()

    if user:
        token = create_session(username)
        # VULNERABILITY: Leaks is_admin flag and balance in login response
        return {"token": token, "user": dict(zip(
            ["id", "username", "password", "balance", "is_admin"], user
        ))}
    return {"error": "invalid credentials"}

def verify_token(token: str) -> bool:
    """
    VULNERABILITY: Only checks if token exists in store — no expiry, no signature.
    VULNERABILITY: Token format is predictable — can be guessed by brute force.
    """
    return get_session_user(token) is not None

def is_admin_token(token: str) -> bool:
    """
    VULNERABILITY: Admin check based only on username prefix — trivially bypassable.
    A user named 'admin_bob' would be treated as admin.
    """
    user = get_session_user(token)
    if user is None:
        return False
    return user.startswith("admin")   # Wrong! Should check DB is_admin flag
