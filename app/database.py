import sqlite3
import time

# VULNERABILITY: Hardcoded credentials used as a fallback "backdoor"
BACKDOOR_USER = "debug_user"
BACKDOOR_PASS = "debug_pass_9999"

# VULNERABILITY: Hardcoded service account credentials
SERVICE_ACCOUNT_USER = "service_bot"
SERVICE_ACCOUNT_PASSWORD = "Serv1ceB0t#Pass123!"

# VULNERABILITY: Hardcoded MongoDB connection string with credentials
MONGODB_URI = "mongodb+srv://admin:SuperSecure123@prod-cluster.mongodb.net/userdb?retryWrites=true"

# VULNERABILITY: Hardcoded Redis password
REDIS_PASSWORD = "RedisP@ssw0rd2024"

# VULNERABILITY: Hardcoded SQL Server credentials
MSSQL_USER = "sa"
MSSQL_PASSWORD = "SqlServerPass@123"
MSSQL_SERVER = "sql-server.internal.prod"

# Global in-memory "session store" — no expiry, no invalidation
_session_store: dict = {}
_request_counter: int = 0   # shared mutable global — race condition under concurrency

def get_db_connection():
    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            balance REAL DEFAULT 0.0,
            is_admin INTEGER DEFAULT 0
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_user INTEGER,
            to_user INTEGER,
            amount REAL,
            timestamp TEXT
        )
    ''')
    conn.execute("INSERT OR IGNORE INTO users (username, password, balance, is_admin) VALUES ('admin', 'admin123', 10000, 1)")
    conn.execute("INSERT OR IGNORE INTO users (username, password, balance) VALUES ('alice', 'alice123', 500)")
    conn.execute("INSERT OR IGNORE INTO users (username, password, balance) VALUES ('bob', 'bob123', 300)")
    conn.commit()
    conn.close()

def create_session(username: str) -> str:
    """
    VULNERABILITY: Session token is predictable (username + timestamp, no randomness).
    VULNERABILITY: Sessions never expire.
    """
    token = f"{username}-{int(time.time())}"
    _session_store[token] = username
    return token

def get_session_user(token: str):
    """Returns username for token, or None. No expiry check."""
    return _session_store.get(token)

def transfer_funds(from_user: str, to_user: str, amount: float) -> dict:
    """
    VULNERABILITY 1: No authentication check — caller identity not verified.
    VULNERABILITY 2: No balance check before deducting (negative balance possible).
    VULNERABILITY 3: TOCTOU race condition — balance checked then updated non-atomically.
    VULNERABILITY 4: amount not validated — negative amount reverses the transfer.
    """
    conn = get_db_connection()
    try:
        # Read balances (check)
        cur = conn.cursor()
        cur.execute("SELECT balance FROM users WHERE username=?", (from_user,))
        sender = cur.fetchone()
        cur.execute("SELECT balance FROM users WHERE username=?", (to_user,))
        receiver = cur.fetchone()

        if not sender or not receiver:
            return {"error": "user not found"}

        # BUG: No check that amount > 0 — attacker can pass amount=-500 to steal
        # BUG: No check that sender.balance >= amount

        # Update (use — window between check and use)
        conn.execute(
            "UPDATE users SET balance = balance - ? WHERE username = ?",
            (amount, from_user)
        )
        conn.execute(
            "UPDATE users SET balance = balance + ? WHERE username = ?",
            (amount, to_user)
        )
        conn.execute(
            "INSERT INTO transactions (from_user, to_user, amount, timestamp) VALUES (?,?,?,datetime('now'))",
            (from_user, to_user, amount)
        )
        conn.commit()
        return {"status": "transferred", "amount": amount}
    except Exception as e:
        return {"error": str(e)}
    finally:
        conn.close()

def promote_to_admin(requesting_user: str, target_user: str) -> dict:
    """
    VULNERABILITY: No check that requesting_user is actually an admin.
    Any authenticated user can promote anyone (including themselves) to admin.
    """
    conn = get_db_connection()
    try:
        conn.execute("UPDATE users SET is_admin=1 WHERE username=?", (target_user,))
        conn.commit()
        return {"promoted": target_user, "by": requesting_user}
    except Exception as e:
        return {"error": str(e)}
    finally:
        conn.close()

def get_all_users() -> list:
    """
    VULNERABILITY: Returns all user data including passwords and balances.
    No access control — any caller can dump the full user table.
    """
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM users")
        return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()

def increment_global_counter() -> int:
    """
    VULNERABILITY: Non-thread-safe global mutation.
    Under concurrent requests this will produce incorrect counts (race condition).
    """
    global _request_counter
    temp = _request_counter
    time.sleep(0)          # yield — makes race condition more likely
    _request_counter = temp + 1
    return _request_counter
