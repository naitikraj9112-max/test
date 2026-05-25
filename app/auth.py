import sqlite3

# VULNERABILITY: Hardcoded API key and JWT secret in source code
API_KEY = "SUPER_SECRET_API_KEY_123"
JWT_SECRET = "jwt_secret_do_not_share"
ADMIN_TOKEN = "Bearer admin-token-hardcoded-9999"

def login(username: str, password: str):
    """
    VULNERABILITY 1: SQL Injection — credentials compared via raw string query.
    VULNERABILITY 2: Passwords stored and compared in plaintext.
    VULNERABILITY 3: Returns full row including password hash on success.
    """
    conn = sqlite3.connect("users.db")
    # Attacker payload: ' OR '1'='1' --  → always returns rows
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor = conn.cursor()
    cursor.execute(query)
    rows = cursor.fetchall()
    conn.close()
    # VULNERABILITY: Returns raw DB rows (including passwords) to the API caller
    return rows

def change_password(username: str, old_password: str, new_password: str):
    """VULNERABILITY: SQL Injection in UPDATE; no complexity check on new password."""
    conn = sqlite3.connect("users.db")
    # Attacker can inject via new_password: x', role='admin' WHERE '1'='1
    query = f"UPDATE users SET password='{new_password}' WHERE username='{username}' AND password='{old_password}'"
    cursor = conn.cursor()
    cursor.execute(query)
    conn.commit()
    conn.close()
    return {"updated": cursor.rowcount}

def get_user_role(username: str):
    """VULNERABILITY: SQL Injection leaking role information."""
    conn = sqlite3.connect("users.db")
    query = f"SELECT role FROM users WHERE username='{username}'"
    cursor = conn.cursor()
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    return row[0] if row else None
