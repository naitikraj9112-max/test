import sqlite3

# VULNERABILITY: Hardcoded DB credentials / path exposed
DB_PATH = "users.db"
DB_ADMIN_PASSWORD = "root1234"  # hardcoded admin password

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            email TEXT
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            product TEXT,
            amount REAL
        )
    ''')
    # VULNERABILITY: Plaintext passwords in seed data
    conn.execute("INSERT OR IGNORE INTO users (username, password, role) VALUES ('admin', 'admin123', 'admin')")
    conn.execute("INSERT OR IGNORE INTO users (username, password, role) VALUES ('alice', 'password', 'user')")
    conn.execute("INSERT OR IGNORE INTO users (username, password, role) VALUES ('bob', 'qwerty', 'user')")
    conn.commit()
    conn.close()

def get_user_by_username(username: str):
    """VULNERABILITY: Classic SQL Injection via f-string concatenation."""
    conn = get_db_connection()
    # Attacker can pass: ' OR '1'='1
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        user = cursor.fetchone()
        return dict(user) if user else None
    except Exception as e:
        # VULNERABILITY: Leaks raw DB error to caller
        return {"error": str(e), "query": query}
    finally:
        conn.close()

def get_user_by_id(user_id: str):
    """VULNERABILITY: SQL Injection via numeric parameter treated as string."""
    conn = get_db_connection()
    # Attacker can pass: 1 UNION SELECT username,password,role,email,id FROM users--
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        user = cursor.fetchone()
        return dict(user) if user else None
    except Exception as e:
        return {"error": str(e), "query": query}
    finally:
        conn.close()

def search_users(name: str):
    """VULNERABILITY: SQL Injection in LIKE clause via string concatenation."""
    conn = get_db_connection()
    query = "SELECT id, username, role, email FROM users WHERE username LIKE '%" + name + "%'"
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        users = cursor.fetchall()
        return [dict(u) for u in users]
    except Exception as e:
        return {"error": str(e)}
    finally:
        conn.close()

def get_orders_for_user(user_id: str, sort_field: str = "amount"):
    """VULNERABILITY: SQL Injection via unsanitized ORDER BY clause."""
    conn = get_db_connection()
    # ORDER BY cannot be parameterised — but no validation is done here
    query = f"SELECT * FROM orders WHERE user_id = '{user_id}' ORDER BY {sort_field}"
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        return [dict(r) for r in cursor.fetchall()]
    except Exception as e:
        return {"error": str(e), "query": query}
    finally:
        conn.close()

def delete_user(username: str):
    """VULNERABILITY: SQL Injection in DELETE — can wipe entire table."""
    conn = get_db_connection()
    # Attacker can pass: admin' OR '1'='1
    query = f"DELETE FROM users WHERE username = '{username}'"
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        conn.commit()
        return {"deleted": cursor.rowcount}
    except Exception as e:
        return {"error": str(e)}
    finally:
        conn.close()
