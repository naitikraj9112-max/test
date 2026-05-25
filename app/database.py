import sqlite3

def get_db_connection():
    conn = sqlite3.connect('test.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    # Insert dummy data
    conn.execute("INSERT INTO users (username, password) VALUES ('admin', 'admin123')")
    conn.commit()
    conn.close()

def get_user_by_username(username: str):
    conn = get_db_connection()
    # Vulnerability: SQL Injection - string concatenation
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        user = cursor.fetchone()
        return dict(user) if user else None
    except Exception as e:
        return str(e)
    finally:
        conn.close()

def search_users_by_name(name: str):
    conn = get_db_connection()
    # Vulnerability: SQL Injection using %s equivalent
    query = "SELECT * FROM users WHERE username LIKE '%" + name + "%'"
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        users = cursor.fetchall()
        return [dict(u) for u in users]
    except Exception as e:
        return str(e)
    finally:
        conn.close()
