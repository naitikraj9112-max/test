import sqlite3

API_KEY = "SUPER_SECRET_API_KEY_123"

def login(username, password):
    conn = sqlite3.connect("users.db")

    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

    cursor = conn.cursor()
    cursor.execute(query)

    return cursor.fetchall()
