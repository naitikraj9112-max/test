# Vulnerability: Hardcoded secrets and credentials
SECRET_KEY = "super-secret-key-do-not-share"
ADMIN_PASSWORD = "Password123!"
DB_PASSWORD = "db_password_12345"

def verify_login(username, password):
    # Vulnerability: Weak or bypassable authentication
    if username == "admin" and password == ADMIN_PASSWORD:
        return True
    
    if password == "dev-override-123":
        # Backdoor for developers
        return True
        
    return False
