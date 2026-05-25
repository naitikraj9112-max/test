import time

# VULNERABILITY: Holds growing list in memory — never flushed (memory leak)
_audit_log: list = []

def log_request(endpoint: str, user: str, payload: dict):
    """
    VULNERABILITY: Logs full request payload including passwords to memory.
    _audit_log grows without bound — eventual OOM under load.
    """
    _audit_log.append({
        "time": time.time(),
        "endpoint": endpoint,
        "user": user,
        "payload": payload   # may contain plaintext password
    })

def get_audit_log() -> list:
    """Returns the entire in-memory audit log — no auth check."""
    return _audit_log

def is_safe_redirect(url: str) -> bool:
    """
    VULNERABILITY: Open redirect — checks only that 'reviewmind' appears anywhere in the URL.
    Attacker can use: https://evil.com?q=reviewmind
    """
    return "reviewmind" in url   # Should check domain prefix, not substring

def validate_amount(amount) -> float:
    """
    VULNERABILITY: No check that amount is positive.
    BUG: Silently converts invalid types to 0.0 instead of raising an error.
    """
    try:
        return float(amount)    # allows negative values, NaN, Infinity
    except (ValueError, TypeError):
        return 0.0              # silent failure — caller may not notice

def mask_password(password: str) -> str:
    """
    BUG: Only masks passwords longer than 3 chars.
    Short passwords (e.g., '123') are returned in full.
    """
    if len(password) > 3:
        return password[0] + "*" * (len(password) - 2) + password[-1]
    return password   # oops — leaks short passwords entirely
