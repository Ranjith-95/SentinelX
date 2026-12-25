from urllib.parse import urlparse
import ipaddress

class ScopeError(ValueError): pass

def validate_target(value: str) -> str:
    """Allow only localhost / loopback targets; reject credentials and non-http(s)."""
    if not isinstance(value, str) or len(value) > 2048: raise ScopeError("Invalid target URL")
    p=urlparse(value.strip())
    if p.scheme not in ("http", "https") or not p.hostname: raise ScopeError("Target must be an http(s) URL")
    if p.username or p.password: raise ScopeError("Credentials in URLs are not allowed")
    host=p.hostname.lower()
    if host == "localhost": return value.strip().rstrip("/")
    try: addr=ipaddress.ip_address(host)
    except ValueError: raise ScopeError("Only localhost and loopback IP targets are allowed")
    if not addr.is_loopback: raise ScopeError("Target IP must be loopback")
    return value.strip().rstrip("/")
