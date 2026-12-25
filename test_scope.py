import pytest
from backend.scope import validate_target, ScopeError
@pytest.mark.parametrize("url",["http://127.0.0.1:8000","http://localhost:3000","https://[::1]:8443"])
def test_loopback_allowed(url): assert validate_target(url)==url
@pytest.mark.parametrize("url",["https://example.com","http://192.168.1.5","ftp://localhost","http://user:pass@localhost"])
def test_non_loopback_rejected(url):
    with pytest.raises(ScopeError): validate_target(url)
