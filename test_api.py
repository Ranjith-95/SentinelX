from fastapi.testclient import TestClient
from backend.main import app
client=TestClient(app)
def test_health(): assert client.get('/api/health').json()['scope']=='loopback-only'
def test_scope_rejects_public_target():
    r=client.post('/api/scan',json={'target':'https://example.com'})
    assert r.status_code==400
