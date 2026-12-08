import json,socket
import pytest
from fastapi.testclient import TestClient
from app.main import make_app
from app import intelligence
KEY={"X-History-Key":"a"*64}
OTHER={"X-History-Key":"b"*64}
@pytest.fixture
def client(monkeypatch,tmp_path):
    monkeypatch.setenv("DATABASE_URL","sqlite:///"+str(tmp_path/"db.sqlite"))
    monkeypatch.setenv("RATE_LIMIT_PER_MIN","100")
    monkeypatch.delenv("URLHAUS_AUTH_KEY",raising=False)
    with TestClient(make_app()) as c: yield c

def test_no_network_and_ssrf(client,monkeypatch):
    def forbidden(*args,**kwargs): raise AssertionError("Unexpected network")
    monkeypatch.setattr(socket,"getaddrinfo",forbidden)
    monkeypatch.setattr(intelligence,"httpx",type("BlockedHTTP",(),{"Client":forbidden}))
    for url in ("http://169.254.169.254/latest/meta-data","http://localhost","http://[::1]","https://example.com/?redirect=http://127.0.0.1"):
        r=client.post("/api/v1/scan",json={"url":url})
        assert r.status_code==200
        assert r.json()["intelligence_status"]=="NOT_CHECKED"
def test_private_history(client):
    raw="https://user:SuperSecret@example.com/SecretPath?token=SuperToken#SecretFragment"
    data=client.post("/api/v1/scan",json={"url":raw}).json()
    assert client.get("/api/v1/stats",headers=KEY).json()["total"]==0
    r=client.post("/api/v1/scan",json={"url":raw,"save_history":True},headers=KEY)
    assert r.status_code==200
    for secret in ["SuperSecret","SecretPath","SuperToken","SecretFragment"]: assert secret not in r.text
    sid=r.json()["scan_id"]
    text=client.get("/api/v1/history/"+sid,headers=KEY).text
    for secret in ["example.com","SuperSecret","SecretPath","SuperToken","SecretFragment"]: assert secret not in text
    assert client.get("/api/v1/history/"+sid,headers=OTHER).status_code==404
    assert client.delete("/api/v1/history/"+sid,headers=OTHER).status_code==404
    assert client.get("/api/v1/history").status_code==401
    assert client.get("/api/v1/stats",headers=KEY).json()["total"]==1
    assert client.delete("/api/v1/history/"+sid,headers=KEY).status_code==200
    assert client.get("/api/v1/history/"+sid,headers=KEY).status_code==404
def test_validation_errors(client):
    for payload in ({"url":"http://a.com:999999/Secret"},{"url":[]},{"url":"https://example.com","save_history":"true"},{"url":"https://example.com","unknown":True}):
        r=client.post("/api/v1/scan",json=payload)
        assert r.status_code==422
        assert "Secret" not in r.text
    assert client.post("/api/v1/scan",content="X"*17000).status_code==413
    assert client.post("/api/v1/scan",json={"url":"https://example.com","save_history":True},headers={"X-History-Key":"' OR 1=1--"}).status_code==401
def test_headers_cors(client):
    response=client.get("/api/v1/health",headers={"Origin":"https://attacker.example"})
    assert response.status_code==200
    assert "access-control-allow-origin" not in response.headers
    assert response.headers["cache-control"]=="no-store"
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"]=="nosniff"
def test_rate_limits(monkeypatch,tmp_path):
    monkeypatch.setenv("DATABASE_URL","sqlite:///"+str(tmp_path/"db"))
    monkeypatch.setenv("RATE_LIMIT_PER_MIN","2")
    with TestClient(make_app()) as c:
        for i in range(2): assert c.get("/api/v1/health",headers={"X-Forwarded-For":str(i)}).status_code==200
        assert c.get("/api/v1/health",headers={"X-Forwarded-For":"other"}).status_code==429
def test_provider_fixed_destination_and_redaction(client,monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY","secret-key")
    import httpx
    original=httpx.Client.post
    def fake(self,url,**kwargs):
        if isinstance(self,TestClient): return original(self,url,**kwargs)
        assert url==intelligence.ENDPOINT
        assert kwargs["data"]=={"url":"https://example.com/"}
        assert kwargs["headers"]["Auth-Key"]=="secret-key"
        return httpx.Response(200,json={"query_status":"ok"},request=httpx.Request("POST",url))
    monkeypatch.setattr(httpx.Client,"post",fake)
    r=client.post("/api/v1/scan",json={"url":"https://example.com/secret?token=abc","use_external_intelligence":True})
    assert r.status_code==200 and r.json()["risk_level"]=="CRITICAL"
    assert "secret-key" not in r.text and "token=abc" not in r.text
def test_provider_failure(client,monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY","secret")
    import httpx
    original=httpx.Client.post
    def fake(self,url,**kwargs):
        if isinstance(self,TestClient): return original(self,url,**kwargs)
        raise httpx.ConnectTimeout("secret")
    monkeypatch.setattr(httpx.Client,"post",fake)
    r=client.post("/api/v1/scan",json={"url":"https://example.com","use_external_intelligence":True})
    assert r.json()["intelligence_status"]=="PROVIDER_UNAVAILABLE"
    assert "secret" not in r.text
def test_database_failure(client,monkeypatch):
    from app import db
    from sqlalchemy.exc import OperationalError
    def fail(*args): raise OperationalError("secret query",{},Exception("private"))
    monkeypatch.setattr(db,"records",fail)
    r=client.get("/api/v1/history",headers=KEY)
    assert r.status_code==503 and "secret" not in r.text
def test_restart_persistence(monkeypatch,tmp_path):
    monkeypatch.setenv("DATABASE_URL","sqlite:///"+str(tmp_path/"persistent.db"))
    with TestClient(make_app()) as c:
        sid=c.post("/api/v1/scan",json={"url":"https://example.com","save_history":True},headers=KEY).json()["scan_id"]
    with TestClient(make_app()) as c:
        assert c.get("/api/v1/history/"+sid,headers=KEY).status_code==200

def test_provider_redirect_not_followed(client,monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY","secret")
    import httpx
    original=httpx.Client.post
    def fake(self,url,**kwargs):
        if isinstance(self,TestClient): return original(self,url,**kwargs)
        assert self.follow_redirects is False and url==intelligence.ENDPOINT
        return httpx.Response(302,headers={"Location":"http://169.254.169.254/"},request=httpx.Request("POST",url))
    monkeypatch.setattr(httpx.Client,"post",fake)
    r=client.post("/api/v1/scan",json={"url":"https://example.com","use_external_intelligence":True})
    assert r.json()["intelligence_status"]=="PROVIDER_UNAVAILABLE"
def test_prod_origin_rejects_wildcard(monkeypatch):
    monkeypatch.setenv("APP_ENV","production")
    monkeypatch.setenv("CORS_ORIGINS","*")
    with pytest.raises(RuntimeError): make_app()
def test_no_key_no_claim(client):
    r=client.post("/api/v1/scan",json={"url":"https://example.com","use_external_intelligence":True})
    assert r.json()["intelligence_status"]=="NOT_CHECKED"
    assert "not configured" in r.json()["intelligence"][0]["reason"]
