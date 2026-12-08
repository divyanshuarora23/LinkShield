"""Live HTTP smoke check, accepts the verified actual service origin."""
import os,sys,secrets,httpx
base=sys.argv[1].rstrip("/")
headers={"X-History-Key":secrets.token_hex(32)}
with httpx.Client(base_url=base,timeout=20,follow_redirects=False,trust_env=False) as c:
    assert c.get("/").status_code==200 and "LinkShield" in c.get("/").text
    assert c.get("/api/v1/health").json()=={"status":"ok","database":"ok"}
    assert c.get("/openapi.json").status_code==200
    for url in ("https://example.com","https://paypal-login.example.net:444/verify?next=https://example.org","http://169.254.169.254/latest/meta-data"):
        r=c.post("/api/v1/scan",json={"url":url}); r.raise_for_status()
        print("Scan:",r.json()["risk_level"],r.json()["risk_score"])
    assert c.post("/api/v1/scan",json={"url":"javascript:alert(1)"}).status_code==422
    report=c.post("/api/v1/scan",headers=headers,json={"url":"https://example.com/SECRET?token=PRIVATE","save_history":True}).json()
    sid=report["scan_id"]
    stored=c.get("/api/v1/history/"+sid,headers=headers)
    assert stored.status_code==200 and all(x not in stored.text for x in ("SECRET","PRIVATE","example.com"))
    assert c.get("/api/v1/history/"+sid,headers={"X-History-Key":secrets.token_hex(32)}).status_code==404
    assert c.get("/api/v1/stats",headers=headers).json()["total"]==1
    assert c.delete("/api/v1/history/"+sid,headers=headers).status_code==200
    assert c.get("/api/v1/stats",headers=headers).json()["total"]==0
    assert "access-control-allow-origin" not in c.get("/api/v1/health",headers={"Origin":"https://untrusted.example"}).headers
print("Live HTTP smoke passed.")
