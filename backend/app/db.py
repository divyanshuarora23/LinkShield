import os, json
from datetime import datetime,timezone,timedelta
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool
def create_db():
    url=os.environ.get("DATABASE_URL","sqlite:///./linkshield.db")
    if url.startswith("postgres://"): url=url.replace("postgres://","postgresql+psycopg://",1)
    elif url.startswith("postgresql://"): url=url.replace("postgresql://","postgresql+psycopg://",1)
    options={}
    if url.startswith("sqlite"):
        options["connect_args"]={"check_same_thread":False}
        if url.endswith(":memory:"): options["poolclass"]=StaticPool
    engine=create_engine(url,hide_parameters=True,**options)
    with engine.begin() as c:
        c.execute(text("CREATE TABLE IF NOT EXISTS scans (id VARCHAR(36) PRIMARY KEY, owner VARCHAR(64) NOT NULL, created VARCHAR(40) NOT NULL, report TEXT NOT NULL)"))
        c.execute(text("CREATE INDEX IF NOT EXISTS scans_owner_created ON scans(owner,created)"))
    return engine

def prune(c):
    cutoff=(datetime.now(timezone.utc)-timedelta(days=30)).isoformat()
    c.execute(text("DELETE FROM scans WHERE created < :cutoff"),{"cutoff":cutoff})

def save(engine, owner, result):
    # Store no raw URL, hostname, domain, IP, origin, or user info. Only generic findings and measurements.
    report={k:v for k,v in result.items() if k not in ("hostname","feature_summary")}
    report["hostname"]="Not retained"
    report["feature_summary"]={k:v for k,v in result["feature_summary"].items() if k in ("scheme","path_length","query_parameters","fragment_present","userinfo_present","subdomains","url_length","hostname_length","dots","hyphens","digits","encoded_sequences")}
    with engine.begin() as c:
        prune(c)
        c.execute(text("INSERT INTO scans(id,owner,created,report) VALUES(:id,:owner,:created,:report)"),dict(id=result["scan_id"],owner=owner,created=result["scanned_at"],report=json.dumps(report)))
        # Fixed per-owner history bound.
        c.execute(text("DELETE FROM scans WHERE owner=:o AND id NOT IN (SELECT id FROM scans WHERE owner=:o ORDER BY created DESC,id DESC LIMIT 200)"),{"o":owner})
        c.execute(text("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY created DESC,id DESC LIMIT 10000)"))

def records(engine, owner, limit=200, offset=0):
    with engine.begin() as c:
        prune(c)
        return [json.loads(row[0]) for row in c.execute(text("SELECT report FROM scans WHERE owner=:o ORDER BY created DESC,id DESC LIMIT :l OFFSET :p"),{"o":owner,"l":limit,"p":offset})]
def get(engine,owner,scan_id):
    with engine.begin() as c:
        prune(c)
        row=c.execute(text("SELECT report FROM scans WHERE owner=:o AND id=:id"),{"o":owner,"id":scan_id}).first()
        return json.loads(row[0]) if row else None
def delete(engine,owner,scan_id):
    with engine.begin() as c:
        prune(c)
        return c.execute(text("DELETE FROM scans WHERE owner=:o AND id=:id"),{"o":owner,"id":scan_id}).rowcount
