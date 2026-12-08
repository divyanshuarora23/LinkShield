"""Opt-in, origin-only URLhaus reputation query. Never connects to target URL."""
import os
import httpx
from .engine import parse
ENDPOINT="https://urlhaus-api.abuse.ch/v1/url/"
def lookup(raw, enabled):
    key=os.getenv("URLHAUS_AUTH_KEY","")
    p,host,ip,port,ext,domain,origin=parse(raw)
    result={"provider":"URLhaus","status":"NOT_CHECKED","scope":"origin only; path, credentials, query and fragment omitted"}
    if not enabled:
        result["reason"]="External lookup was not requested."
        return [result]
    if not key:
        result["reason"]="Provider is not configured."
        return [result]
    if not domain or ip or host.endswith((".localhost",".local",".internal")) or p.username is not None:
        result["reason"]="Lookup skipped for potentially private or credential-bearing destination."
        return [result]
    try:
        with httpx.Client(timeout=httpx.Timeout(3.0),follow_redirects=False,trust_env=False) as client:
            response=client.post(ENDPOINT,headers={"Auth-Key":key},data={"url":origin+"/"})
            response.raise_for_status()
            data=response.json()
        status=data.get("query_status")
        result["status"]={"ok":"THREAT_FOUND","no_results":"NO_KNOWN_THREAT"}.get(status,"PROVIDER_UNAVAILABLE")
    except (httpx.HTTPError,ValueError,AttributeError):
        result["status"]="PROVIDER_UNAVAILABLE"
    return [result]
