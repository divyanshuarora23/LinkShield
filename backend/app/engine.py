"""Passive URL analysis. No networking, redirects, or target DNS resolution."""
import ipaddress
import re
from urllib.parse import urlsplit, unquote
from collections import Counter
from difflib import SequenceMatcher
import idna
import tldextract

PSL = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True, cache_dir=None, include_psl_private_domains=True)
CATEGORIES = {"domain":25,"structure":20,"patterns":20,"brand":20,"intelligence":15}
KEYWORDS = set("login verify account secure update banking wallet payment password authentication recovery reward free claim urgent confirm suspended kyc".split())
BRANDS = {"google":{"google.com"},"microsoft":{"microsoft.com","live.com","outlook.com"},"apple":{"apple.com","icloud.com"},"amazon":{"amazon.com","amazon.in","amazon.co.uk"},"paypal":{"paypal.com"},"facebook":{"facebook.com"},"instagram":{"instagram.com"},"hdfc":{"hdfcbank.com"},"sbi":{"sbi.co.in","onlinesbi.sbi"}}
SHORTENERS = {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","ow.ly"}
REDIRECT = {"url","redirect","redirect_uri","next","return","returnurl","continue","destination","target"}
class InvalidURL(ValueError): pass

def parse(raw):
    if not isinstance(raw,str) or not 1 <= len(raw) <= 4096:
        raise InvalidURL("Enter a URL between 1 and 4096 characters.")
    if any(ord(c)<33 or ord(c)==127 or c.isspace() or c in "\\<>\"\u202e\u202d\u2066\u2067\u2068\u2069" for c in raw):
        raise InvalidURL("URL contains unsupported whitespace, control or ambiguous characters.")
    if re.search(r"%(?![0-9a-fA-F]{2})",raw):
        raise InvalidURL("URL contains invalid percent encoding.")
    try:
        p=urlsplit(raw)
        if p.scheme.lower() not in ("http","https") or not p.netloc or not p.hostname:
            raise ValueError()
        if p.netloc.count("@")>1 or "%" in p.hostname or p.netloc.endswith(":"):
            raise ValueError()
        authority=p.netloc.rsplit("@",1)[-1]
        if "[" in authority or "]" in authority:
            if not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?",authority): raise ValueError()
        elif authority.count(":")>1: raise ValueError()
        port=p.port
        if port==0: raise ValueError()
        host=p.hostname.rstrip(".")
        try:
            ip=ipaddress.ip_address(host)
            host=ip.compressed
        except ValueError:
            ip=None
            # Reject browser-dependent shorthand/octal/hex numeric hosts.
            if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*",host):
                raise ValueError()
            host=idna.encode(host,uts46=True,std3_rules=True).decode("ascii").lower()
            if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*",host): raise ValueError()
        if not host: raise ValueError()
    except (ValueError,UnicodeError):
        raise InvalidURL("Enter a valid absolute HTTP or HTTPS URL.") from None
    ext=PSL(host) if ip is None else None
    domain=ext.top_domain_under_public_suffix if ext and ext.suffix else None
    displayhost=f"[{host}]" if ":" in host else host
    # No userinfo, path, query or fragment in normalized display: possible secret-bearing fields.
    origin=f"{p.scheme}://{displayhost}"+(f":{port}" if port is not None else "")
    return p,host,ip,port,ext,domain,origin

def analyze(raw, intelligence=None):
    p,host,ip,port,ext,domain,origin=parse(raw)
    groups={k:0 for k in CATEGORIES}
    findings=[]
    def add(code,category,title,severity,points,condition,evidence,why,action,source="local heuristic"):
        if not condition: return
        applied=min(points,CATEGORIES[category]-groups[category])
        groups[category]+=applied
        findings.append(dict(id=code,category=category,title=title,severity=severity,points=applied,evidence=evidence,description=why,action=action,source=source))
    labels=host.split(".")
    qparts=p.query.split("&") if p.query else []
    keys={unquote(x.split("=",1)[0]).lower() for x in qparts}
    decoded=unquote(p.path+"?"+p.query).lower()
    words=set(re.findall(r"[a-z0-9]+",host.lower()+" "+decoded))
    keyword_count=len(words & KEYWORDS)
    subdomains=len(ext.subdomain.split(".")) if ext and ext.subdomain else 0
    puny=any(x.startswith("xn--") for x in labels)
    add("D01","domain","IP address instead of a domain","medium",15,ip is not None,"IP literal","IP links hide the usual organisation identity.","Verify the address with the sender.")
    add("D02","domain","Complex hostname","medium",10,len(host)>60 or subdomains>=3,f"{len(host)} characters; {subdomains} subdomains","Long or nested names can disguise the registrable domain.","Check the actual registrable domain.")
    add("D03","domain","Internationalised hostname","medium",10,puny,"Punycode label","Some international characters resemble other letters; many IDNs are legitimate.","Compare the domain with an official source.")
    add("D04","domain","Unusual hostname characters","low",5,host.count("-")>=3 or sum(c.isdigit() for c in host)>=6,"Multiple hyphens or digits","Unusual naming can accompany deceptive domains.","Verify the spelling.")
    add("S01","structure","Embedded user information","high",15,p.username is not None,"Credentials or userinfo present (hidden)","Text before @ can make a different host look trustworthy.","Do not use credentials in a URL.")
    add("S02","structure","Unusual port","medium",7,port is not None and port not in (80,443),f"Port {port}","Non-standard ports can signal atypical hosting.","Verify with the service owner.")
    add("S03","structure","Complex URL","low",7,len(raw)>180 or len(p.path)>100 or raw.count("%")>=8 or len(qparts)>=10,"Long or heavily encoded URL","Complexity can obscure the destination.","Inspect the destination independently.")
    add("S04","structure","Unencrypted HTTP","medium",5,p.scheme=="http","HTTP scheme","HTTP does not provide transport encryption.","Avoid entering credentials or payment information.")
    add("P01","patterns","Phishing-related language","low",min(8,3+keyword_count),keyword_count>0,f"{keyword_count} matching term(s)","These words also occur in legitimate links; context matters.","Verify any urgent request through a trusted channel.")
    redirects=len(keys & REDIRECT)
    embedded=bool(re.search(r"https?://",decoded))
    add("P02","patterns","Possible redirect or embedded destination","medium",12,redirects>0 or embedded,f"{redirects} redirect-related parameter(s)","A link can conceal another destination; LinkShield does not follow it.","Avoid following unknown redirects.")
    add("P03","patterns","URL shortening service","medium",10,domain in SHORTENERS,"Known shortening domain","The final destination is not visible in the submitted URL.","Ask for the original link.")
    if domain:
        stem=ext.domain.lower()
        # Compare the registrable label and hostname, excluding known brand-owned domains.
        for brand,official in BRANDS.items():
            if domain in official: continue
            similar=len(brand)>=5 and len(stem)>=5 and SequenceMatcher(None,stem,brand).ratio()>=0.83
            if ((brand in stem) if len(brand)>=5 else (brand in stem.split("-"))) or any(brand in label.split("-") for label in (ext.subdomain or "").split(".")) or similar:
                add("B01","brand","Potential brand impersonation","high",20,True,f"Resembles {brand}","The apparent brand is not on the configured official-domain list; this is not proof of impersonation.","Navigate independently to the organisation's official website.")
                break
    intel=intelligence or [{"provider":"URLhaus","status":"NOT_CHECKED"}]
    hit=any(x["status"]=="THREAT_FOUND" for x in intel)
    add("I01","intelligence","Known malware URL reputation match","critical",15,hit,"Provider reported a match","The checked URL representation appears in a malware intelligence database.","Do not open the link; report it to your security team.",source="URLhaus")
    score=sum(groups.values())
    # A confirmed match overrides the heuristic classification; explicitly expose adjustment.
    adjustment=max(0,75-score) if hit else 0
    score+=adjustment
    level="LOW" if score<25 else "MODERATE" if score<50 else "HIGH" if score<75 else "CRITICAL"
    status="THREAT_FOUND" if hit else "PROVIDER_UNAVAILABLE" if any(x["status"]=="PROVIDER_UNAVAILABLE" for x in intel) else "NO_KNOWN_THREAT" if any(x["status"]=="NO_KNOWN_THREAT" for x in intel) else "NOT_CHECKED"
    return dict(risk_score=score,risk_level=level,hostname=host,findings=findings,breakdown=groups,category_limits=CATEGORIES,confirmed_match_adjustment=adjustment,intelligence=intel,intelligence_status=status,
         feature_summary=dict(origin=origin,registrable_domain=domain,scheme=p.scheme,port=port,path_length=len(p.path),query_parameters=len(qparts),fragment_present=bool(p.fragment),userinfo_present=p.username is not None,extension=ext.suffix if ext else None,ip_address=str(ip) if ip else None,punycode=host if puny else None,subdomains=subdomains,url_length=len(raw),hostname_length=len(host),dots=host.count("."),hyphens=host.count("-"),digits=sum(c.isdigit() for c in host),encoded_sequences=raw.count("%")),
         recommendations=list(dict.fromkeys([f["action"] for f in findings]+["Confirm the sender and destination independently before opening a link."])),
         disclaimer="An absence of detected threats does not guarantee that a URL is safe.")
