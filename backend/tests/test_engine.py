import pytest
from app.engine import analyze,parse,InvalidURL,CATEGORIES
@pytest.mark.parametrize("url",["https://example.com","http://example.com","https://bücher.de","https://xn--bcher-kva.de","https://[::1]:8443/a","https://127.0.0.1","https://user:pass@example.com/a?x=y#frag"])
def test_valid(url):
    r=analyze(url)
    assert 0<=r["risk_score"]<=100
    assert r["risk_score"]==sum(r["breakdown"].values())+r["confirmed_match_adjustment"]
    assert r==analyze(url)
@pytest.mark.parametrize("url",["", "abc","ftp://example.com","javascript:alert(1)","https://","https://example.com:99999","https://example.com:0","https://127.1","https://2130706433","https://0x7f000001","https://0177.0.0.1","https://[::1]evil.com","https://[fe80::1%25eth0]","https://example.com\\@evil.test","https://a.com/%ZZ","https://a.com/\n","https://a.com/"+'x'*4100])
def test_invalid(url):
    with pytest.raises(InvalidURL): parse(url)
@pytest.mark.parametrize("url,code",[
("https://127.0.0.1","D01"),("https://a.b.c.example.com","D02"),("https://bücher.de","D03"),
("https://user:password@example.com","S01"),("https://example.com:444","S02"),("https://example.com/?next=https://evil.test","P02"),
("https://bit.ly/test","P03"),("https://paypal-login.example.net","B01"),("https://paypa1.com","B01"),
("https://example.com/verify","P01")])
def test_indicators(url,code):
    assert code in {x["id"] for x in analyze(url)["findings"]}
def test_keyword_and_official():
    assert analyze("https://paypal.com/login")["risk_level"]=="LOW"
    assert "B01" not in {f["id"] for f in analyze("https://paypal.com/login")["findings"]}
def test_match_override_and_caps():
    r=analyze("https://example.com", [{"provider":"URLhaus","status":"THREAT_FOUND"}])
    assert r["risk_level"]=="CRITICAL" and r["risk_score"]==75
    for k,v in r["breakdown"].items(): assert v<=CATEGORIES[k]
