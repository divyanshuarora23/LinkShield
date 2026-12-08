"""Browser regression: real UI, real API, desktop/mobile, state and privacy."""
import os,sys
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
base=sys.argv[1]
out=Path(sys.argv[2]) if len(sys.argv)>2 else None
if out: out.mkdir(parents=True,exist_ok=True)
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"),args=["--no-sandbox","--disable-dev-shm-usage"])
    context=browser.new_context(viewport={"width":1440,"height":1000})
    page=context.new_page()
    errors=[]
    outbound=[]
    page.on("pageerror",lambda e:errors.append(str(e)))
    page.on("request",lambda req:outbound.append(req.url))
    page.goto(base); expect(page.get_by_role("heading",name="Think before you click.")).to_be_visible()
    if out: page.screenshot(path=str(out/"scanner-desktop.png"),full_page=True)
    def audit():
        if os.getenv("AXE_PATH"):
            page.evaluate(Path(os.environ["AXE_PATH"]).read_text())
            issues=page.evaluate("async () => (await axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}})).violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target)}))")
            assert not issues,issues
    audit()
    page.get_by_label("URL to analyze").fill("javascript:alert(1)")
    page.get_by_role("button",name="Analyze URL").click()
    expect(page.get_by_role("alert")).to_be_visible()
    page.get_by_label("URL to analyze").fill("https://paypal-login.example.net:444/verify?next=https://example.org")
    page.get_by_text("Save to private history").click()
    page.get_by_role("button",name="Analyze URL").click()
    expect(page.get_by_role("heading",name="Security report")).to_be_visible()
    expect(page.get_by_text("Potential brand impersonation",exact=True)).to_be_visible()
    if out: page.screenshot(path=str(out/"report-desktop.png"),full_page=True)
    audit()
    page.set_viewport_size({"width":375,"height":812})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if out: page.screenshot(path=str(out/"report-mobile.png"),full_page=True)
    page.set_viewport_size({"width":1440,"height":1000})
    page.get_by_role("link",name="History",exact=True).click()
    expect(page.get_by_text("Saved scans",exact=True)).to_be_visible()
    expect(page.get_by_role("button",name="View",exact=True)).to_be_visible()
    page.get_by_role("button",name="View",exact=True).click()
    expect(page.get_by_role("heading",name="Saved report")).to_be_visible()
    page.on("dialog",lambda dialog:dialog.accept())
    page.get_by_role("button",name="Delete scan from",exact=False).click()
    expect(page.get_by_text("No saved scans yet")).to_be_visible()
    audit()
    if out: page.screenshot(path=str(out/"history-empty.png"),full_page=True)
    page.set_viewport_size({"width":375,"height":812})
    page.goto(base)
    expect(page.get_by_role("button",name="Open navigation")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if out: page.screenshot(path=str(out/"scanner-mobile.png"),full_page=True)
    page.get_by_role("button",name="Open navigation").click()
    page.get_by_role("link",name="Methodology",exact=True).click()
    expect(page.get_by_role("heading",name="How LinkShield works")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors,errors
    assert all(x.startswith(base) for x in outbound),outbound
    browser.close()
print("Browser smoke passed: desktop and mobile, scan, error, history view/delete, no off-origin requests.")
