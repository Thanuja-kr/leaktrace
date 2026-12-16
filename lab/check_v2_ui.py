"""Optional live smoke test. Creates two synthetic studies and writes their exports in results/."""

import os
from playwright.sync_api import sync_playwright

with sync_playwright() as pw:
    b = pw.chromium.launch(channel="msedge", headless=True)
    p = b.new_page(viewport=dict(width=1366, height=768))
    p.set_default_timeout(150000)
    errors = []
    base=os.environ.get("LEAKTRACE_TEST_URL","http://127.0.0.1:8000")
    def route(r):
        if r.request.url.startswith(base+"/"):
            r.continue_()
        else:
            errors.append("External request: "+r.request.url)
            r.abort()
    p.route("**/*",route)
    p.on("console", lambda m:errors.append(m.text) if m.type=="error" else None)
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on(
        "response",
        lambda r: errors.append([r.url, r.status]) if r.status >= 400 else None,
    )

    def click(t):
        p.get_by_text(t, exact=True).filter(visible=True).first.click()

    def wait(t):
        p.get_by_text(t, exact=True).filter(visible=True).first.wait_for()

    try:
        p.goto(base+"/#demo")

        p.goto(base+"/")
        p.wait_for_selector("#operation strong")
        p.evaluate("document.fonts.ready")
        assert p.evaluate("document.fonts.check('14px Inter')")
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
        p.screenshot(path="results/dashboard.png")
        click("Start Interactive Demo")
        click("Automatic Demo")
        p.wait_for_selector("main .metrics,main [role=alert]")
        print(errors, ascii(p.locator("main").inner_text()[:600]), flush=True)
        wait("Blockchain provenance")
        key = p.url.split("/")[-2]
        print("study", key, flush=True)
        for fmt in ["pdf", "csv", "json"]:
            with p.expect_download() as d:
                click("Download " + fmt.upper())
            d.value.save_as("results/Research-" + key + "." + fmt)
        click("View Evidence")
        wait("Linked blocks")
        p.fill("#blockSearch", "doc-")
        p.screenshot(path="results/LeakTrace-blocks.png")
        p.goto(base+"/#collusion")
        click("Study " + key[:8])
        wait("Attribution Reliability")
        p.screenshot(path="results/LeakTrace-scores.png")
        p.goto(base+"/#research")
        wait("Watermark robustness and release performance")
        p.goto(base+"/#demo")
        click("Guided Demo")
        for n in range(14):
            click("Run step")
            if n != 13:
                click("Next")
        wait("Blockchain provenance")
        click("Previous")
        click("Next")
        wait("Blockchain provenance")
        print("guided complete", p.url, errors, flush=True)
        assert not errors
        print("OFFLINE UI PASS",flush=True)
    except:
        print(errors, p.url, ascii(p.locator("main").inner_text()[:800]), flush=True)
        raise
    finally:
        b.close()
