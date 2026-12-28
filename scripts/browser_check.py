from playwright.sync_api import sync_playwright
from pathlib import Path

Path("screens").mkdir(exist_ok=True)
with sync_playwright() as pw:
    with pw.chromium.launch() as browser:
        for name, width, height in [("desktop", 1500, 1000), ("mobile", 390, 844)]:
            page = browser.new_page(viewport={"width": width, "height": height})
            errors = []
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.goto("http://127.0.0.1:8000")
            page.wait_for_selector("tbody tr")
            page.wait_for_timeout(1200)
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path="screens/" + name + ".png")
            page.locator("tbody tr").first.click()
            page.wait_for_selector("[role=dialog]")
            page.keyboard.press("Escape")
            page.fill("input[type=search]", "nonexistent")
            assert page.locator("tbody tr").count() == 0
            page.fill("input[type=search]", "")
            with page.expect_download() as download:
                page.get_by_text("Export CSV").click()
            assert len(download.value.path().read_text().splitlines()) == 401
            page.get_by_title("Toggle theme").click()
            page.get_by_text("Models", exact=True).click()
            page.wait_for_selector("tbody tr")
            if name == "desktop":
                page.screenshot(path="screens/models.png")
            page.get_by_text("Network", exact=True).click()
            page.wait_for_timeout(1200)
            assert not errors, errors
