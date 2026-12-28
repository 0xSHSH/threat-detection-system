"""Run after Compose starts with a temporary admin key."""
import os
from playwright.sync_api import sync_playwright, expect

with sync_playwright() as pw, pw.chromium.launch() as browser:
    page = browser.new_page()
    page.goto("http://127.0.0.1:8000")
    page.get_by_label("Access key").fill(os.environ["SF_ADMIN_KEY"])
    page.get_by_text("Open console").click()
    page.locator("input[type=file]").set_input_files("data/ddos_traffic.csv")
    page.locator("tbody tr").first.click()
    page.get_by_label("Investigation state").select_option("Investigating")
    expect(page.locator("tbody")).to_contain_text("Investigating")
    page.keyboard.press("Escape")
    page.get_by_text("Audit", exact=True).click()
    expect(page.locator("main")).to_contain_text("CSV: 200 flows")
    page.get_by_title("Sign out").click()
    expect(page.get_by_label("Access key")).to_be_visible()
