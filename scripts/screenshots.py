"""Capture the README screenshots from the running demo (make demo first).

Run with: make screenshots   (uses the optional "docs" dependency group)

Drives your installed Google Chrome through Playwright, so no extra browser is
downloaded. Signs in with the demo login from data/private/demo-login.txt and saves
PNGs to docs/images/. Only fictional demo businesses and public KEV data appear. Don't
run this with real customers' data in the database, or with ThreatFox data on the Feeds
page (its terms don't allow republishing).
"""

import json
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"
LOGIN_FILE = ROOT / "data" / "private" / "demo-login.txt"
APP = "http://127.0.0.1:8000"
MAILPIT = "http://127.0.0.1:8025"
EMAIL = "demo@threatlens.example"
VIEWPORT = {"width": 1280, "height": 800}

PAGES = [  # (file name, path, full page?)
    ("overview", "/", False),
    ("review", "/review", False),
    ("alerts", "/alerts", False),
    ("feeds", "/feeds", False),
]


def sign_in(page: Page, password: str) -> None:
    page.goto(f"{APP}/login")
    page.fill('input[name="email"]', EMAIL)
    page.fill('input[name="password"]', password)
    page.click('button[type="submit"]')
    page.wait_for_url(f"{APP}/")


def newest_email_id() -> str | None:
    """The most recent first-summary email in Mailpit (its local API)."""
    with urllib.request.urlopen(f"{MAILPIT}/api/v1/messages?limit=50", timeout=10) as reply:  # noqa: S310  # nosec B310 - fixed local URL
        messages = json.load(reply)["messages"]
    for message in messages:
        if message["Subject"].startswith("ThreatLens NT is now watching Top End Ledger"):
            return message["ID"]
    return messages[0]["ID"] if messages else None


def main() -> int:
    if not LOGIN_FILE.exists():
        print("No demo login yet: run `make demo` first.", file=sys.stderr)
        return 1
    password = LOGIN_FILE.read_text(encoding="utf-8").strip()
    OUT.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport=VIEWPORT)
        sign_in(page, password)
        for name, path, full in PAGES:
            page.goto(f"{APP}{path}")
            page.screenshot(path=OUT / f"{name}.png", full_page=full)
            print(f"saved docs/images/{name}.png")

        page.goto(f"{APP}/threats")  # with the most urgent threat opened
        page.click("details.threat summary")
        page.wait_for_selector("details.threat .answers")
        page.screenshot(path=OUT / "threats.png")
        print("saved docs/images/threats.png")

        page.goto(f"{APP}/organisations")  # ids differ between databases, so click by name
        page.click("text=Top End Ledger Co.")
        page.screenshot(path=OUT / "organisation.png")
        print("saved docs/images/organisation.png")

        email_id = newest_email_id()
        if email_id:
            page.goto(f"{MAILPIT}/view/{email_id}.html")
            clip = {"x": 0, "y": 0, "width": 1280, "height": 1400}
            page.screenshot(path=OUT / "email.png", clip=clip, full_page=True)
            print("saved docs/images/email.png")
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
