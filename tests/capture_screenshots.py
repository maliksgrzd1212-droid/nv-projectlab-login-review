#!/usr/bin/env python3
"""Login axinlarinin ve zeiflik subutlarinin ekran sekillerini chekir.

Playwright (Chromium, headless) ile yalniz lokal 127.0.0.1 proseslerine
qoshulur. Sekiller evidence/*.png olaraq yazilir.
"""
import hashlib
import sys

sys.dont_write_bytecode = True
from local_harness import EVIDENCE_DIR, spin_up  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


def snap(page, filename):
    path = EVIDENCE_DIR + "/" + filename
    page.screenshot(path=path)
    print("Yazildi:", path)


def main():
    if sync_playwright is None:
        print("Playwright qurashdirilmayib. `pip install playwright && "
              "playwright install chromium` icra edin.")
        return 1

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()

        with spin_up("intern_portal_insecure.py") as srv:
            base = "http://127.0.0.1:%d" % srv.port
            page.goto(base + "/portal/login")
            snap(page, "shot_01_insecure_login_form.png")

            forged_hash = hashlib.sha1(b"x").hexdigest()
            page.fill("input[name=handle]",
                      "nobody' UNION SELECT 'coordinator','" + forged_hash + "','coordinator' -- ")
            page.fill("input[name=passphrase]", "x")
            page.click("button")
            page.wait_for_load_state("networkidle")
            snap(page, "shot_02_insecure_sqli_bypass_dashboard.png")

            page.goto(base + "/portal/login")
            page.fill("input[name=handle]", '<b style="color:#c0392b">XSS PROOF</b>')
            page.fill("input[name=passphrase]", "whatever-wrong")
            page.click("button")
            page.wait_for_load_state("networkidle")
            snap(page, "shot_06_insecure_xss_proof.png")

        with spin_up("intern_portal_hardened.py") as srv:
            base = "http://127.0.0.1:%d" % srv.port
            page.goto(base + "/portal/login")
            snap(page, "shot_03_hardened_login_form.png")

            page.fill("input[name=handle]", "coordinator")
            page.fill("input[name=passphrase]", "Coord-2024!")
            page.click("button")
            page.wait_for_load_state("networkidle")
            snap(page, "shot_04_hardened_successful_login_dashboard.png")

            page.goto(base + "/portal/login")
            page.fill("input[name=handle]",
                      "nobody' UNION SELECT 'coordinator','x','coordinator' -- ")
            page.fill("input[name=passphrase]", "x")
            page.click("button")
            page.wait_for_load_state("networkidle")
            snap(page, "shot_05_hardened_sqli_rejected.png")

            page.goto(base + "/portal/login")
            page.fill("input[name=handle]", '<b style="color:#c0392b">XSS PROOF</b>')
            page.fill("input[name=passphrase]", "whatever-wrong")
            page.click("button")
            page.wait_for_load_state("networkidle")
            snap(page, "shot_07_hardened_xss_escaped.png")

        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
