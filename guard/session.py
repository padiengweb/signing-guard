"""Opens the wallet page in a browser the guard controls, and answers its signing requests."""
import json
import os
from contextlib import asynccontextmanager

from playwright.async_api import async_playwright

from .browser import TabWatcher

SIGN_PATH = "/guard/sign"


@asynccontextmanager
async def guarded_tab(origin, decide, *, visible=False, browser_args=()):
    """`decide(request, observed)` returns a report. The page learns only yes (with a signature) or no."""
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=not visible, args=list(browser_args), chromium_sandbox=os.geteuid() != 0,
            executable_path=os.environ.get("GUARD_CHROME"))
        context = await browser.new_context(viewport={"width": 760, "height": 440})
        page = await context.new_page()
        watcher = TabWatcher(page)
        await watcher.start()

        async def answer(route):
            # Handled here inside the browser connection. No port is open for other programs to call.
            observed = await watcher.observe({"recipient", "amount"})
            try:
                request = route.request.post_data_json
            except Exception:
                request = None
            report = decide(request, observed)
            await route.fulfill(content_type="application/json", body=json.dumps(
                {"released": report["released"], "signature": report.get("signature")}))

        await page.route(origin + SIGN_PATH, answer)
        await page.goto(origin + "/")
        try:
            yield page, watcher
        finally:
            await browser.close()
