"""Reads what a browser tab is really running, from outside the page.

Downloading the site again is not good enough: an attacker can send the bad code to
one customer and clean code to everybody else. Asking the page is no good either,
because the page can lie. So the guard starts the browser and uses its debugging
connection, which reports each script as Chrome compiles it. A script that deletes
itself afterwards has already been reported.
"""
import asyncio
import base64
from dataclasses import dataclass, field

CODE_TYPES = {"document", "script", "stylesheet"}


@dataclass
class Observed:
    origin: str = ""
    files: list = field(default_factory=list)      # (path, contents) of each page, script and stylesheet
    scripts: list = field(default_factory=list)    # (path or None, source) of everything Chrome compiled
    extras: list = field(default_factory=list)     # frames, workers, and anything that could not be read
    screen: dict = field(default_factory=dict)     # element id -> text shown to the person


class TabWatcher:
    def __init__(self, page):
        self.page = page
        self.files, self.scripts, self.extras = [], [], []
        self.pending = set()

    async def start(self):
        """Call before the first page is opened, so nothing runs unseen."""
        self.cdp = await self.page.context.new_cdp_session(self.page)
        self.cdp.on("Debugger.scriptParsed", lambda event: self._later(self._script(event)))
        await self.cdp.send("Debugger.enable", {"maxScriptsCacheSize": 100_000_000})
        await self.cdp.send("Debugger.setSkipAllPauses", {"skip": True})
        self.page.on("response", lambda response: self._later(self._file(response)))
        self.page.on("frameattached", lambda frame: self.extras.append("A hidden page was added inside the page"))
        self.page.context.on("serviceworker", lambda worker: self.extras.append("A background worker was started"))
        self.page.on("worker", lambda worker: self.extras.append("A background worker was started"))

    def _later(self, work):
        task = asyncio.ensure_future(work)
        self.pending.add(task)
        task.add_done_callback(self.pending.discard)

    async def _script(self, event):
        if event.get("executionContextAuxData", {}).get("type") == "isolated":
            return  # Chrome's own helpers run apart from the page, and a page cannot start one
        try:
            source = await self.cdp.send("Debugger.getScriptSource", {"scriptId": event["scriptId"]})
        except Exception:
            self.extras.append("A script ran that could not be read")
            return
        if "bytecode" in source:
            self.extras.append("WebAssembly code was loaded")
        elif source["scriptSource"]:  # Chrome also reports empty scripts, which do nothing
            self.scripts.append((event["url"] or None, source["scriptSource"]))

    async def _file(self, response):
        kind = response.request.resource_type
        if kind not in CODE_TYPES:
            return
        try:
            self.files.append((response.url, await response.body()))
        except Exception:
            self.extras.append(f"A {kind} was loaded that could not be read")

    async def observe(self, screen_ids):
        # The reply to this command comes after every script event sent before it.
        await self.cdp.send("Debugger.setSkipAllPauses", {"skip": True})
        while self.pending:
            await asyncio.gather(*self.pending, return_exceptions=True)
        origin = await self._origin()
        return Observed(origin, [(_path(url, origin), body) for url, body in self.files],
                        [(url and _path(url, origin), source) for url, source in self.scripts],
                        list(self.extras), await self.screen(screen_ids))

    async def picture(self):
        """A screenshot that puts no code in the page. Playwright's own does, and the guard refuses it."""
        return base64.b64decode((await self.cdp.send("Page.captureScreenshot"))["data"])

    async def _origin(self):
        tree = await self.cdp.send("Page.getFrameTree")
        return tree["frameTree"]["frame"]["securityOrigin"].rstrip("/")

    async def screen(self, ids):
        document = await self.cdp.send("DOM.getDocument", {"depth": -1})
        shown = {}

        def text(node):
            return node.get("nodeValue", "") if node["nodeType"] == 3 else "".join(map(text, node.get("children", [])))

        def walk(node):
            attributes = node.get("attributes", [])
            name = dict(zip(attributes[::2], attributes[1::2])).get("id")
            if name in ids:
                shown[name] = "two different values" if name in shown else " ".join(text(node).split())
            for child in node.get("children", []):
                walk(child)

        walk(document["root"])
        return shown


def _path(url, origin):
    if not url.startswith(origin + "/"):
        return url
    path = url[len(origin):]
    return "/index.html" if path == "/" else path
