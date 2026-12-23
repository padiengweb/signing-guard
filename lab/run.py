"""Runs one lab situation: a local wallet site, a vault, the guard, and a real browser."""
import json
import re
import threading
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account

from guard.guard import Guard
from guard.original import approve, sha256
from guard.session import guarded_tab
from guard.vault import FolderVault

from .attacks import ATTACKS, ORIGIN, RULES, TRANSFER

CLEAN = Path(__file__).parent / "wallet"
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css"}


def bad_file(attack):
    old, new = attack.edit
    text = (CLEAN / "wallet.js").read_text()
    assert old in text
    return text.replace(old, new).encode()


@contextmanager
def wallet_site(attack):
    """The wallet provider's website, after the attack. Yields its local port."""
    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            path = "/index.html" if self.path == "/" else self.path
            if path == "/api/transfer":
                return self.reply("application/json", json.dumps({**TRANSFER, **attack.transfer}).encode())
            file = CLEAN / path.lstrip("/")
            if path not in ("/index.html", "/wallet.js", "/wallet.css"):
                return self.send_error(404)
            body = file.read_bytes()
            victim = "customer=larkfield" in self.headers.get("Cookie", "")  # Larkfield is signed in
            if path == "/wallet.js" and attack.edit and (victim or not attack.only_this_browser):
                body = bad_file(attack)
            self.reply(TYPES[file.suffix], body)

        def reply(self, kind, body):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Set-Cookie", "customer=larkfield; HttpOnly")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()


def fill_vault(folder, attack=ATTACKS["normal"]):
    """The reviewer approves the clean page. Returns the key that checks their signature."""
    reviewer = Ed25519PrivateKey.generate()
    approve(CLEAN, folder, reviewer, release=1, origin=ORIGIN, rules=RULES)
    if attack.swap_original:  # the attacker can write files, but does not have the reviewer's key
        folder = Path(folder)
        (folder / "files/wallet.js").write_bytes(bad_file(attack))
        manifest = json.loads((folder / "manifest.json").read_text())
        manifest["files"]["/wallet.js"] = sha256(bad_file(attack))
        (folder / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True))
    return reviewer.public_key()


async def run(name, folder, *, guarded=True, visible=False, vault=None, reviewer_key=None):
    """Open the page, press Approve, and return everything that happened."""
    attack = ATTACKS[name]
    if vault is None:
        reviewer_key, vault = fill_vault(folder, attack), FolderVault(folder)
    signer = Account.create()  # a new practice key each time; it never holds money
    guard = Guard(vault, reviewer_key, signer)
    record = {"name": name, "signer": signer.address}

    def decide(request, observed):
        record.update(request=request, observed=observed, report=guard.decide(request, observed))
        return record["report"] if guarded else {"released": True}  # "unguarded" signs anything

    with wallet_site(attack) as port:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                f"http://127.0.0.1:{port}/wallet.js") as reply:
            record["file_seen_by_a_checker"] = reply.read()
        host = re.sub(r"^\w+://", "", ORIGIN)
        async with guarded_tab(ORIGIN, decide, visible=visible, browser_args=[
                f"--host-resolver-rules=MAP {host} 127.0.0.1:{port}", "--no-proxy-server"]) as (page, watcher):
            await page.wait_for_load_state("networkidle")
            if visible:  # the person presses the button, and closes the window when done
                await page.wait_for_event("close", timeout=0)
                return record
            record["screen_before"] = await watcher.picture()
            await page.mouse.click(145, 331)
            for _ in range(600):   # until the page shows the answer
                if (await watcher.screen({"result"})).get("result"):
                    break
                await page.wait_for_timeout(100)
            record["screen_after"] = await watcher.picture()
    return record
