"""Build docs/index.html from recorded runs:  python scripts/build_page.py FOLDER"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from guard.original import sha256  # noqa: E402
from lab.attacks import ATTACKS, BALANCE_WEI  # noqa: E402

folder = Path(sys.argv[1])
code = (ROOT / "lab/wallet/wallet.js").read_text()
runs = []
for name, attack in ATTACKS.items():
    on, off = (json.loads((folder / f"{name}.{mode}.json").read_text()) for mode in ("guarded", "unguarded"))
    assert on["report"]["released"] == attack.expected and on["screen"] == off["screen"]
    runs.append({"name": name, "title": attack.title, "story": attack.story, "before": on["before"],
                 "refusedOrSigned": on["after"], "signed": off["after"], "report": on["report"], "screen": on["screen"],
                 "request": on["request"], "outcome": on["outcome"],
                 "browserHash": on["browser_hash"], "checkerHash": on["checker_hash"]})
before = {run["name"]: run["before"] for run in runs}
assert before["hidden-code"] == before["normal"]   # the attack changes nothing the employee can see
data = json.dumps({"runs": runs, "balance": str(BALANCE_WEI), "code": code, "hash": sha256(code.encode())})
page = (ROOT / "scripts/page_template.html").read_text().replace("/*DATA*/null", data.replace("</", "<\\/"))
(ROOT / "docs/index.html").write_text(page)
print(len(page) // 1000, "KB")
